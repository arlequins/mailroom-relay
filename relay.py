"""One pass, bounded by batch size and count. A durable store owns all progress."""

import hashlib
import json
import os
import re
import smtplib
import ssl
import sys
from collections import Counter
from email import policy
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.utils import formatdate, parseaddr
from pathlib import Path

from imapclient import IMAPClient

import vault
from rules import classify


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_batch(
    store, public, stream, status, version, rows, rules, notify, lane="uid"
):
    """Durability order: chunks -> encrypted index -> marker -> compare-and-swap cursor."""
    items = []
    hits = Counter()
    matches = list(status.get("matches", []))
    cursor = status[lane]
    for uid, raw in rows:
        if uid <= cursor or not raw:
            raise ValueError("invalid UID ordering or empty message")
        items.append((f"mail/{stream}/{status['validity']}/{uid}.eml", raw))
        if notify and uid > status["baseline"]:
            category = classify(raw, rules)
            if category:
                hits[category] += 1
                if len(matches) < 50:
                    matches.append([uid, category])
        cursor = uid
    if not items:
        return status, version
    root = vault.seal(
        public,
        items,
        lambda name, data: store.create(f"objects/{name[:2]}/{name}.bin", data),
    )
    store.create("snapshots/" + root + ".ref", (root + "\n").encode())
    pending = Counter(status.get("pending", {})) + hits
    updated = {**status, lane: cursor, "pending": dict(pending), "matches": matches}
    return updated, store.cas("state/" + stream, updated, version)


def folders(client):
    listed = client.list_folders()
    # Gmail exposes the same message under several labels.
    gmail = any(b"\\All" in flags for flags, _, _ in listed)
    for flags, _, name in sorted(listed, key=lambda x: x[2].upper() != "INBOX"):
        if b"\\Noselect" in flags or b"\\NoSelect" in flags:
            continue
        if (
            gmail
            and name.upper() != "INBOX"
            and not {b"\\All", b"\\Junk", b"\\Trash", b"\\Drafts"} & set(flags)
        ):
            continue
        yield name


def collect_folder(client, folder, account, store, pub, rules, budget, *, proceed=None):
    ident = account["id"]
    if not re.fullmatch("[a-z0-9_-]{1,32}", ident):
        raise ValueError("invalid source ID")
    stream = ident + "-" + digest(folder.encode())[:24]
    key = "state/" + stream
    info = client.select_folder(folder, readonly=True)
    valid = int(info[b"UIDVALIDITY"])
    state, version = store.read(key)
    if state and state["validity"] != valid:
        # Old UIDs are no longer comparable. Rebaseline without sending historical alerts.
        state = {"pending": state.get("pending", {})}
    if not state or "uid" not in state:
        state = {
            "uid": 0,
            "validity": valid,
            "baseline": int(info[b"UIDNEXT"]) - 1,
            "pending": (state or {}).get("pending", {}),
        }
        # Folder names and addresses are encrypted too.
        metadata = json.dumps(
            {"folder": folder, "account": account["email"]}, ensure_ascii=False
        ).encode()
        root = vault.seal(
            pub,
            [(f"mail/{stream}/{valid}/folder.json", metadata)],
            lambda n, d: store.create(f"objects/{n[:2]}/{n}.bin", d),
        )
        store.create("snapshots/" + root + ".ref", (root + "\n").encode())
        state["history"] = 0
        state["uid"] = state["baseline"]
        version = store.cas(key, state, version)
    # New messages take priority even during a long historical import.
    for lane in ("uid", "history"):
        if lane == "history" and state[lane] >= state["baseline"]:
            continue
        limit = state["baseline"] if lane == "history" else int(info[b"UIDNEXT"]) - 1
        if limit <= state[lane]:
            continue
        ids = sorted(
            uid
            for uid in client.search(["UID", f"{state[lane] + 1}:{limit}"])
            if state[lane] < uid <= limit
        )
        start = 0
        while start < len(ids) and budget:
            if proceed is not None and not proceed():
                return key, {**state, "paused": True}, version
            wanted = ids[start : start + 40]
            sizes = client.fetch(wanted, ["RFC822.SIZE"])
            batch = []
            total = 0
            for uid in wanted:
                size = int(sizes[uid][b"RFC822.SIZE"])
                if size > 64 * 1024**2:
                    raise ValueError("oversize message; cursor held")
                if batch and total + size > 12 * 1024**2:
                    break
                total += size
                batch.append(uid)
            fetched = client.fetch(batch, ["BODY.PEEK[]"])
            rows = [(uid, fetched[uid][b"BODY[]"]) for uid in batch]
            if any(len(raw) != sizes[uid][b"RFC822.SIZE"] for uid, raw in rows):
                raise ValueError("partial fetch")
            state, version = archive_batch(
                store,
                pub,
                stream,
                state,
                version,
                rows,
                rules,
                folder.upper() == "INBOX" and account.get("notify", False),
                lane,
            )
            budget -= 1
            start += len(batch)

        if lane == "history" and start == len(ids) and state[lane] != limit:
            state = {**state, lane: limit}
            version = store.cas(key, state, version)
    return key, state, version


def collect(client, account, store, pub, rules):
    pending = []
    for folder in folders(client):
        row = collect_folder(
            client, folder, account, store, pub, rules, account.get("batches", 8)
        )
        if row[1].get("pending"):
            pending.append(row)
    return pending


def previews(client, pending, allowed):
    # UID references survive delivery failures. Read headers again while connected.
    notices = []
    for key, status, _ in pending:
        desired = {uid: cat for uid, cat in status.get("matches", []) if cat in allowed}
        if not desired:
            continue
        if (
            int(client.select_folder("INBOX", readonly=True)[b"UIDVALIDITY"])
            != status["validity"]
        ):
            continue
        headers = client.fetch(
            sorted(desired), ["BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]"]
        )
        for uid, fields in headers.items():
            if uid not in desired:
                continue
            raw = next((v for k, v in fields.items() if k.startswith(b"BODY[")), b"")
            head = BytesHeaderParser(policy=policy.default).parsebytes(raw)
            addr = parseaddr(str(head.get("From", "")))[1]
            title = " ".join(str(head.get("Subject", "")).split())
            line = f"{key.split('/')[1].rsplit('-', 1)[0]} / {addr} / {title[:120]}"
            line = re.sub(
                r"(?i)\b(?:https?://|www\.)\S+|[a-z0-9_-]{24,}|\d{4,}", "[…]", line
            )
            notices.append("".join(c for c in line if c.isprintable()))
    return notices


def send_digest(config, rows):
    counts = Counter()
    for key, status, _ in rows:
        source = key.split("/")[1].rsplit("-", 1)[0]
        for category, n in status["pending"].items():
            counts[source, category] += n
    if not counts:
        return
    smtp = config["smtp"]
    msg = EmailMessage()
    msg["To"] = config["recipient"]
    msg["From"] = smtp["email"]
    msg["Date"] = formatdate(localtime=False)
    msg["Subject"] = f"[Mailroom] {sum(counts.values())} new alerts"
    msg["X-Mailroom-Digest"] = "1"
    tag = digest(
        json.dumps(sorted((k, s["uid"], s["validity"]) for k, s, _ in rows)).encode()
    )
    msg["Message-ID"] = f"<{tag}@{smtp['email'].split('@')[1]}>"
    labels = config.get("labels", {})
    summary = [
        f"{src} | {labels.get(cat, cat)} | {n}"
        for (src, cat), n in sorted(counts.items())
    ]
    msg.set_content("\n".join(summary + [""] + config.get("_notices", [])))
    ctx = ssl.create_default_context()
    tls = smtp["port"] == 587
    if smtp["port"] not in {465, 587}:
        raise ValueError("TLS required")
    conn = (
        smtplib.SMTP(smtp["host"], 587, timeout=40)
        if tls
        else smtplib.SMTP_SSL(smtp["host"], 465, context=ctx, timeout=40)
    )
    with conn:
        if tls:
            conn.starttls(context=ctx)
        conn.login(smtp["username"], smtp["password"])
        conn.send_message(msg, from_addr=smtp["email"], to_addrs=[config["recipient"]])


def run(config, store, pub, connect=IMAPClient, send=send_digest):
    accounts = config["accounts"]
    if not accounts or len({a["id"] for a in accounts}) != len(accounts):
        raise ValueError("missing or duplicate account")
    pending = []
    notices = []
    failures = 0
    for i, account in enumerate(accounts):
        try:
            with connect(
                account["host"],
                port=993,
                ssl=True,
                ssl_context=ssl.create_default_context(),
                timeout=60,
            ) as client:
                client.login(account["username"], account["password"])
                items = collect(client, account, store, pub, config["rules"])
                pending.extend(items)
                if config.get("preview_categories"):
                    notices.extend(
                        previews(client, items, config["preview_categories"])
                    )
        except Exception as exc:
            print("source_failed", i, type(exc).__name__)
            failures += 1
    if pending:
        send({**config, "_notices": notices}, pending)
        for k, s, v in pending:
            store.cas(k, {**s, "pending": {}, "matches": []}, v)
    print("sources", len(accounts), "failed", failures, "digest_sources", len(pending))
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        from storage import CloudStore

        conf = json.loads(
            Path(os.environ["MAIL_CONFIG"]).read_text(encoding="utf-8-sig")
        )
        pub = conf["public_key"].encode()
        sys.exit(run(conf, CloudStore(os.environ["MAIL_BUCKET"]), pub))
    except Exception as exc:
        print("job_failed", type(exc).__name__)
        sys.exit(1)
