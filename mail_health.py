"""Checks and aggregate alerts for the private Cloud Run worker."""

import hashlib
import re
import smtplib
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate

import forwarding
import gmail_api
from aws_job import account_for


def problems(result, delivery, expected_sources):
    issues = []
    if not result or not result.get("expected"):
        issues.append("수집 결과 없음")
    elif (
        result.get("configured") != result.get("expected")
        or result.get("expected")
        != result.get("complete", 0) + result.get("partial", 0)
        or any(result.get(k) for k in ("failed", "invalid", "deferred"))
    ):
        issues.append("수집 실패 또는 누락")
    if expected_sources and (
        not delivery
        or delivery.get("failed")
        or delivery.get("uncertain")
        or delivery.get("ready") != expected_sources
    ):
        issues.append("전달 실패 또는 결과 확인 필요")
    return issues


def alert(config, store, pin, day, issues):
    """Use the same pinned recipient as the relay. Never include mail or exceptions."""
    if not pin or not issues:
        return False
    approved = set(config["allowed"])
    senders = []
    target = None
    for address, password in config["accounts"].items():
        try:
            acc = account_for(address, password, approved, allow_oauth=True)
        except (TypeError, ValueError):
            continue
        if "oauth" in acc and hashlib.sha256(acc["email"].encode()).hexdigest() == pin:
            target = acc["email"]
        elif acc["email"].split("@")[-1] in forwarding.SMTP:
            senders.append(acc)
    if not target or not senders:
        return False
    key = f"state/alerts/{day}"
    prior, version = store.read(key)
    if prior and prior.get("status") != "retry":
        return False
    version = store.cas(key, {"status": "sending"}, version)
    for acc in senders:
        msg = EmailMessage()
        msg["From"] = acc["email"]
        msg["To"] = target
        msg["Date"] = formatdate()
        msg["Message-ID"] = f"<mailroom-alert-{day}@{acc['email'].split('@')[1]}>"
        msg["Auto-Submitted"] = "auto-generated"
        msg["X-Mailroom-Relay"] = "alert"
        msg["Subject"] = f"[Mailroom] {day} 메일 백업 점검 필요"
        msg.set_content(
            "\n".join(issues)
            + "\n\nCloud Run 작업과 일일 점검 기록을 확인하세요. 계정 재연결이 필요할 수 있습니다."
        )
        attempted = False
        try:
            with forwarding.sender(acc) as smtp:
                attempted = True
                smtp.send_message(msg, from_addr=acc["email"], to_addrs=[target])
        except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused):
            continue
        except Exception:
            if attempted:
                store.cas(key, {"status": "uncertain"}, version)
                return False
            continue
        store.cas(key, {"status": "sent"}, version)
        return True
    store.cas(key, {"status": "retry"}, version)
    return False


def stream_id(acc):
    return acc["id"] + "-" + hashlib.sha256(b"gmail-api-v1").hexdigest()[:24]


def coverage(reader, acc, store, deadline):
    """A bounded inventory for cross-checking local exports, without raw Gmail IDs."""
    stream = stream_id(acc)
    state, _ = store.read("state/" + stream)
    if not state or not state.get("backfill"):
        return
    reader.profile(acc["email"])
    all_ids = set()
    for page in gmail_api.pages(reader, None):
        if time.monotonic() > deadline:
            raise TimeoutError()
        for mid in page:
            if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", mid):
                raise ValueError("invalid id")
            all_ids.add(hashlib.sha256((stream + "/" + mid).encode()).hexdigest()[:32])
    key = "state/coverage/" + stream
    _, version = store.read(key)
    store.cas(
        key,
        {
            "total": len(all_ids),
            "remaining": sorted(all_ids - set(state.get("seen", []))),
            "checked": int(time.time()),
        },
        version,
    )


def pending(config, report):
    for address, grant in config["accounts"].items():
        if not isinstance(grant, dict):
            continue
        acc = account_for(address, grant, config["allowed"], allow_oauth=True)
        if report.get("accounts", {}).get(acc["id"], {}).get("status") == "partial":
            yield acc


def audit(config, store, report, deadline):
    for acc in pending(config, report):
        if time.monotonic() >= deadline:
            raise TimeoutError()
        with gmail_api.AuthorizedSession(
            gmail_api.credentials(acc["oauth"])
        ) as session:
            coverage(gmail_api.Reader(session), acc, store, deadline)


def resume(config, store, report, deadline):
    """Spend remaining daily runtime on distinct accounts after normal delivery."""
    accounts = list(pending(config, report))
    if not accounts or time.monotonic() + 100 >= deadline:
        return

    def process(acc):
        def remaining():
            return int((deadline - time.monotonic()) * 1000)

        if remaining() < 70000:
            return
        stream = stream_id(acc)
        before, _ = store.read("state/" + stream)
        if not before or not before.get("backfill"):
            return
        result = gmail_api.collect(acc, store, config["public_key"].encode(), remaining)
        after, _ = store.read("state/" + stream)
        if result["failed"] or (
            after["backfill"] and len(after["seen"]) <= len(before["seen"])
        ):
            raise RuntimeError("historical sync did not advance")
        return result

    if len({a["id"] for a in accounts}) != len(accounts):
        raise ValueError("duplicate accounts")
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(process, accounts))
    for acc, result in zip(accounts, results):
        if result is None:
            continue
        row = report["accounts"][acc["id"]]
        row["vanished"] = row.get("vanished", 0) + result.get("vanished", 0)
        if not result["incomplete"]:
            row.update(incomplete=0, status="complete")
            report["partial"] -= 1
            report["complete"] += 1
