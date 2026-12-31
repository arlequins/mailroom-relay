"""Optional IMAP forwarding after archival. No recipient comes from mail headers."""

import re
import smtplib
import ssl
import time
from contextlib import contextmanager
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate, parseaddr

from imapclient import IMAPClient

import relay
from aws_job import DAUM, account_for, imap_operation
from mail_view import WIRE_LIMIT, fill_message
from mail_view import body_preview as body_preview
from rules import norm

SMTP = {
    "naver.com": "smtp.naver.com",
    "daum.net": "smtp.daum.net",
    "hanmail.net": "smtp.daum.net",
    "icloud.com": "smtp.mail.me.com",
}
INCLUDE = {
    "naver.com": {"inbox", "청구·결제"},
    "icloud.com": {"inbox"},
}
SKIP = {
    "junk",
    "spam",
    "trash",
    "deleted messages",
    "sent messages",
    "sent",
    "drafts",
    "내게쓴편지함",
    "내게쓴메일함",
    "프로모션",
    "소셜",
    "sns",
    "스팸함",
    "휴지통",
    "보낸편지함",
    "임시보관함",
}
AD = re.compile(
    r"광고|뉴스레터|수신\s*거부|마케팅|특가|쿠폰|세일\b|이벤트\s*(?:안내|참여)|혜택\s*안내|newsletter|unsubscribe|promotion|% off|flash sale|special offer|weekly digest|メルマガ|お得|キャンペーン|会員登録|회원가입\s*환영|welcome to"
)
IMPORTANT = re.compile(
    r"결제|청구|명세서|이체|입금|출금|승인|영수증|배송|주문|환불|인증|보안|로그인|면접|계약|비밀번호|invoice|receipt|security alert|sign.in|verification code|payment|shipped|delivery|請求|認証|配送"
)
APPLE_NATIVE = (
    "verify your amazon developer account",
    "your google account is being deleted",
    "sign in to your google account if you want to keep it",
)


def routes(config, pin):
    if not pin:
        return None, []
    approved = set(config["allowed"])
    accounts = [
        account_for(a, pw, approved, allow_oauth=True)
        for a, pw in config["accounts"].items()
    ]
    targets = [
        a["email"]
        for a in accounts
        if "oauth" in a and relay.digest(a["email"].encode()) == pin
    ]
    if len(targets) != 1:
        raise ValueError("invalid destination")
    return targets[0], [a for a in accounts if a["email"].split("@")[1] in SMTP]


def eligible(msg, domain, target):
    if len(msg.get_all("From", [])) != 1 or any(
        k in msg
        for k in (
            "X-Mailroom-Relay",
            "X-Mailroom-Digest",
            "List-Id",
            "X-Failed-Recipients",
        )
    ):
        return False
    sender = parseaddr(str(msg["From"]))[1].lower()
    origin = sender.rpartition("@")[2]
    if (
        "@" not in sender
        or sender == target
        or re.search(r"mailer-daemon|postmaster|(?:^|\.)netflix\.com$", origin)
        or sender.startswith(("mailer-daemon@", "postmaster@"))
    ):
        return False
    if norm(msg.get("X-Forwarded-To", "")).find(target) >= 0 or norm(
        msg.get("Auto-Submitted", "no")
    ) in ("auto-replied", "auto-notified"):
        return False
    title = norm(msg.get("Subject", ""))
    if title.startswith("[mailroom]") or (
        domain == "icloud.com" and any(x in title for x in APPLE_NATIVE)
    ):
        return False
    if AD.search(title) or norm(msg.get("Precedence", "")) in {"list", "junk"}:
        return False
    return bool(IMPORTANT.search(title)) or (
        "List-Unsubscribe" not in msg and norm(msg.get("Precedence", "")) != "bulk"
    )


def wrap(raw, msg, source, target, fingerprint, limit=WIRE_LIMIT):
    def clean(s):
        return " ".join(str(s).split())[:350]

    out = EmailMessage(policy=policy.SMTP)
    out["From"] = source
    out["To"] = target
    out["Date"] = formatdate()
    out["Message-ID"] = f"<relay.{fingerprint}@{source.split('@')[1]}>"
    out["X-Mailroom-Relay"] = "1"
    out["Auto-Submitted"] = "auto-generated"
    out["Subject"] = "[Mailroom] " + clean(msg.get("Subject", ""))
    fill_message(out, raw, msg, clean(msg["From"]), source, limit)
    return out


@contextmanager
def sender(acc):
    domain = acc["email"].split("@")[1]
    ctx = ssl.create_default_context()
    apple = domain == "icloud.com"
    conn = (
        smtplib.SMTP(SMTP[domain], 587, timeout=15)
        if apple
        else smtplib.SMTP_SSL(
            SMTP[domain], 465, context=ctx, timeout=30 if domain in DAUM else 15
        )
    )
    try:
        if apple:
            conn.starttls(context=ctx)
        conn.login(acc["email"] if apple else acc["username"], acc["password"])
        yield conn
    finally:
        conn.close()


def deliver(store, smtp, raw, acc, target):
    domain = acc["email"].split("@")[1]
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not eligible(msg, domain, target):
        return "filtered"
    ident = relay.digest(
        (acc["id"] + ":" + str(msg.get("Message-ID") or relay.digest(raw))).encode()
    )
    key = "state/relay/msg-" + ident
    previous, version = store.read(key)
    if previous and previous["status"] != "retry":
        return "duplicate" if previous["status"] == "sent" else "uncertain"
    advertised = getattr(smtp, "esmtp_features", {}).get("size")
    limit = (
        int(advertised)
        if isinstance(advertised, str) and advertised.isdecimal()
        else WIRE_LIMIT
    )
    out = wrap(raw, msg, acc["email"], target, ident, limit or WIRE_LIMIT)
    version = store.cas(key, {"status": "sending"}, version)
    try:
        smtp.send_message(out, from_addr=acc["email"], to_addrs=[target])
    except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused):
        store.cas(key, {"status": "retry"}, version)
        raise
    store.cas(key, {"status": "sent"}, version)
    return "sent"


def scan(store, acc, folder, client, smtp, target, stats, deadline, phase=None):
    stream = acc["id"] + "-" + relay.digest(folder.encode())[:24]
    archived, _ = store.read("state/" + stream)
    if not archived or "uid" not in archived:
        return
    key = "state/relay/folder-" + stream
    cursor, version = store.read(key)
    validity = archived["validity"]
    high = archived["uid"]
    if not cursor or cursor["validity"] != validity:
        store.cas(key, {"validity": validity, "uid": high}, version)
        stats["baselines"] += 1
        return
    if high <= cursor["uid"]:
        return
    info = client.select_folder(folder, readonly=True)
    if int(info[b"UIDVALIDITY"]) != validity:
        raise ValueError("folder changed")
    ids = sorted(client.search(["UID", f"{cursor['uid'] + 1}:{high}"]))
    for uid in ids:
        if not cursor["uid"] < uid <= high:
            continue
        if time.monotonic() >= deadline or stats["sent"] >= 80:
            raise TimeoutError("delivery deferred")
        raw = client.fetch([uid], ["BODY.PEEK[]"])[uid][b"BODY[]"]
        if phase is not None:
            phase["stage"] = "send"
        result = deliver(store, smtp, raw, acc, target)
        if phase is not None:
            phase["stage"] = "imap_scan"
        stats[result] += 1
        if result == "uncertain":
            raise RuntimeError("check prior delivery")
        version = store.cas(key, {"validity": validity, "uid": uid}, version)
    if not ids or ids[-1] < high:
        store.cas(key, {"validity": validity, "uid": high}, version)


def forward_source(client, store, acc, target, stats, deadline, phase):
    domain = acc["email"].split("@")[1]
    folders = list(relay.folders(client))
    phase["stage"] = "smtp_connect_login"
    with sender(acc) as smtp:
        phase["stage"] = "imap_scan"
        for folder in folders:
            name = folder.casefold()
            if name in SKIP or (domain in INCLUDE and name not in INCLUDE[domain]):
                continue
            scan(store, acc, folder, client, smtp, target, stats, deadline, phase)


def dispatch(config, store, pin, deadline):
    target, accounts = routes(config, pin)
    stats = dict(
        ready=0, failed=0, filtered=0, duplicate=0, uncertain=0, sent=0, baselines=0
    )
    for acc in accounts:
        domain = acc["email"].split("@")[1]
        phase = {"stage": "deadline"}
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError()
            imap_operation(
                acc,
                IMAPClient,
                lambda: int((deadline - time.monotonic()) * 1000),
                phase,
                lambda client: forward_source(
                    client, store, acc, target, stats, deadline, phase
                ),
                15,
            )
            if domain in DAUM:
                stats["daum_attempts"] = phase["attempts"]
            stats["ready"] += 1
        except Exception as exc:
            print("relay_failed", domain, type(exc).__name__)
            if domain in DAUM:
                stats["daum_error"] = {**phase, "reason": type(exc).__name__}
            stats["failed"] += 1
    return stats
