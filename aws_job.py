"""Scheduled AWS Lambda entry point. No SMTP, deletion or private decryption key."""

import hashlib
import json
import os
import ssl
import time
from datetime import datetime, timedelta, timezone

from imapclient import IMAPClient, SocketTimeout
from imapclient.exceptions import IMAPClientAbortError

import relay

ENDPOINTS = {
    "gmail.com": "imap.gmail.com",
    "naver.com": "imap.naver.com",
    "hanmail.net": "imap.daum.net",
    "daum.net": "imap.daum.net",
    "icloud.com": "imap.mail.me.com",
}


def account_for(address, password, allowed, *, allow_oauth=False):
    if not isinstance(address, str):
        raise ValueError("missing value")
    address = address.strip().lower()
    user, domain = address.split("@")
    ident = hashlib.sha256(address.encode()).hexdigest()
    if ident not in allowed or domain not in ENDPOINTS or not user:
        raise ValueError("unapproved account")
    if allow_oauth and domain == "gmail.com" and isinstance(password, dict):
        keys = {"client_id", "client_secret", "refresh_token"}
        if set(password) != keys or not all(
            isinstance(v, str) and v.strip() for v in password.values()
        ):
            raise ValueError("invalid Gmail grant")
        return dict(id=ident[:24], email=address, oauth=password)
    if not isinstance(password, str) or not password.strip():
        raise ValueError("missing value")
    return dict(
        id=ident[:24],
        email=address,
        host=ENDPOINTS[domain],
        username=user
        if domain in ("icloud.com", "naver.com", "daum.net", "hanmail.net")
        else address,
        password=password.strip().replace(" ", "")
        if domain == "gmail.com"
        else password.strip(),
        notify=False,
    )


class S3Store:
    def __init__(self, client, bucket):
        self.api, self.bucket = client, bucket

    def create(self, key, data):
        self.api.put_object(Bucket=self.bucket, Key=key, Body=data, IfNoneMatch="*")

    def read(self, key):
        try:
            obj = self.api.get_object(Bucket=self.bucket, Key=key)
        except self.api.exceptions.NoSuchKey:
            return None, None
        return json.loads(obj["Body"].read()), obj["ETag"]

    def cas(self, key, body, version):
        match = {"IfNoneMatch": "*"} if version is None else {"IfMatch": version}
        return self.api.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=json.dumps(body, separators=(",", ":")).encode(),
            **match,
        )["ETag"]


TRANSIENT = (TimeoutError, ConnectionError, IMAPClientAbortError)
DAUM = ("daum.net", "hanmail.net")


def imap_operation(acc, connect, remaining, phase, action, timeout):
    """Reopen only on a transport interruption, never on rejected credentials."""
    daum = acc["email"].split("@")[1] in DAUM
    for number, delay in enumerate((0, 3, 12), 1):
        if delay:
            time.sleep(delay)
        phase.update(stage="imap_connect", attempts=number)
        try:
            with connect(
                acc["host"],
                port=993,
                ssl=True,
                ssl_context=ssl.create_default_context(),
                timeout=SocketTimeout(connect=25, read=45) if daum else timeout,
            ) as client:
                phase["stage"] = "imap_login"
                client.login(acc["username"], acc["password"])
                phase["stage"] = "imap_list"
                return action(client)
        except TRANSIENT as exc:
            if (
                not daum
                or number == 3
                or phase["stage"] == "send"
                or remaining() < (85000 if number == 1 else 95000)
            ):
                raise
            print("daum_reconnect", phase["stage"], type(exc).__name__, number)


def collect_one(client, account, store, public, remaining, phase=None):
    folders = list(relay.folders(client))
    if not folders:
        raise ValueError("no folders")
    errors = 0
    incomplete = 0
    if phase is not None:
        phase["stage"] = "imap_folder"
    for i, folder in enumerate(folders):
        if remaining() < 45000:
            incomplete += len(folders) - i
            break
        try:
            _, s, _ = relay.collect_folder(
                client,
                folder,
                account,
                store,
                public,
                {},
                500,
                proceed=lambda: remaining() >= 45000,
            )
            if s.get("paused") or s["history"] < s["baseline"]:
                incomplete += 1
        except TRANSIENT:
            raise
        except Exception as e:
            print("folder_failed", i, type(e).__name__)
            errors += 1
    return {"folders": len(folders), "failed": errors, "incomplete": incomplete}


def execute(
    config, allowed, public, store, remaining, connect=IMAPClient, *, gmail=None
):
    if not isinstance(config, dict):
        raise ValueError("expected an address map")
    entries = {}
    invalid = 0
    for addr, pw in config.items():
        try:
            acc = account_for(addr, pw, allowed, allow_oauth=gmail is not None)
            if acc["id"] in entries:
                raise ValueError("duplicate")
            entries[acc["id"]] = acc
        except (ValueError, TypeError):
            invalid += 1
    report = {
        "expected": len(allowed),
        "configured": len(entries),
        "invalid": invalid,
        "complete": 0,
        "partial": 0,
        "failed": 0,
        "deferred": 0,
        "accounts": {},
    }
    # Only the scheduler invokes this worker. One account cannot consume the whole run.
    for index, (ident, acc) in enumerate(entries.items()):
        if remaining() < 70000:
            report["deferred"] += 1
            continue
        stop = max(
            0, remaining() - max(70000, (remaining() - 10000) // (len(entries) - index))
        )
        phase = {}
        try:
            if "oauth" in acc:
                result = gmail(acc, store, public, lambda: remaining() - stop)
            else:
                result = imap_operation(
                    acc,
                    connect,
                    lambda: remaining() - stop,
                    phase,
                    lambda client: collect_one(
                        client, acc, store, public, lambda: remaining() - stop, phase
                    ),
                    20,
                )
            label = (
                "failed"
                if result["failed"]
                else "partial"
                if result["incomplete"]
                else "complete"
            )
            report["accounts"][ident] = {
                **result,
                "status": label,
                **({"attempts": phase["attempts"]} if phase else {}),
            }
        except Exception as err:
            label = "failed"
            report["accounts"][ident] = {
                "status": label,
                "reason": type(err).__name__,
                **phase,
            }
        report[label] += 1
    return report


def handler(event, context):
    import boto3
    from botocore.config import Config

    opts = Config(connect_timeout=5, read_timeout=12, retries={"total_max_attempts": 2})
    store = S3Store(boto3.client("s3", config=opts), os.environ["MAIL_BUCKET"])
    allowed = set(json.loads(os.environ["MAIL_ALLOW"]))
    public = os.environ["MAIL_PUBLIC_KEY"].encode()
    if event.get("mode") == "probe":
        # Exercises permissions and a recovery roundtrip without opening the secret.
        import vault

        root = vault.seal(
            public,
            [("probe/ok.txt", b"mailroom-probe-v1")],
            lambda name, b: store.create("probe/" + name, b),
        )
        return {"probe": root, "expected": len(allowed)}
    stamp = datetime.now(timezone(timedelta(hours=9)))
    marker = "state/day-" + stamp.date().isoformat()
    state, ver = store.read(marker)
    if state and state.get("started"):
        return {"skipped": "already invoked"}
    secret = boto3.client("secretsmanager", config=opts).get_secret_value(
        SecretId=os.environ["MAIL_SECRET"]
    )
    config = json.loads(secret["SecretString"])
    if not config:
        print("no_accounts")
        return {"expected": len(allowed), "configured": 0}
    ver = store.cas(marker, {"started": stamp.isoformat()}, ver)
    result = execute(
        config, allowed, public, store, context.get_remaining_time_in_millis
    )
    store.cas(marker, {"started": stamp.isoformat(), "result": result}, ver)
    print(json.dumps({k: v for k, v in result.items() if k != "accounts"}))
    return result
