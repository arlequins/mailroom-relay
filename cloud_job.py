"""Daily Cloud Run archive and optional delivery with independent UTC+9 locks."""

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import forwarding
import gmail_api
import mail_health
import vault
from aws_job import DAUM, execute


def collect(config, store, stamp, timer=time.monotonic):
    public = config["public_key"].encode()
    allowed = set(config["allowed"])
    accounts = config["accounts"]
    if not allowed or not isinstance(accounts, dict):
        raise ValueError("invalid configuration")
    if not accounts:
        key = "state/readiness"
        state, generation = store.read(key)
        if not state:
            root = vault.seal(
                public,
                [("probe/check.txt", b"cloud-mailroom-v1")],
                lambda name, data: store.create("probe/" + name, data),
            )
            state = {"probe": root}
        store.cas(
            key,
            {
                **state,
                "checked": stamp.isoformat(),
                "configured": 0,
                "expected": len(allowed),
            },
            generation,
        )
        return {"configured": 0, "expected": len(allowed)}
    key = "state/day-" + stamp.date().isoformat()
    state, generation = store.read(key)
    if state and state.get("started"):
        return {"skipped": True}
    lock = {"started": stamp.isoformat()}
    generation = store.cas(key, lock, generation)
    deadline = timer() + 1680
    result = execute(
        accounts,
        allowed,
        public,
        store,
        lambda: int((deadline - timer()) * 1000),
        gmail=gmail_api.collect,
    )
    store.cas(key, {**lock, "result": result}, generation)
    return {k: v for k, v in result.items() if k != "accounts"}


def repair_daum(
    config, store, stamp, pin, deadline, archive, archive_version, previous, version
):
    """On a same-day rerun recover a failed Daum collection once, retaining both reports."""
    report = archive["result"]
    delivery = previous["result"]
    if not report.get("failed") or delivery.get("uncertain"):
        return delivery
    _, sources = forwarding.routes(config, pin)
    failed = [
        acc
        for acc in sources
        if acc["email"].split("@")[1] in DAUM
        and report.get("accounts", {}).get(acc["id"], {}).get("status") == "failed"
        and report["accounts"][acc["id"]].get("reason")
        in {
            "TimeoutError",
            "ConnectionResetError",
            "ConnectionAbortedError",
            "BrokenPipeError",
            "abort",
        }
    ]
    if not failed:
        return delivery
    day = stamp.date().isoformat()
    key = "state/repair/daum-" + day
    old, gen = store.read(key)
    if old:
        return delivery
    record = {
        "started": stamp.isoformat(),
        "original": [report["accounts"][acc["id"]] for acc in failed],
        "delivery": delivery,
    }
    gen = store.cas(key, record, gen)
    retry = execute(
        {acc["email"]: acc["password"] for acc in failed},
        set(config["allowed"]),
        config["public_key"].encode(),
        store,
        lambda: int((deadline - time.monotonic()) * 1000),
    )
    restored = 0
    for ident, row in retry["accounts"].items():
        if row["status"] in ("partial", "complete"):
            restored += 1
            report["failed"] -= 1
            report[row["status"]] += 1
        report["accounts"][ident] = row
    store.cas("state/day-" + day, archive, archive_version)
    if restored:
        # Earlier versions stored only aggregate relay counts. Recheck the pinned
        # routes from their saved UID cursors; send markers remain authoritative.
        refreshed = forwarding.dispatch(config, store, pin, deadline)
        for name in ("sent", "duplicate", "filtered", "baselines"):
            refreshed[name] = refreshed.get(name, 0) + delivery.get(name, 0)
        delivery = refreshed
        store.cas("state/relay/day-" + day, {**previous, "result": delivery}, version)
    store.cas(key, {**record, "restored": restored, "finished": True}, gen)
    return delivery


def run(config, store, stamp, pin):
    deadline = time.monotonic() + 1740
    result = collect(config, store, stamp)
    if not pin:
        return result
    day = stamp.date().isoformat()
    archive, archive_version = store.read("state/day-" + day)
    if not archive or "result" not in archive:
        return result
    key = "state/relay/day-" + day
    previous, version = store.read(key)
    if previous:
        if result.get("skipped") and previous.get("result") and archive.get("result"):
            delivery = repair_daum(
                config,
                store,
                stamp,
                pin,
                deadline,
                archive,
                archive_version,
                previous,
                version,
            )
            return {**result, "delivery": delivery}
        return {**result, "delivery": previous.get("result", {"failed": 1})}
    lock = {"started": stamp.isoformat()}
    version = store.cas(key, lock, version)
    report = forwarding.dispatch(config, store, pin, deadline)
    store.cas(key, {**lock, "result": report}, version)
    return {**result, "delivery": report}


def supervised(config, store, stamp, pin):
    day = stamp.date().isoformat()
    start = time.monotonic()
    try:
        result = run(config, store, stamp, pin)
        if not pin or not config["accounts"]:
            return result
        key = "state/day-" + day
        archive, version = store.read(key)
        report = (archive or {}).get("result")
        if result.get("skipped") and not report:
            # A concurrent invocation can still own the daily lock.
            return result
        _, sources = forwarding.routes(config, pin)
        issues = mail_health.problems(report, result.get("delivery"), len(sources))
        if not issues and report["partial"]:
            if result.get("skipped"):
                # A same-day deployment may verify coverage but must not replay delivery.
                mail_health.audit(config, store, report, start + 420)
            else:
                mail_health.resume(config, store, report, start + 1650)
                store.cas(key, archive, version)
                result.update({k: v for k, v in report.items() if k != "accounts"})
        if issues:
            result["failed"] = max(1, result.get("failed", 0))
            result["alerted"] = mail_health.alert(config, store, pin, day, issues)
        return result
    except Exception:
        try:
            mail_health.alert(
                config, store, pin, day, ["메일 수집 또는 전달 작업이 중단됐습니다."]
            )
        except Exception as alert_error:
            print("alert_failed", type(alert_error).__name__)
        raise


def main():
    from storage import CloudStore

    config = json.loads(Path(os.environ["MAIL_CONFIG"]).read_text(encoding="utf-8-sig"))
    result = supervised(
        config,
        CloudStore(os.environ["MAIL_BUCKET"]),
        datetime.now(timezone(timedelta(hours=9))),
        os.getenv("RELAY_TARGET_SHA256"),
    )
    print(json.dumps(result))
    return int(
        bool(
            result.get("failed")
            or result.get("invalid")
            or result.get("delivery", {}).get("failed")
        )
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print("archive_failed", type(error).__name__)
        raise SystemExit(1) from None
