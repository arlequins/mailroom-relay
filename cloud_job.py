"""Daily Cloud Run archive and optional delivery with independent UTC+9 locks."""

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import forwarding
import gmail_api
import vault
from aws_job import execute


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


def run(config, store, stamp, pin):
    deadline = time.monotonic() + 1740
    result = collect(config, store, stamp)
    if not pin:
        return result
    day = stamp.date().isoformat()
    archive, _ = store.read("state/day-" + day)
    if not archive or "result" not in archive:
        return result
    key = "state/relay/day-" + day
    previous, version = store.read(key)
    if previous:
        return {**result, "delivery": previous.get("result", {"failed": 1})}
    lock = {"started": stamp.isoformat()}
    version = store.cas(key, lock, version)
    report = forwarding.dispatch(config, store, pin, deadline)
    store.cas(key, {**lock, "result": report}, version)
    return {**result, "delivery": report}


def main():
    from storage import CloudStore

    config = json.loads(Path(os.environ["MAIL_CONFIG"]).read_text(encoding="utf-8-sig"))
    result = run(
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
