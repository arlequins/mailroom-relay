import hashlib
import json
import time
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import cloud_job
import mail_health as health
from test_gmail import ACCOUNT, ADDRESS, GRANT, HASH, Mailbox
from test_relay import Memory

SOURCE = "sample@naver.com"
DAY = "2026-12-23"


class HealthTests(unittest.TestCase):
    def setUp(self):
        self.store = Memory()
        self.config = dict(
            accounts={ADDRESS: GRANT, SOURCE: "test-password"},
            public_key="mock",
            allowed=[HASH, hashlib.sha256(SOURCE.encode()).hexdigest()],
        )
        self.stamp = datetime.fromisoformat(DAY).replace(tzinfo=timezone.utc)
        self.report = dict(
            expected=2,
            configured=2,
            complete=1,
            partial=1,
            failed=0,
            accounts={ACCOUNT["id"]: dict(incomplete=1, status="partial")},
        )
        self.stream = health.stream_id(ACCOUNT)

    def test_expected_catchup_not_an_emergency(self):
        self.assertFalse(health.problems(self.report, dict(ready=1), 1))
        for flag in ("invalid", "failed", "deferred"):
            self.assertTrue(health.problems({**self.report, flag: 1}, dict(ready=1), 1))
        for delivery in [
            None,
            dict(ready=0),
            dict(ready=1, uncertain=1),
            dict(ready=1, failed=1),
        ]:
            self.assertTrue(health.problems(self.report, delivery, 1))

    def test_alert_pinned_redacted_once(self):
        smtp = Mock()
        with patch("forwarding.sender", return_value=nullcontext(smtp)):
            for pin, expected in [("wrong", False), (HASH, True), (HASH, False)]:
                self.assertEqual(
                    health.alert(self.config, self.store, pin, DAY, ["check"]), expected
                )
        smtp.send_message.assert_called_once()
        args, kwargs = smtp.send_message.call_args
        self.assertEqual(kwargs["to_addrs"], [ADDRESS])
        self.assertNotIn("test-password", args[0].as_string())
        self.assertNotIn(SOURCE, args[0].get_content())
        self.assertNotIn(ADDRESS, json.dumps(self.store.state))

    def test_timeout_never_duplicates(self):
        smtp = Mock()
        smtp.send_message.side_effect = TimeoutError()
        with patch("forwarding.sender", return_value=nullcontext(smtp)):
            for _ in range(2):
                self.assertFalse(
                    health.alert(self.config, self.store, HASH, DAY, ["check"])
                )
        smtp.send_message.assert_called_once()
        self.assertEqual(
            self.store.read("state/alerts/" + DAY)[0]["status"], "uncertain"
        )

    def test_read_only_inventory(self):
        key = "state/" + self.stream
        original = {
            "seen": [hashlib.sha256((self.stream + "/a").encode()).hexdigest()[:32]],
            "backfill": True,
        }
        self.store.cas(key, original, 0)
        reader = Mailbox()
        health.coverage(reader, ACCOUNT, self.store, time.monotonic() + 20)
        self.assertEqual(self.store.read(key)[0], original)
        self.assertEqual(reader.fetches, [])
        record = self.store.read("state/coverage/" + self.stream)[0]
        self.assertEqual(record["total"], 2)
        self.assertEqual(
            record["remaining"],
            [hashlib.sha256((self.stream + "/b").encode()).hexdigest()[:32]],
        )

    def test_error_never_in_email(self):
        smtp = Mock()
        with (
            patch("cloud_job.run", side_effect=RuntimeError("sensitive")),
            patch("forwarding.sender", return_value=nullcontext(smtp)),
        ):
            with self.assertRaises(RuntimeError):
                cloud_job.supervised(self.config, self.store, self.stamp, HASH)
        self.assertNotIn("sensitive", smtp.send_message.call_args.args[0].as_string())

    def test_no_duplicate_delivery_on_redeploy(self):
        self.store.cas(
            "state/day-" + DAY, {"started": "today", "result": self.report}, 0
        )
        self.store.cas("state/relay/day-" + DAY, {"result": dict(ready=1)}, 0)
        with (
            patch("mail_health.audit") as audit,
            patch("forwarding.dispatch") as dispatch,
            patch("mail_health.resume") as resume,
        ):
            self.assertTrue(
                cloud_job.supervised(self.config, self.store, self.stamp, HASH)[
                    "skipped"
                ]
            )
            audit.assert_called_once()
            dispatch.assert_not_called()
            resume.assert_not_called()

    def test_resume_finalizes_report(self):
        self.store.cas("state/" + self.stream, {"backfill": True, "seen": ["a"]}, 0)
        self.store.cas("state/day-" + DAY, {"result": self.report}, 0)

        def advance(*args):
            self.store.cas(
                "state/" + self.stream, {"backfill": False, "seen": ["a", "b"]}, 1
            )
            return dict(failed=0, incomplete=0)

        with (
            patch("cloud_job.run", return_value=dict(delivery=dict(ready=1))),
            patch("gmail_api.collect", side_effect=advance),
        ):
            res = cloud_job.supervised(self.config, self.store, self.stamp, HASH)
            self.assertEqual(res["partial"], 0)
            self.assertEqual(
                self.store.read("state/day-" + DAY)[0]["result"]["complete"], 2
            )
            self.assertNotIn("accounts", res)
