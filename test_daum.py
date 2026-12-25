import time
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from unittest.mock import Mock, patch

from imapclient.exceptions import LoginError

import aws_job
import cloud_job
import forwarding
import relay
import vault
from test_gmail import ADDRESS, GRANT, HASH
from test_relay import Inbox, Memory

SOURCE = "demo@hanmail.net"
ID = relay.digest(SOURCE.encode())
STAMP = datetime(2026, 1, 1, tzinfo=timezone.utc)


class DaumTests(unittest.TestCase):
    def setUp(self):
        _, self.pub = vault.make_pair()
        self.box = Inbox()
        self.box.login = Mock()
        self.store = Memory()
        self.config = dict(
            accounts={ADDRESS: GRANT, SOURCE: "demo"},
            allowed=[HASH, ID],
            public_key=self.pub.decode(),
        )
        self.conn = Mock(return_value=nullcontext(self.box))
        sleeper = patch("aws_job.time.sleep")
        self.sleep = sleeper.start()
        self.addCleanup(sleeper.stop)

    def collect(self):
        return aws_job.execute(
            {SOURCE: "demo"}, {ID}, self.pub, self.store, lambda: 200000, self.conn
        )["accounts"][ID[:24]]

    def test_new_connection_after_timeout(self):
        self.conn.side_effect = [TimeoutError(), nullcontext(self.box)]
        self.assertEqual(self.collect()["attempts"], 2)
        self.assertEqual(self.conn.call_args.kwargs["timeout"].read, 45)
        self.assertEqual(self.box.login.call_count, 1)
        self.sleep.assert_called_once_with(3)

    def test_folder_read_timeout_recovers(self):
        bad = Mock()
        bad.list_folders.return_value = self.box.list_folders()
        bad.select_folder.side_effect = TimeoutError()
        self.conn.side_effect = [nullcontext(bad), nullcontext(self.box)]
        self.assertEqual(self.collect()["status"], "complete")
        self.assertEqual(self.conn.call_count, 2)

    def test_stuck_server_stops_and_reports_phase(self):
        self.box.login.side_effect = TimeoutError("private")
        result = self.collect()
        self.assertEqual(
            result,
            dict(
                status="failed", reason="TimeoutError", stage="imap_login", attempts=3
            ),
        )
        self.assertEqual(self.sleep.call_count, 2)

    def test_bad_password_never_retried(self):
        self.box.login.side_effect = LoginError("private")
        self.assertEqual(self.collect()["reason"], "LoginError")
        self.assertEqual(self.conn.call_count, 1)

    def test_no_reconnect_without_budget(self):
        self.conn.side_effect = TimeoutError()
        result = aws_job.execute(
            {SOURCE: "demo"}, {ID}, self.pub, self.store, lambda: 75000, self.conn
        )
        self.assertEqual(result["failed"], 1)
        self.assertEqual(self.conn.call_count, 1)

    def test_forwarding_reconnect(self):
        with (
            patch(
                "forwarding.IMAPClient",
                side_effect=[TimeoutError(), nullcontext(self.box)],
            ),
            patch("forwarding.sender", return_value=nullcontext(Mock())),
        ):
            result = forwarding.dispatch(
                self.config, self.store, HASH, time.monotonic() + 600
            )
        self.assertEqual((result["ready"], result["daum_attempts"]), (1, 2))

    def test_timeout_during_send_never_retried(self):
        stream = ID[:24] + "-" + relay.digest(b"INBOX")[:24]
        self.store.cas("state/" + stream, dict(validity=12, uid=3), 0)
        self.store.cas("state/relay/folder-" + stream, dict(validity=12, uid=0), 0)
        smtp = Mock()
        smtp.send_message.side_effect = TimeoutError("private")
        with (
            patch("forwarding.IMAPClient", self.conn),
            patch("forwarding.sender", return_value=nullcontext(smtp)),
            patch("forwarding.eligible", return_value=True),
        ):
            result = forwarding.dispatch(
                self.config, self.store, HASH, time.monotonic() + 600
            )
            self.assertEqual(self.conn.call_count, 1)
            self.assertEqual(result["daum_error"]["stage"], "send")
            second = forwarding.dispatch(
                self.config, self.store, HASH, time.monotonic() + 600
            )
            self.assertEqual(second["uncertain"], 1)
            smtp.send_message.assert_called_once()

    def test_same_day_repair_only_once_preserves_gmail_and_sent_totals(self):
        key = "state/day-2026-01-01"
        gmail = dict(status="complete")
        report = dict(
            configured=2,
            expected=2,
            complete=1,
            partial=0,
            failed=1,
            accounts={
                HASH[:24]: gmail,
                ID[:24]: dict(status="failed", reason="TimeoutError"),
            },
        )
        self.store.cas(key, dict(started="today", result=report), 0)
        self.store.cas(
            "state/relay/day-2026-01-01",
            dict(result=dict(ready=0, failed=1, sent=2)),
            0,
        )
        with (
            patch(
                "cloud_job.execute",
                return_value=dict(accounts={ID[:24]: dict(status="complete")}),
            ) as run,
            patch(
                "forwarding.dispatch", return_value=dict(sent=1, ready=1, failed=0)
            ) as dispatch,
        ):
            for _ in range(2):
                result = cloud_job.run(self.config, self.store, STAMP, HASH)
                self.assertEqual(result["delivery"]["sent"], 3)
            dispatch.assert_called_once()
            run.assert_called_once()
            self.assertEqual(list(run.call_args.args[0]), [SOURCE])
        fixed = self.store.read(key)[0]["result"]
        self.assertEqual(fixed["accounts"][HASH[:24]], gmail)
        self.assertEqual((fixed["complete"], fixed["failed"]), (2, 0))
