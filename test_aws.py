import hashlib
import unittest
from contextlib import nullcontext
from unittest.mock import Mock

import aws_job
import vault
from test_relay import RAW, Inbox, Memory


class TestWorker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, cls.public = vault.make_pair()

    def setUp(self):
        self.store = Memory()
        self.address = "example@gmail.com"
        self.allowed = {hashlib.sha256(self.address.encode()).hexdigest()}
        self.box = Inbox()
        self.box.login = Mock()
        self.connect = Mock(return_value=nullcontext(self.box))

    def run_once(self, config, remaining=lambda: 900000):
        return aws_job.execute(
            config, self.allowed, self.public, self.store, remaining, self.connect
        )

    def test_no_login_for_empty_or_unapproved_accounts(self):
        self.assertEqual(self.run_once({})["configured"], 0)
        self.assertEqual(
            self.run_once({"other@gmail.com": "demo", self.address: " "})["invalid"], 2
        )
        forbidden = "example@untrusted.invalid"
        with self.assertRaises(ValueError):
            aws_job.account_for(
                forbidden, "demo", {hashlib.sha256(forbidden.encode()).hexdigest()}
            )
        self.connect.assert_not_called()

    def test_non_google_imap_logins_preserve_archive_address(self):
        for domain, host in [
            ("hanmail.net", "imap.daum.net"),
            ("daum.net", "imap.daum.net"),
            ("naver.com", "imap.naver.com"),
            ("icloud.com", "imap.mail.me.com"),
        ]:
            email = "reader@" + domain
            allowed = {hashlib.sha256(email.encode()).hexdigest()}
            account = aws_job.account_for(email, "example", allowed)
            self.assertEqual(
                (account["host"], account["username"], account["email"]),
                (host, "reader", email),
            )

    def test_low_time_defers_before_login(self):
        result = self.run_once({self.address: "demo"}, lambda: 20000)
        self.assertEqual(result["deferred"], 1)
        self.connect.assert_not_called()

    def test_pause_and_resume_encrypted_archive(self):
        config = {self.address: "de mo"}
        # Enough time to select the mailbox but not to fetch the first batch.
        times = iter([900000, 900000, 900000, 900000, 50000])
        result = self.run_once(config, lambda: next(times, 40000))
        self.assertEqual(result["partial"], 1)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(self.run_once(config)["complete"], 1)
        self.box.login.assert_called_with(self.address, "demo")
        data = self.store.data
        before = len(data)
        self.assertEqual(self.run_once(config)["complete"], 1)
        self.assertEqual(len(data), before)

        def fetch(h):
            return data[f"objects/{h[:2]}/{h}.bin"]

        messages = []
        for k, v in data.items():
            self.assertNotIn(RAW, v)
            if k.startswith("snapshots/"):
                messages.extend(
                    body
                    for name, body in vault.unseal(
                        self.private, v.decode().strip(), fetch
                    )
                    if name.endswith(".eml")
                )
        self.assertEqual(messages, [RAW, RAW])

    def test_login_failure_does_not_log_credentials(self):
        self.box.login.side_effect = ValueError("sensitive detail")
        report = self.run_once({self.address: "demo"})
        self.assertEqual(report["failed"], 1)
        self.assertNotIn("sensitive detail", str(report))
        self.assertNotIn(self.address, str(report))
