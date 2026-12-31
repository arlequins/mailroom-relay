import smtplib
import unittest
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from unittest.mock import Mock, patch

import cloud_job
import forwarding as f
import relay
from test_relay import Memory

TARGET = "reader@gmail.com"
SOURCE = "test@naver.com"
PIN = relay.digest(TARGET.encode())
ACC = dict(id="a", email=SOURCE)
RAW = b"From: friend@example.org\r\nSubject: Hello\r\nTo: test@naver.com\r\nBcc: outsider@example.org\r\nMessage-ID: <id@example.org>\r\n\r\nHello"


class PreviewTest(unittest.TestCase):
    def test_html_only_mixed_roundtrip(self):
        from email.message import EmailMessage

        msg = EmailMessage()
        msg["From"] = "sender@example.org"
        msg.set_content(
            "<html><head><style>noise</style></head><body>"
            '<div style="display: none"><div>hidden</div></div>'
            "<p>안내 &amp; 확인<br>기한</p><table><tr><td>신청</td><td>방법</td></tr></table>"
            '<script>script</script><a href="https://example.org">열기</a>'
            '<img src="https://example.org/pixel"></body></html>',
            subtype="html",
        )
        msg.make_mixed()
        msg.add_attachment("irrelevant", filename="other.txt")
        raw = msg.as_bytes()
        out = f.wrap(raw, msg, SOURCE, TARGET, "sample")
        parsed = BytesParser(policy=policy.default).parsebytes(out.as_bytes())
        text = parsed.get_body(("plain",)).get_content().replace("\r\n", "\n")
        self.assertIn("안내 & 확인\n기한\n신청 방법\n열기", text)
        for bad in ("noise", "hidden", "script", "https://", "irrelevant"):
            self.assertNotIn(bad, text)
        direct, original = parsed.iter_attachments()
        self.assertEqual(direct.get_filename(), "other.txt")
        self.assertEqual(direct.get_payload(decode=True), b"irrelevant\n")
        self.assertEqual(original.get_filename(), "original.eml")
        self.assertEqual(original.get_payload(decode=True), raw)

    def test_plain_preferred_and_empty_plain_fallback(self):
        from email.message import EmailMessage

        for plain, expected in [("안녕", "안녕"), ("  ", "안내")]:
            msg = EmailMessage()
            msg.set_content(plain)
            msg.add_alternative("<p>안내</p>", subtype="html", charset="euc-kr")
            self.assertEqual(f.body_preview(msg), expected)

    def test_empty_and_long_notice(self):
        from email.message import EmailMessage

        msg = EmailMessage()
        msg.set_content('<img src="https://example.org/image">', subtype="html")
        self.assertIn("원본 계정", f.body_preview(msg))
        msg.set_content("a" * 13000)
        self.assertIn("이후 내용", f.body_preview(msg))


class ForwardTest(unittest.TestCase):
    def setUp(self):
        self.store = Memory()
        self.smtp = Mock()
        self.config = dict(
            accounts={
                TARGET: dict(client_id="x", client_secret="x", refresh_token="x"),
                SOURCE: "demo",
            },
            allowed=[PIN, relay.digest(SOURCE.encode())],
        )

    def test_only_pinned_oauth_target(self):
        self.assertEqual(f.routes(self.config, ""), (None, []))
        self.assertEqual(f.routes(self.config, PIN)[0], TARGET)
        self.assertEqual(len(f.routes(self.config, PIN)[1]), 1)
        with self.assertRaises(ValueError):
            f.routes(self.config, self.config["allowed"][1])

    def test_filter(self):
        for extra in [
            b"List-Id: list",
            b"X-Mailroom-Relay: 1",
            b"List-Unsubscribe: <url>",
            b"Precedence: bulk",
            b"From: another@example.org",
        ]:
            self.assertEqual(
                f.deliver(self.store, self.smtp, extra + b"\r\n" + RAW, ACC, TARGET),
                "filtered",
            )
        for raw in [
            RAW.replace(b"Hello", b"Weekly newsletter"),
            RAW.replace(b"example.org", b"account.netflix.com"),
            RAW.replace(b"friend@example.org", TARGET.encode()),
        ]:
            self.assertEqual(
                f.deliver(self.store, self.smtp, raw, ACC, TARGET), "filtered"
            )
        for subject in f.APPLE_NATIVE:
            msg = BytesParser(policy=policy.default).parsebytes(
                RAW.replace(b"Hello", subject.encode())
            )
            self.assertFalse(f.eligible(msg, "icloud.com", TARGET))
        self.smtp.send_message.assert_not_called()

    def test_only_original_attachment_no_recipient_injection(self):
        for expected in ("sent", "duplicate"):
            self.assertEqual(
                f.deliver(self.store, self.smtp, RAW, ACC, TARGET), expected
            )
        args, kwargs = self.smtp.send_message.call_args
        self.assertEqual(kwargs, dict(from_addr=SOURCE, to_addrs=[TARGET]))
        self.assertIsNone(args[0]["Bcc"])
        self.assertEqual(next(args[0].iter_attachments()).get_payload(decode=True), RAW)
        self.assertNotIn("Hello", str(self.store.state))
        self.smtp.send_message.assert_called_once()

    def test_rejection_retry_and_unknown_acceptance(self):
        self.smtp.send_message.side_effect = [
            smtplib.SMTPDataError(451, b"busy"),
            TimeoutError(),
        ]
        for exc in [smtplib.SMTPDataError, TimeoutError]:
            with self.assertRaises(exc):
                f.deliver(self.store, self.smtp, RAW, ACC, TARGET)
        self.assertEqual(
            f.deliver(self.store, self.smtp, RAW, ACC, TARGET), "uncertain"
        )
        self.assertEqual(self.smtp.send_message.call_count, 2)

    def test_backfill_skipped_and_source_read_only(self):
        key = "state/a-" + relay.digest(b"INBOX")[:24]
        client = Mock()
        client.select_folder.return_value = {b"UIDVALIDITY": 2}
        client.search.return_value = [4, 5, 6]
        client.fetch.return_value = {5: {b"BODY[]": RAW}}
        stats = dict(sent=0, baselines=0)
        for i, (uid, valid) in enumerate([(4, 2), (5, 2), (5, 2), (8, 3)]):
            self.store.cas(key, dict(uid=uid, validity=valid), i)
            f.scan(
                self.store, ACC, "INBOX", client, self.smtp, TARGET, stats, float("inf")
            )
        self.assertEqual(stats, dict(sent=1, baselines=2))
        client.select_folder.assert_called_once_with("INBOX", readonly=True)
        client.fetch.assert_called_once_with([5], ["BODY.PEEK[]"])

    def test_archive_already_done_delivery_once(self):
        now = datetime.now(timezone.utc)
        self.config["public_key"] = "demo"
        self.store.cas(
            "state/day-" + now.date().isoformat(), dict(started="today", result={}), 0
        )
        with patch("forwarding.dispatch", return_value={"sent": 1}) as mock:
            for _ in range(2):
                self.assertEqual(
                    cloud_job.run(self.config, self.store, now, PIN)["delivery"][
                        "sent"
                    ],
                    1,
                )
            mock.assert_called_once()
