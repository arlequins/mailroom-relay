import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import relay
import vault
from rules import classify

SENDER = "robot@example.org"
RAW = (
    b"From: robot@example.org\r\nSubject: Payment due\r\n\r\nConfidential body \xff\r\n"
)
POLICY = {
    "matches": [
        {"category": "billing", "senders": [SENDER], "subjects": ["payment due"]}
    ]
}
ACCOUNT = {
    "id": "demo",
    "email": "reader@example.org",
    "notify": True,
    "host": "imap.example.org",
    "username": "reader",
    "password": "fake",
}


class Memory:
    def __init__(self):
        self.data = {}
        self.state = {}

    def create(self, k, b):
        if k in self.data:
            raise ValueError("duplicate")
        self.data[k] = b

    def read(self, k):
        return self.state.get(k, (None, 0))

    def cas(self, k, s, v):
        if self.read(k)[1] != v:
            raise ValueError("concurrent update")
        self.state[k] = (json.loads(json.dumps(s)), v + 1)
        return v + 1


class Inbox:
    validity = 12

    def __init__(self):
        self.mail = {1: RAW, 3: RAW}

    def list_folders(self):
        return [((), "/", "INBOX")]

    def select_folder(self, name, readonly):
        if not readonly:
            raise AssertionError()
        return {
            b"UIDVALIDITY": self.validity,
            b"UIDNEXT": max(self.mail, default=0) + 1,
        }

    def search(self, criteria):
        return list(self.mail)

    def fetch(self, ids, items):
        if items == ["RFC822.SIZE"]:
            return {i: {b"RFC822.SIZE": len(self.mail[i])} for i in ids}
        if items != ["BODY.PEEK[]"]:
            raise AssertionError()
        return {i: {b"BODY[]": self.mail[i]} for i in ids}


class TestRelay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk, cls.pk = vault.make_pair()

    def setUp(self):
        self.box = Inbox()
        self.store = Memory()

    def collect(self, **kw):
        return relay.collect(self.box, {**ACCOUNT, **kw}, self.store, self.pk, POLICY)

    def test_baseline_then_new_message_and_replay(self):
        self.assertEqual(self.collect(), [])
        self.box.mail[9] = RAW
        key, status, v = self.collect()[0]
        self.assertEqual(status["pending"], {"billing": 1})
        before = len(self.store.data)
        self.assertEqual(self.collect()[0][1]["pending"], {"billing": 1})
        self.assertEqual(len(self.store.data), before)
        self.store.cas(key, {**status, "pending": {}}, v)
        self.assertEqual(self.collect(), [])

    def test_live_before_backfill(self):
        self.box.mail = {i: RAW for i in range(1, 110)}
        self.collect(batches=1)
        self.box.mail[120] = RAW
        _, s, _ = self.collect(batches=1)[0]
        self.assertEqual(
            (s["uid"], s["history"], s["pending"]), (120, 40, {"billing": 1})
        )

    def test_uid_reset(self):
        self.collect()
        self.box.validity = 90
        self.box.mail = {8: RAW}
        self.assertEqual(self.collect(), [])
        self.assertEqual(next(iter(self.store.state.values()))[0]["validity"], 90)

    def test_write_failure_keeps_cursor(self):
        self.collect()
        self.box.mail[10] = RAW
        with patch.object(self.store, "create", side_effect=OSError):
            with self.assertRaises(OSError):
                self.collect()
        self.assertEqual(next(iter(self.store.state.values()))[0]["uid"], 3)
        self.assertEqual(self.collect()[0][1]["uid"], 10)

    def test_stale_writer(self):
        self.collect()
        with self.assertRaises(ValueError):
            self.store.cas(next(iter(self.store.state)), {}, 0)

    def test_restore_bytes_and_corruption(self):
        self.collect()
        self.assertFalse(
            any(b"Confidential body" in b for b in self.store.data.values())
        )
        with TemporaryDirectory() as d:
            p = Path(d)
            for name, data in self.store.data.items():
                (p / name).parent.mkdir(parents=True, exist_ok=True)
                (p / name).write_bytes(data)
            self.assertEqual(vault.restore(p, self.sk, p / "out")[0], 3)
            self.assertEqual(
                [s.read_bytes() for s in (p / "out").rglob("*.eml")], [RAW, RAW]
            )
            next((p / "objects").rglob("*.bin")).write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                vault.restore(p, self.sk)

    def test_path_escape(self):
        for name in ["../escape", "/root", "C:/file", "a\\b", "x/../y"]:
            with self.assertRaises(ValueError):
                vault.safe(name)

    def test_digest_has_no_content(self):
        self.collect()
        self.box.mail[7] = RAW
        with patch("smtplib.SMTP_SSL") as smtp:
            relay.send_digest(
                {"smtp": {**ACCOUNT, "port": 465}, "recipient": "inbox@example.org"},
                self.collect(),
            )
            args = smtp.return_value.send_message.call_args
            self.assertEqual(args.kwargs["to_addrs"], ["inbox@example.org"])
            for v in ["robot@example.org", "Payment due", "Confidential body"]:
                self.assertNotIn(v, str(args.args[0]))

    def test_exact_sender_and_noise(self):
        self.assertEqual(classify(RAW, POLICY), "billing")
        for raw in [
            RAW.replace(b"example.org", b"example.org.evil"),
            b"List-Unsubscribe: mailto:sales@example.org\r\n" + RAW,
            b"X-Mailroom-Digest: 1\r\n" + RAW,
            RAW.replace(b"due", b"due verification code"),
            RAW.replace(b"due", b"due newsletter"),
        ]:
            self.assertIsNone(classify(raw, POLICY))

    def test_untrusted_body(self):
        self.assertIsNone(
            classify(
                b"From: robot@example.org\r\nSubject: Hi\r\n\r\nPayment due", POLICY
            )
        )

    def test_replies(self):
        self.assertEqual(
            classify(
                b"From: friend@example.org\r\nSubject: Re: Hello\r\nIn-Reply-To: <msg@example.org>\r\n\r\n",
                {"include_replies": True},
            ),
            "personal",
        )

    def test_source_without_notifications(self):
        self.collect()
        self.box.mail[5] = RAW
        self.assertEqual(self.collect(notify=False), [])

    def test_opt_in_preview_is_header_only_and_masks_long_numbers(self):
        self.collect()
        self.box.mail[5] = RAW
        pending = self.collect()
        data = {
            5: {
                b"BODY[HEADER.FIELDS (FROM SUBJECT)]": b"From: robot@example.org\r\nSubject: Payment due 987654 at https://example.org\r\n\r\n"
            }
        }
        with patch.object(self.box, "fetch", return_value=data) as fetch:
            self.assertEqual(relay.previews(self.box, pending, []), [])
            lines = relay.previews(self.box, pending, ["billing"])
            fetch.assert_called_once_with(
                [5], ["BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]"]
            )
        self.assertIn("Payment due", lines[0])
        self.assertNotIn("987654", lines[0])
        self.assertNotIn("https:", lines[0])

    def test_large_message_is_not_silently_skipped(self):
        with patch.object(
            self.box, "fetch", return_value={1: {b"RFC822.SIZE": 70 * 1024**2}}
        ):
            with self.assertRaises(ValueError):
                self.collect()
        self.assertEqual(next(iter(self.store.state.values()))[0]["history"], 0)
