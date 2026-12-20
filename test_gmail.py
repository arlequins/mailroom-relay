import base64
import hashlib
import json
import unittest
from unittest.mock import Mock, patch

from google.auth.exceptions import RefreshError

import aws_job
import connect_gmail as link
import gmail_api as api
import vault
from test_relay import RAW, Memory

ADDRESS = "example@gmail.com"
HASH = hashlib.sha256(ADDRESS.encode()).hexdigest()
ACCOUNT = dict(email=ADDRESS, id=HASH[:24])
GRANT = dict(client_id="desktop", client_secret="client", refresh_token="private-token")


class Mailbox:
    def __init__(self):
        self.history = "7"
        self.added = []
        self.expired = False
        self.calls = []
        self.fetches = []

    def profile(self, expected):
        return {"emailAddress": expected, "historyId": self.history}

    def get(self, path, **params):
        self.calls.append((path, params))
        if path == "messages":
            assert params["includeSpamTrash"] == "true"
            if params.get("pageToken") == "next":
                return {"messages": [{"id": "b"}, {"id": "a"}]}
            return {"messages": [{"id": "a"}], "nextPageToken": "next"}
        if path == "history":
            if self.expired:
                raise api.Missing()
            return {
                "history": [
                    {"messagesAdded": [{"message": {"id": mid}} for mid in self.added]}
                ]
            }
        assert path.startswith("messages/") and params["format"] == "raw"
        mid = path.split("/")[-1]
        self.fetches.append(mid)
        if mid == "deleted":
            raise api.Missing()
        return {"id": mid, "raw": base64.urlsafe_b64encode(RAW).decode().rstrip("=")}


class GmailTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk, cls.pk = vault.make_pair()

    def setUp(self):
        self.box = Mailbox()
        self.store = Memory()

    def run_sync(self, remaining=lambda: 120000):
        return api.sync(self.box, ACCOUNT, self.store, self.pk, remaining)

    def test_history_duplicates_expiry_and_restore(self):
        self.assertEqual(self.run_sync()["incomplete"], 0)
        self.box.history = "10"
        self.box.added = ["a", "c", "c", "deleted"]
        self.assertEqual(self.run_sync()["vanished"], 1)
        self.assertIn(
            (
                "history",
                dict(startHistoryId="7", historyTypes="messageAdded", maxResults=500),
            ),
            self.box.calls,
        )
        self.box.expired = True
        self.run_sync()
        self.assertEqual(self.box.fetches, ["a", "b", "c", "deleted"])
        self.assertEqual(sum(path == "messages" for path, _ in self.box.calls), 4)
        data = self.store.data
        messages = []
        for key, body in data.items():
            self.assertNotIn(RAW, body)
            if key.startswith("snapshots/"):
                for name, raw in vault.unseal(
                    self.sk,
                    body.decode().strip(),
                    lambda n: data[f"objects/{n[:2]}/{n}.bin"],
                ):
                    self.assertRegex(
                        name,
                        r"^mail/[a-f0-9]{24}-[a-f0-9]{24}/1/(folder\.json|[1-9]\d*\.eml)$",
                    )
                    if name.endswith(".eml"):
                        messages.append(raw)
                    else:
                        self.assertEqual(json.loads(raw)["account"], ADDRESS)
        self.assertEqual(messages, [RAW] * 3)
        self.assertNotIn(ADDRESS, str(self.store.state))

    def test_new_before_backfill_after_timeout(self):
        self.assertEqual(
            self.run_sync(lambda: 120000 if not self.box.fetches else 30000)[
                "incomplete"
            ],
            1,
        )
        self.box.added = ["new"]
        self.run_sync()
        self.assertEqual(self.box.fetches, ["a", "new", "b"])

    def test_failed_snapshot_keeps_old_cursor(self):
        self.run_sync()
        self.box.history = "15"
        self.box.added = ["z"]
        with patch.object(self.store, "create", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.run_sync()
        self.assertEqual(next(iter(self.store.state.values()))[0]["history"], "7")
        self.run_sync()
        self.assertEqual(self.box.fetches[-2:], ["z", "z"])

    def test_no_imap_fallback_or_secret_leak(self):
        mock = Mock()
        with patch.object(
            api,
            "AuthorizedSession",
            side_effect=RefreshError("private-token", {"error": "invalid_grant"}),
        ):
            report = aws_job.execute(
                {ADDRESS: GRANT, "other@gmail.com": GRANT},
                {HASH},
                self.pk,
                self.store,
                lambda: 900000,
                mock,
                gmail=api.collect,
            )
        mock.assert_not_called()
        self.assertEqual(report["invalid"], 1)
        self.assertEqual(report["accounts"][ACCOUNT["id"]]["reason"], "Reauthorize")
        self.assertNotIn(ADDRESS, str(report))
        self.assertNotIn("private-token", str(report))
        with self.assertRaises(ValueError):
            aws_job.account_for(ADDRESS, GRANT, {HASH})
        with self.assertRaises(ValueError):
            aws_job.account_for(
                ADDRESS, {**GRANT, "token_uri": "bad"}, {HASH}, allow_oauth=True
            )

    def test_read_only_and_wrong_identity(self):
        self.assertEqual(api.credentials(GRANT).scopes, [api.SCOPE])
        reader = api.Reader(Mock())
        with patch.object(
            reader, "get", return_value={"emailAddress": "other@gmail.com"}
        ):
            with self.assertRaises(ValueError):
                reader.profile(ADDRESS)

    def test_enroll_without_overwriting_other_entries(self):
        secret = Mock()
        config = dict(
            public_key="key",
            allowed=[HASH],
            accounts={"another@example.org": "existing"},
        )
        secret.read.return_value = ("v1", config)
        with patch.object(link, "authorize", return_value=GRANT) as auth:
            with self.assertRaises(ValueError):
                link.enroll(secret, {}, "other@gmail.com")
            link.enroll(secret, {}, ADDRESS)
            link.enroll(secret, {}, ADDRESS)
            auth.assert_called_once()
        secret.write.assert_called_once_with("v1", config)
        self.assertEqual(
            config["accounts"], {"another@example.org": "existing", ADDRESS: GRANT}
        )

    def test_changed_secret_rejected(self):
        secret = link.Secret("example-project", "admin@example.org")
        with patch.object(secret, "request", return_value={"name": "v3"}) as request:
            with self.assertRaises(ValueError):
                secret.write("v2", {})
            request.assert_called_once_with("GET", "/versions/latest")

    def test_loopback_pkce_and_offline(self):
        client = dict(
            auth_uri="https://accounts.google.com/o/oauth2/auth",
            token_uri=api.TOKEN_URI,
            client_id="desktop",
            client_secret="client",
        )
        with (
            patch.object(link.InstalledAppFlow, "from_client_config") as init,
            patch.object(api.Reader, "profile") as profile,
        ):
            flow = init.return_value
            flow.run_local_server.return_value = Mock(
                refresh_token="private-token", granted_scopes=[api.SCOPE]
            )
            self.assertEqual(link.authorize(client, ADDRESS), GRANT)
            profile.assert_called_once_with(ADDRESS)
            self.assertTrue(init.call_args.kwargs["autogenerate_code_verifier"])
            args = flow.run_local_server.call_args.kwargs
            self.assertEqual(
                (args["host"], args["access_type"], args["include_granted_scopes"]),
                ("127.0.0.1", "offline", "false"),
            )
