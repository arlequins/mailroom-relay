import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import cloud_job
import vault
from test_relay import Memory


class CloudTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk, cls.pk = vault.make_pair()

    def setUp(self):
        self.store = Memory()
        self.conf = dict(public_key=self.pk.decode(), allowed=["test"], accounts={})
        self.now = datetime.now(timezone.utc)

    def test_empty_is_safe_and_probe_is_recoverable(self):
        for _ in range(2):
            self.assertEqual(
                cloud_job.collect(self.conf, self.store, self.now)["configured"], 0
            )
        self.assertEqual(len(self.store.state), 1)
        root = self.store.read("state/readiness")[0]["probe"]
        self.assertEqual(
            list(
                vault.unseal(
                    self.sk, root, lambda name: self.store.data["probe/" + name]
                )
            ),
            [("probe/check.txt", b"cloud-mailroom-v1")],
        )

    def test_lock_and_no_accounts_in_log(self):
        self.conf["accounts"] = {"example@invalid.example": "example"}
        with patch(
            "cloud_job.execute", return_value={"accounts": {"test": {}}, "failed": 1}
        ) as mock:
            self.assertEqual(
                cloud_job.collect(self.conf, self.store, self.now), {"failed": 1}
            )
            self.assertTrue(
                cloud_job.collect(self.conf, self.store, self.now)["skipped"]
            )
            mock.assert_called_once()
