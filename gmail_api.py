"""Read-only Gmail access. OAuth grants stay in the mounted secret."""

import base64
import hashlib
import json
import re
import time

from google.auth.exceptions import RefreshError
from google.auth.transport.requests import AuthorizedSession
from google.oauth2.credentials import Credentials

import vault

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
TOKEN_URI = "https://oauth2.googleapis.com/token"
BASE = "https://gmail.googleapis.com/gmail/v1/users/me/"


class Reauthorize(Exception):
    pass


class Missing(Exception):
    pass


def credentials(grant):
    return Credentials(
        None,
        refresh_token=grant["refresh_token"],
        token_uri=TOKEN_URI,
        client_id=grant["client_id"],
        client_secret=grant["client_secret"],
        scopes=[SCOPE],
    )


class Reader:
    def __init__(self, session):
        self.session = session
        self.next_request = 0

    def get(self, path, **params):
        # RAW costs 60 units. Space requests below the per-user minute quota.
        for delay in (1, 2, 4, None):
            time.sleep(max(0, self.next_request - time.monotonic()))
            self.next_request = time.monotonic() + (
                0.68 if path.startswith("messages/") else 0.1
            )
            with self.session.get(
                BASE + path, params=params, timeout=20, allow_redirects=False
            ) as response:
                if response.status_code == 200:
                    return response.json()
                if response.status_code == 404:
                    raise Missing()
                if response.status_code == 401:
                    raise Reauthorize()
                if (
                    response.status_code not in (403, 429, 500, 502, 503, 504)
                    or delay is None
                ):
                    raise RuntimeError("Gmail request failed")
            time.sleep(delay)

    def profile(self, expected):
        profile = self.get("profile")
        if profile["emailAddress"].lower() != expected:
            raise ValueError("wrong Google account")
        return profile


def pages(reader, since):
    token = None
    while True:
        params = {"maxResults": 500}
        if token:
            params["pageToken"] = token
        if since:
            page = reader.get(
                "history", startHistoryId=since, historyTypes="messageAdded", **params
            )
            messages = [
                item["message"]
                for record in page.get("history", [])
                for item in record.get("messagesAdded", [])
            ]
        else:
            page = reader.get("messages", includeSpamTrash="true", **params)
            messages = page.get("messages", [])
        yield [m["id"] for m in messages]
        token = page.get("nextPageToken")
        if not token:
            return


def sync(reader, account, store, public, remaining):
    profile = reader.profile(account["email"])
    stream = account["id"] + "-" + hashlib.sha256(b"gmail-api-v1").hexdigest()[:24]
    key = "state/" + stream
    state, version = store.read(key)
    state = dict(state or {})
    seen = set(state.get("seen", []))
    history = state.get("history")
    prefix = "mail/" + stream + "/1/"
    batch = []
    size = 0
    vanished = 0

    def checkpoint():
        nonlocal version, size
        if batch:
            root = vault.seal(
                public,
                batch,
                lambda n, d: store.create(f"objects/{n[:2]}/{n}.bin", d),
            )
            store.create("snapshots/" + root + ".ref", (root + "\n").encode())
            state["seen"] = sorted(seen)
            batch.clear()
            size = 0
        version = store.cas(key, state, version)

    if not state:
        metadata = {"folder": "Gmail (all messages)", "account": account["email"]}
        batch.append((prefix + "folder.json", json.dumps(metadata).encode()))
        # Record a boundary before listing, so concurrent arrivals are replayed.
        state.update(history=profile["historyId"], backfill=True)
        checkpoint()

    def drain(since):
        nonlocal size, vanished
        for ids in pages(reader, since):
            for mid in ids:
                if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", mid):
                    raise ValueError("invalid message id")
                digest = hashlib.sha256((stream + "/" + mid).encode()).hexdigest()[:32]
                if digest in seen:
                    continue
                if remaining() < 45000:
                    if batch:
                        checkpoint()
                    return False
                try:
                    msg = reader.get("messages/" + mid, format="raw", fields="id,raw")
                except Missing:
                    # Deleted between listing and download. Report without logging IDs.
                    vanished += 1
                    continue
                raw = msg["raw"]
                body = base64.b64decode(
                    raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True
                )
                if msg["id"] != mid or not body or len(body) > 64 * 1024**2:
                    raise ValueError("invalid Gmail message")
                batch.append((prefix + str(int(digest, 16) + 1) + ".eml", body))
                seen.add(digest)
                size += len(body)
                if len(batch) >= 40 or size >= 12 * 1024**2:
                    checkpoint()
            if remaining() < 45000:
                if batch:
                    checkpoint()
                return False
        return True

    def report(paused):
        return dict(folders=1, failed=0, incomplete=int(paused), vanished=vanished)

    if history:
        try:
            if not drain(history):
                return report(True)
        except Missing:
            state["backfill"] = True
        state["history"] = profile["historyId"]
        checkpoint()
    if state["backfill"]:
        # Start from the head on each run, skipping archived IDs. Page tokens
        # are short-lived and the mailbox can change between scheduled runs.
        if not drain(None):
            return report(True)
        state["backfill"] = False
        checkpoint()
    return report(False)


def collect(account, store, public, remaining):
    try:
        with AuthorizedSession(credentials(account["oauth"])) as session:
            return sync(Reader(session), account, store, public, remaining)
    except RefreshError as exc:
        if any(
            isinstance(a, dict) and a.get("error") == "invalid_grant" for a in exc.args
        ):
            raise Reauthorize() from None
        raise
