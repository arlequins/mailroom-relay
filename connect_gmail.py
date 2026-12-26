"""Operator-only enrollment. Never copy this utility into the worker image."""

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import google_crc32c
import requests
from google.auth.transport.requests import AuthorizedSession
from google_auth_oauthlib.flow import InstalledAppFlow

import gmail_api


def check(valid):
    if not valid:
        raise ValueError("configuration check failed")


def authorize(client, address):
    check(client["auth_uri"] == "https://accounts.google.com/o/oauth2/auth")
    check(client["token_uri"] == gmail_api.TOKEN_URI)
    flow = InstalledAppFlow.from_client_config(
        {"installed": client}, [gmail_api.SCOPE], autogenerate_code_verifier=True
    )
    cred = flow.run_local_server(
        host="127.0.0.1",
        port=0,
        timeout_seconds=600,
        authorization_prompt_message=None,
        success_message="Google response received. Check the enrollment result on your PC.",
        access_type="offline",
        prompt="consent",
        login_hint=address,
        include_granted_scopes="false",
    )
    check(
        cred.refresh_token
        and set(cred.granted_scopes or cred.scopes) == {gmail_api.SCOPE}
    )
    grant = dict(
        client_id=client["client_id"],
        client_secret=client["client_secret"],
        refresh_token=cred.refresh_token,
    )
    # Exercise a fresh token, not just the browser's short-lived access token.
    with AuthorizedSession(gmail_api.credentials(grant)) as session:
        gmail_api.Reader(session).profile(address)
    return grant


class Secret:
    def __init__(self, project, operator):
        check(re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project))
        check(re.fullmatch(r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+", operator))
        self.url = f"https://secretmanager.googleapis.com/v1/projects/{project}/secrets/mailroom-accounts-seoul"
        self.operator = operator

    def request(self, method, suffix, body=None):
        token = subprocess.check_output(
            [
                shutil.which("gcloud"),
                "auth",
                "print-access-token",
                "--account=" + self.operator,
                "--quiet",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        with requests.request(
            method,
            self.url + suffix,
            json=body,
            headers={"Authorization": "Bearer " + token},
            timeout=30,
            allow_redirects=False,
        ) as res:
            check(res.status_code == 200)
            return res.json()

    def read(self):
        result = self.request("GET", "/versions/latest:access")
        payload = result["payload"]
        raw = base64.b64decode(payload["data"], validate=True)
        check(int(payload["dataCrc32c"]) == google_crc32c.value(raw))
        return result["name"], json.loads(raw)

    def write(self, previous, config):
        raw = json.dumps(config, separators=(",", ":")).encode()
        check(len(raw) <= 65536)
        # Use a single operator. Secret Manager does not offer CAS for addVersion.
        check(self.request("GET", "/versions/latest")["name"] == previous)
        version = self.request(
            "POST",
            ":addVersion",
            {
                "payload": {
                    "data": base64.b64encode(raw).decode(),
                    "dataCrc32c": str(google_crc32c.value(raw)),
                }
            },
        )
        check(
            version["state"] == "ENABLED" and version["clientSpecifiedPayloadChecksum"]
        )
        check(self.read() == (version["name"], config))


def enroll(secret, client, address, replace=False):
    check(re.fullmatch(r"[a-z0-9.]+@gmail\.com", address))
    previous, config = secret.read()
    check(hashlib.sha256(address.encode()).hexdigest() in config["allowed"])
    accounts = config["accounts"]
    check(isinstance(accounts, dict) and config["public_key"])
    if address in accounts and not replace:
        print("Already registered. Use --replace to reconnect.")
        return
    accounts[address] = authorize(client, address)
    secret.write(previous, config)
    print("Verified Gmail enrollment. Total accounts:", len(accounts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="Cloud Run project")
    parser.add_argument("--operator", required=True, help="gcloud operator account")
    parser.add_argument(
        "--client",
        required=True,
        type=Path,
        help="Desktop OAuth JSON outside the repository",
    )
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("addresses", nargs="+")
    args = parser.parse_args()
    check(not args.client.resolve().is_relative_to(Path(__file__).resolve().parent))
    client = json.loads(args.client.read_bytes())["installed"]
    check(client["project_id"] == args.project)
    secret = Secret(args.project, args.operator)
    for n, address in enumerate(args.addresses, 1):
        print("Connecting", n, "of", len(args.addresses), flush=True)
        enroll(secret, client, address.strip().lower(), args.replace)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            "Enrollment stopped. Check the last verified account.", type(exc).__name__
        )
        sys.exit(1)
