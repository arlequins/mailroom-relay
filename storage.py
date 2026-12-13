"""Generation checks prevent a stale worker from replacing the last saved cursor."""

import json

from google.api_core.exceptions import NotFound, PreconditionFailed
from google.cloud import storage


class CloudStore:
    def __init__(self, name):
        self.bucket = storage.Client().bucket(name)

    def create(self, key, data):
        ref = self.bucket.blob(key)
        try:
            ref.upload_from_string(data, if_generation_match=0, checksum="auto")
        except PreconditionFailed:
            if ref.download_as_bytes() != data:
                raise ValueError("object conflict")

    def read(self, key):
        ref = self.bucket.blob(key)
        try:
            ref.reload()
            body = ref.download_as_bytes(if_generation_match=ref.generation)
            return json.loads(body), int(ref.generation)
        except NotFound:
            return None, 0

    def cas(self, key, body, version):
        ref = self.bucket.blob(key)
        ref.upload_from_string(
            json.dumps(body),
            if_generation_match=version,
            content_type="application/json",
        )
        return int(ref.generation)
