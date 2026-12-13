"""Run offline with synthetic messages and ephemeral keys."""

from pathlib import Path
from tempfile import TemporaryDirectory

from rules import classify
from vault import make_pair, put, restore, seal


def main():
    with TemporaryDirectory() as root:
        base = Path(root)
        sk, pk = make_pair()
        messages = [
            (
                "inbox/1.eml",
                b"From: billing@example.org\r\nSubject: Payment due\r\n\r\nOne",
            ),
            (
                "inbox/2.eml",
                b"From: billing@example.org\r\nSubject: Payment due newsletter\r\n\r\nTwo",
            ),
        ]
        rules = {
            "matches": [
                {
                    "category": "billing",
                    "senders": ["billing@example.org"],
                    "subjects": ["payment due"],
                }
            ]
        }
        results = [classify(msg, rules) for _, msg in messages]
        assert results == ["billing", None]
        marker = seal(pk, messages, lambda name, data: put(base, name, data))
        (base / "snapshots").mkdir()
        (base / "snapshots" / f"{marker}.ref").write_text(marker + "\n")
        count, size = restore(base, sk, base / "restored")
        assert all(
            (base / "restored" / name).read_bytes() == msg for name, msg in messages
        )
        print(f"2 messages | 1 alert | {count} restored | {size} bytes verified")


if __name__ == "__main__":
    main()
