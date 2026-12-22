"""Build the cross-language receipt fixture checked by cli/tests/verify.rs.

Run once from backend/:  uv run python ../cli/tests/fixtures/make_fixture.py
It signs the saved gallery run below with a throwaway test key (the same key
backend/tests/test_receipt.py uses) and writes py_receipt.zip and py_receipt_key.pem.
Test data only: the worker never trusts this key.
"""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofpatch import receipt

RUN = "20261221-165034-3356"  # Go Gin gallery run, SQL injection on POST /login, proven by marker and fixed
KEY = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def main() -> None:
    bundle = receipt.build(RUN, REPO / "gallery" / RUN, KEY)
    assert receipt.verify(bundle, [KEY.public_key()])["run_id"] == RUN
    (HERE / "py_receipt.zip").write_bytes(bundle)
    pem = KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (HERE / "py_receipt_key.pem").write_bytes(pem)
    print(f"wrote py_receipt.zip ({len(bundle)} bytes) and py_receipt_key.pem for run {RUN}")


if __name__ == "__main__":
    main()
