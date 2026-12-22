# Trusted receipt keys

Public Ed25519 keys (`<name>.pem`) that `python -m proofpatch verify` trusts without `--key`.
Commit the **public** key of the worker's receipt signing key here; see
[docs/DEPLOY.md](../../../docs/DEPLOY.md#proof-receipts). Keep old public keys after a rotation, so
receipts signed with them still verify. Never put a private key in this folder.
