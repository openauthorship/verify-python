# Open Authorship Verify for Python

Independent Python implementation of [Writence profile 1.1](https://github.com/openauthorship/provenance-spec/tree/v1.1.1). It reads v1 and v2 writing certificates, the original stored body if available, and [Paper 18](https://writence.com/research/manuscript-provenance) PDF or DOCX export receipts. Published by the issuer. No third-party audit or endorsement is implied.

## Try it locally

Use Python 3.10 or later. Installation needs package access. Verification reads local files only.

```sh
python -m pip install openauthorship
openauthorship certificate.json --keys trusted-keys.json
```

The earlier command name `writence-verify` still works. To run the tests and the synthetic examples, clone the repository.

```sh
git clone --branch v1.1.1 https://github.com/openauthorship/verify-python.git
cd verify-python
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python -m unittest discover -s tests
E=format/examples
openauthorship "$E/v2.json" --keys "$E/keys.json" --document "$E/document.txt"
openauthorship "$E/v2.json" --keys "$E/manuscript/keys.json" --receipt "$E/manuscript/pdf.receipt.json" --file "$E/manuscript/manuscript.pdf"
```

The first command reports `signature_valid` and `document: match`. The second reports `file_match` with both signatures valid. Substitute `manuscript.docx` for the PDF to see `file_mismatch`. Switch to `docx.receipt.json` as well and the check passes. The receipt key differs from the original certificate key in this exercise.

## Integrate

```python
from pathlib import Path
from openauthorship import verify_certificate, verify_manuscript

cert = Path("certificate.json").read_bytes()
trust = Path("trusted-keys.json").read_bytes()
summary = verify_certificate(cert, trust)  # optional third argument: stored body bytes
check = verify_manuscript(cert, trust, Path("receipt.json").read_bytes(),
                          Path("manuscript.docx").read_bytes())
if check["status"] == "file_match":
    print("Both signatures and the exported bytes match")
```

Pass original bytes. Use an independently obtained key directory from the issuer, e.g. [Diglot](https://diglot.ai/.well-known/diglot-pubkey.json). The example directory is synthetic. Never use keys bundled with an actual submission as a source of trust. Keep identifying material in the editorial office. Do not send it to blind reviewers.

## Interpret results

Exit 0 requires `signature_valid` (certificate mode) or `file_match` (export mode). Exit 1 indicates an unsuccessful check. Distinguish an invalid signature from an unknown key, an expired key window, a reported revocation, an absent document hash, an unrelated receipt or a file mismatch. Read the overall status first. Exit 2 indicates incorrect usage, file access or size limits (1 MiB per JSON, 64 MiB per file). The CLI never extracts manuscript text or follows URLs.

A successful check establishes neither human authorship nor the truth of a claim. A saved record can report revocation but current status remains unknown offline. File correspondence says nothing about the order of revisions. See [the full result vocabulary](https://github.com/openauthorship/verify/tree/v1.1.0#reading-the-result).

Code is [Apache-2.0](https://github.com/openauthorship/verify-python/blob/main/LICENSE). Schemas and synthetic examples are [CC BY 4.0](https://github.com/openauthorship/verify-python/blob/main/format/LICENSE), see [NOTICE](https://github.com/openauthorship/verify-python/blob/main/NOTICE).
