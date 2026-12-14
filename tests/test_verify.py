import json
import subprocess
import sys
import unittest
from pathlib import Path

from writence_verify import verify_certificate, verify_manuscript

E = Path(__file__).resolve().parents[1] / "format/examples"
M = E / "manuscript"
CERT = (E / "v2.json").read_bytes()
KEYS = (M / "keys.json").read_bytes()
PDF = (M / "manuscript.pdf").read_bytes()
RECEIPT = (M / "pdf.receipt.json").read_bytes()


class Verification(unittest.TestCase):
    def test_examples(self):
        for row in json.loads((E / "vectors.json").read_bytes()):
            record = (E / row["file"]).read_bytes()
            result = verify_certificate(record, KEYS)
            self.assertEqual(result["status"], "signature_valid")
            self.assertEqual(result["payloadSha256"], row["sha256"])
            self.assertEqual(result["revocation"], "unknown")

    def test_body(self):
        doc = (E / "document.txt").read_bytes()
        self.assertEqual(verify_certificate(CERT, KEYS, doc)["document"], "match")
        self.assertEqual(
            verify_certificate(CERT, KEYS, doc[:-1])["status"], "document_mismatch"
        )
        self.assertEqual(
            verify_certificate((E / "v1.json").read_bytes(), KEYS, doc)["status"],
            "document_hash_missing",
        )

    def test_wrappers(self):
        def wrap(blob):
            return json.dumps({"data": json.loads(blob)})

        self.assertEqual(
            verify_certificate(wrap(CERT), wrap(KEYS))["status"], "signature_valid"
        )
        for raw in [
            b"null",
            b"\xff",
            b'{"v":1,"\\u0076":2}',
            b'{"n":1e999}',
            b'{"a":"\\ud800"}',
            b"[" * 65 + b"]" * 65,
            CERT.replace(b'"payload":', b'"data":{},"payload":'),
            CERT.replace(b'"v": 2', b'"v": 1,"v": 2'),
        ]:
            self.assertEqual(
                verify_certificate(raw, KEYS)["status"], "invalid_certificate"
            )

    def test_unsigned_metadata(self):
        data = json.loads(CERT)
        for override, status in (
            ({"certificateId": "other"}, "inconsistent_envelope"),
            ({"isSample": True}, "sample"),
            ({"revokedAt": data["issuedAt"]}, "reported_revoked"),
        ):
            self.assertEqual(
                verify_manuscript(json.dumps(data | override), KEYS, RECEIPT, PDF)[
                    "status"
                ],
                status,
            )
        data["payload"]["documentTitle"] = "other"
        self.assertEqual(
            verify_certificate(json.dumps(data), KEYS)["status"], "invalid_signature"
        )

    def test_key_directory(self):
        keys = json.loads(KEYS)
        keys["certificateKeys"].append(keys["certificateKeys"][0])
        self.assertEqual(
            verify_certificate(CERT, json.dumps(keys))["status"],
            "invalid_key_directory",
        )
        keys = json.loads(KEYS)
        keys["previousKeys"][0]["validUntil"] = json.loads(
            (E / "v1.json").read_bytes()
        )["issuedAt"]
        self.assertEqual(
            verify_certificate((E / "v1.json").read_bytes(), json.dumps(keys))[
                "status"
            ],
            "outside_key_window",
        )

    def test_files(self):
        for fmt in ["pdf", "docx"]:
            file = (M / f"manuscript.{fmt}").read_bytes()
            receipt = (M / f"{fmt}.receipt.json").read_bytes()
            self.assertEqual(
                verify_manuscript(CERT, KEYS, receipt, file)["status"], "file_match"
            )
            for altered in [file[:-1], bytes([file[0] ^ 1]) + file[1:]]:
                result = verify_manuscript(CERT, KEYS, receipt, altered)
                self.assertEqual(
                    (result["status"], result["signature"]), ("file_mismatch", "valid")
                )

    def test_binding(self):
        other = (E / "v2-revisions.json").read_bytes()
        self.assertEqual(
            verify_manuscript(other, KEYS, RECEIPT, PDF)["status"], "receipt_mismatch"
        )
        keys = (E / "keys.json").read_bytes()
        self.assertEqual(
            verify_manuscript(CERT, keys, RECEIPT, PDF)["status"], "unknown_receipt_key"
        )
        data = json.loads(RECEIPT)
        data["payload"]["byteLength"] += 1
        self.assertEqual(
            verify_manuscript(CERT, KEYS, json.dumps(data), PDF)["status"],
            "invalid_receipt_signature",
        )
        data["payload"]["extra"] = True
        self.assertEqual(
            verify_manuscript(CERT, KEYS, json.dumps(data), PDF)["status"],
            "invalid_receipt",
        )
        keys = json.loads(KEYS)
        keys["previousKeys"].append(
            dict(keys["certificateKeys"].pop(), validUntil=data["payload"]["issuedAt"])
        )
        self.assertEqual(
            verify_manuscript(CERT, json.dumps(keys), RECEIPT, PDF)["status"],
            "outside_receipt_key_window",
        )

    def test_cli(self):
        args = [
            sys.executable,
            "-m",
            "writence_verify",
            E / "v2.json",
            "--keys",
            M / "keys.json",
            "--receipt",
            M / "pdf.receipt.json",
        ]
        for extra, code in [
            ([], 2),
            (["--file", M / "manuscript.pdf"], 0),
            (["--file", M / "manuscript.docx"], 1),
        ]:
            proc = subprocess.run(args + extra, capture_output=True, check=False)
            self.assertEqual(proc.returncode, code, proc.stderr)
            self.assertNotIn(b"Synthetic study", proc.stdout)
