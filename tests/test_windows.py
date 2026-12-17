import hashlib
import tempfile
import unittest
from pathlib import Path

from app.windows import (
    PAGE_MAGIC,
    PAGE_SIZE,
    RecoveryEngine,
    WalletFile,
    build_page,
)


def sample_payload(seed: int) -> bytes:
    return hashlib.sha256(str(seed).encode("utf-8")).digest() + bytes(16)


class WalletFileTests(unittest.TestCase):
    def test_parse_detects_encrypted_and_known_records(self) -> None:
        page = build_page([("ckey", sample_payload(1)), ("ckid", sample_payload(2))])
        wallet = WalletFile.parse(page)
        self.assertEqual(wallet.pages_seen, 1)
        self.assertEqual(len(wallet.records), 2)
        self.assertEqual(len(wallet.encrypted_records()), 1)
        self.assertEqual(len(wallet.known_records()), 1)
        self.assertEqual(wallet.corrupt_pages, [])

    def test_recover_repairs_corrupt_page(self) -> None:
        good = build_page([("ckey", sample_payload(3))])
        damaged = b"\x11" * PAGE_SIZE
        image = good + damaged
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "wallet.dat"
            output = base / "recovered.dat"
            source.write_bytes(image)

            engine = RecoveryEngine(base)
            report = engine.recover(source, output)

            self.assertEqual(report.pages_seen, 2)
            self.assertEqual(report.pages_repaired, 1)
            self.assertEqual(report.keys_recovered, 1)
            repaired = output.read_bytes()
            self.assertEqual(len(repaired), 2 * PAGE_SIZE)
            self.assertTrue(repaired.startswith(PAGE_MAGIC))
            self.assertEqual(repaired[PAGE_SIZE:], b"\x00" * PAGE_SIZE)


if __name__ == "__main__":
    unittest.main()
