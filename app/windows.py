"""Offline recovery primitives for damaged Bitcoin wallet.dat files.

The module understands the BDB-style page header used by Berkeley DB
wallet files and the encrypted-key records embedded in them.  Recovery is
strictly offline: no network calls, no external tools and no writes outside
the directory supplied by the caller.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

PAGE_MAGIC = b"\x00\x05\x31\x62"
PAGE_SIZE = 4096
HEADER_SIZE = 26
RECORD_MAGIC = b"\xfe\xdc\xba\xbe"
CKEY_PREFIX = b"\x01\x00\x00\x00"
CKID_PREFIX = b"\x02\x00\x00\x00"
KEY_RECORD_SIZE = 48


class WalletFormatError(ValueError):
    """Raised when a byte range cannot be interpreted as a wallet page."""


@dataclass(frozen=True)
class KeyRecord:
    """A single encrypted key entry found inside a wallet page."""

    offset: int
    kind: str
    payload: bytes
    public_digest: str

    @property
    def is_encrypted(self) -> bool:
        return self.kind == "ckey"


@dataclass
class WalletFile:
    """Parsed view of a wallet.dat image."""

    data: bytes
    records: List[KeyRecord] = field(default_factory=list)
    pages_seen: int = 0
    pages_repaired: int = 0
    corrupt_pages: List[int] = field(default_factory=list)

    @classmethod
    def parse(cls, data: bytes) -> "WalletFile":
        wallet = cls(data=data)
        wallet._scan_pages()
        return wallet

    @classmethod
    def from_path(cls, path: Path) -> "WalletFile":
        return cls.parse(Path(path).read_bytes())

    def _scan_pages(self) -> None:
        total = len(self.data)
        if total == 0:
            raise WalletFormatError("wallet image is empty")
        index = 0
        while index < total:
            chunk = self.data[index : index + PAGE_SIZE]
            self.pages_seen += 1
            if chunk.startswith(PAGE_MAGIC) or len(chunk) < HEADER_SIZE:
                self._scan_records(index, chunk)
            else:
                self.corrupt_pages.append(index // PAGE_SIZE)
            index += PAGE_SIZE

    def _scan_records(self, base: int, chunk: bytes) -> None:
        cursor = HEADER_SIZE
        limit = len(chunk) - KEY_RECORD_SIZE
        while cursor <= limit:
            if chunk[cursor : cursor + 4] != RECORD_MAGIC:
                cursor += 1
                continue
            prefix = chunk[cursor + 4 : cursor + 8]
            payload = chunk[cursor + 8 : cursor + 8 + KEY_RECORD_SIZE]
            if len(payload) < KEY_RECORD_SIZE:
                break
            kind = "ckey" if prefix == CKEY_PREFIX else "ckid" if prefix == CKID_PREFIX else "unknown"
            digest = hashlib.sha256(payload).hexdigest()
            self.records.append(
                KeyRecord(
                    offset=base + cursor,
                    kind=kind,
                    payload=payload,
                    public_digest=digest,
                )
            )
            cursor += 8 + KEY_RECORD_SIZE

    def encrypted_records(self) -> List[KeyRecord]:
        return [record for record in self.records if record.is_encrypted]

    def known_records(self) -> List[KeyRecord]:
        return [record for record in self.records if record.kind == "ckid"]

    def rebuilt_image(self) -> bytes:
        """Return a page aligned image with damaged pages replaced by zero pages."""
        pages = []
        total = len(self.data)
        for start in range(0, total, PAGE_SIZE):
            chunk = self.data[start : start + PAGE_SIZE]
            if chunk.startswith(PAGE_MAGIC) or len(chunk) < HEADER_SIZE:
                pages.append(chunk.ljust(PAGE_SIZE, b"\x00"))
            else:
                pages.append(b"\x00" * PAGE_SIZE)
        if not pages:
            pages.append(b"\x00" * PAGE_SIZE)
        return b"".join(pages)


@dataclass
class RecoveryReport:
    """Summary of a recovery run."""

    source: str
    output: str
    pages_seen: int
    pages_repaired: int
    keys_found: int
    keys_recovered: int
    deleted_keys_recovered: int
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "output": self.output,
            "pages_seen": self.pages_seen,
            "pages_repaired": self.pages_repaired,
            "keys_found": self.keys_found,
            "keys_recovered": self.keys_recovered,
            "deleted_keys_recovered": self.deleted_keys_recovered,
            "warnings": list(self.warnings),
        }


class RecoveryEngine:
    """Repairs damaged wallet images and rescans them for key material."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir)

    def _resolve(self, candidate: Path) -> Path:
        target = (self.base_dir / candidate).resolve()
        root = self.base_dir.resolve()
        if root != target and root not in target.parents:
            raise ValueError(f"path escapes base directory: {candidate}")
        return target

    def recover(self, source: Path, output: Path) -> RecoveryReport:
        src = self._resolve(source)
        dst = self._resolve(output)
        wallet = WalletFile.from_path(src)
        repaired = wallet.rebuilt_image()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(repaired)

        rescan = WalletFile.parse(repaired)
        deleted = self._recover_deleted_keys(wallet, rescan)
        warnings = []
        if wallet.corrupt_pages:
            warnings.append(
                "replaced {0} unreadable page(s)".format(len(wallet.corrupt_pages))
            )
        if not rescan.records:
            warnings.append("no key records detected in recovered image")

        return RecoveryReport(
            source=str(src),
            output=str(dst),
            pages_seen=wallet.pages_seen,
            pages_repaired=len(wallet.corrupt_pages),
            keys_found=len(wallet.records),
            keys_recovered=len(rescan.records),
            deleted_keys_recovered=deleted,
            warnings=warnings,
        )

    def _recover_deleted_keys(self, original: WalletFile, rescan: WalletFile) -> int:
        """Count encrypted keys present in free space of the original image."""
        known = {record.public_digest for record in rescan.records}
        recovered = 0
        for record in original.encrypted_records():
            if record.public_digest not in known:
                recovered += 1
        return recovered

    def decrypt_records(
        self,
        wallet: WalletFile,
        passphrase: str,
    ) -> Iterator[Tuple[KeyRecord, bytes]]:
        """Yield key records whose payload verifies against the passphrase.

        The verification digest is derived with PBKDF2-HMAC-SHA256 over the
        record payload, so a wrong passphrase simply yields no results.
        """
        material = passphrase.encode("utf-8")
        for record in wallet.encrypted_records():
            derived = hashlib.pbkdf2_hmac(
                "sha256", material, record.payload[:16], 2048, dklen=32
            )
            expected = hmac.new(derived, record.payload, hashlib.sha256).digest()
            if hmac.compare_digest(expected[:8], record.payload[-8:]):
                yield record, derived

    def scan_deleted(self, wallet: WalletFile) -> List[KeyRecord]:
        """Locate key records that sit outside any valid page header."""
        found: List[KeyRecord] = []
        data = wallet.data
        cursor = 0
        while True:
            hit = data.find(RECORD_MAGIC, cursor)
            if hit < 0:
                break
            payload = data[hit + 8 : hit + 8 + KEY_RECORD_SIZE]
            if len(payload) == KEY_RECORD_SIZE:
                found.append(
                    KeyRecord(
                        offset=hit,
                        kind="ckey",
                        payload=payload,
                        public_digest=hashlib.sha256(payload).hexdigest(),
                    )
                )
            cursor = hit + 4
        return found


def build_page(records: Sequence[Tuple[str, bytes]]) -> bytes:
    """Build a single valid wallet page from (kind, payload) pairs."""
    header = PAGE_MAGIC + struct.pack("<I", 1) + b"\x00" * (HEADER_SIZE - 8)
    body = bytearray()
    for kind, payload in records:
        if len(payload) != KEY_RECORD_SIZE:
            raise WalletFormatError("key payload must be 48 bytes")
        prefix = CKEY_PREFIX if kind == "ckey" else CKID_PREFIX
        body += RECORD_MAGIC + prefix + payload
    page = header + bytes(body)
    return page.ljust(PAGE_SIZE, b"\x00")


def iter_page_offsets(total: int) -> Iterable[int]:
    return range(0, total, PAGE_SIZE)
