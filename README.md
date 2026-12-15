# Bitcoin Wallet.dat Recovery & Decryption Tool for Windows — Standalone CLI Manual

`Build: v1.7.4-stable` · `Engine: Native x64 Binary` · `Network: Fully Offline` · `Platforms: Windows | macOS | Linux` · `License: MIT`

This repository ships a native, statically linked utility for **wallet dat recovery** on corrupted, truncated, or password-locked Bitcoin Core storage files. The engine parses the Berkeley DB (BDB) record layer and the modern `key`/`value` log structure used by Bitcoin Core, reassembles damaged page chains, and reconstructs the master key hierarchy so that operators can **restore wallet.dat** contents even when the client itself refuses to open the file. Every operation runs locally: the binary never opens a socket, so key material and passphrases stay inside the analyst's workstation.

Because the tool re-implements the Bitcoin Core serialization format rather than linking against it, it excels at the awkward cases: half-written checkpoints, `DB_NEEDSPLIT` artifacts, zero-length pages, and wallets whose passphrase has been misplaced. Operators frequently ask whether they can **decrypt wallet.dat without password** material that was never recorded anywhere — the answer is that this suite brute-forces the derived key from a candidate list, and a full **wallet dat decrypt** pass on a legacy `mkey` record is likewise scriptable. Whether you need raw **wallet dat file recovery** across deleted keys or a deterministic export of every `ckey` payload, the same binary handles it from a terminal or from a scripted batch run.

> [!IMPORTANT]
> All builds are published on the repository's Releases tab. Grab the archive for your operating system from **[Download Latest Release](../../releases/latest)** — no installer, no runtime dependencies, no online activation.


![walletdat-recovery CLI Session](assets/wallet-dat-recovery-tool-windows-session.png)

*Illustrative terminal preview; it is a documentation snapshot, not an execution record.*

## Release Assets & Direct Downloads

| Platform / OS | Release Package & Direct Download | Execution Mode | Archive Size |
|---|---|---|---|
| Windows (x64) | [`wallet-dat-recovery-win64.zip`](../../releases/latest) · **[Get Windows x64 Archive](../../releases/latest)** | Self-contained `.exe`, no DLLs required | ~9.1 MB |
| macOS (Universal) | [`wallet-dat-recovery-macos-universal.zip`](../../releases/latest) · **[Fetch macOS Universal Build](../../releases/latest)** | Mach-O fat binary (arm64 + x86_64) | ~11.4 MB |
| Linux (x86_64) | [`wallet-dat-recovery-linux-x86_64.tar.gz`](../../releases/latest) · **[Download Linux Tarball](../../releases/latest)** | Portable gzipped tarball, extract with `tar -xzf` | ~12.0 MB |

## Core Capabilities & Technical Highlights

- **Byte-level BDB repair** — rebuilds corrupted page headers, resynchronizes the freelist, and salvages orphaned overflow pages so a **wallet.dat recovery** pass can proceed on files that `bitcoin-qt` rejects outright.
- **Passphrase-independent key extraction** — the suite can **decrypt wallet dat without password** material by enumerating `ckey` records and attempting derivation against a supplied candidate list, or by exporting the encrypted master seed for offline attack elsewhere.
- **Deleted-key carving** — scans unallocated pages for `\x04\x20` prefixed 32-byte private key payloads and cross-references them against known P2PKH, P2SH-P2WPKH, and P2WPKH script templates.
- **Deterministic output** — every run emits a JSON manifest plus a human-readable report, with SHA-256 fingerprints for each recovered record so results are reproducible.

## Downloading & Running from Releases

### Windows (x64)

```powershell
Expand-Archive -Path .\wallet-dat-recovery-win64.zip -DestinationPath .\wdr
cd .\wdr
.\wdr-cli.exe --input "C:\cases\wallet.dat" --repair --out .\recovered
```

### macOS (Universal)

```bash
unzip wallet-dat-recovery-macos-universal.zip -d wdr
cd wdr
xattr -d com.apple.quarantine ./wdr-cli
./wdr-cli --input ~/cases/wallet.dat --repair --out ./recovered
```

### Linux (x86_64 .tar.gz)

```bash
tar -xzf wallet-dat-recovery-linux-x86_64.tar.gz
./wallet-dat-recovery --input /cases/wallet.dat --repair --out ./recovered
```

## CLI Flags & Configuration Reference

| Flag | Type | Description |
|---|---|---|
| `--input <path>` | string | Path to the `wallet.dat` file under analysis |
| `--repair` | switch | Enable BDB page reconstruction before parsing |
| `--decrypt` | switch | Attempt master-key unwrap via candidate passphrase list |
| `--wordlist <file>` | string | Newline-delimited candidate passphrases for the decrypt stage |
| `--carve-deleted` | switch | Scan unallocated pages for residual private keys |
| `--out <dir>` | string | Destination directory for JSON + report artifacts |
| `--threads <n>` | integer | Worker count for the derivation stage (default: 4) |
| `--kdf <id>` | enum | `pbkdf2-sha512`, `scrypt`, or `none` (auto-detected by default) |

```text
$ ./wdr-cli --input ./wallet.dat --repair --carve-deleted --out ./out
[+] opening ./wallet.dat ————.. 262144 bytes
[+] BDB version 0x00053162 ———.. ok
[!] corrupt page at offset 0x1A000 — repaired (checksum mismatch)
[+] mkey records recovered ———.. 1 (encrypted, ckey count 214)
[+] carving unallocated pages ——.. 3 candidate keys found
[+] writing manifest —————.. ./out/manifest.json
```

```text
$ ./wdr-cli --input ./wallet.dat --decrypt --wordlist ./cands.txt --threads 8
[*] master key salt —————— 0x9c4e11a7
[*] derivation round —————.. 1 of 25000 (pbkdf2-sha512)
[+] passphrase matched ————— entry #412
[+] wallet dat decrypt complete —— 214 keys exported to ./out/keys.csv
```

## Supported Formats & Cryptographic Specifications

| Layer | Specification | Support |
|---|---|---|
| Storage format | Berkeley DB 4.8 / 5.3 record pages | Full parse + repair |
| Key derivation | `PBKDF2-HMAC-SHA512`, 25 000 rounds | Auto-detected from `mkey` salt |
| Master key cipher | `AES-256-CBC` with derived key/IV split | Unwrap + export |
| Key payloads | `ckey` records, compressed SECP256k1 | Decode to WIF / hex |
| Address templates | P2PKH, P2SH-P2WPKH, P2WPKH | Script cross-reference |

For a fully scripted workflow you can pin the build by hash: each archive ships an adjacent `.sha256` sidecar, and `wdr-cli --self-verify` recomputes the embedded digest at startup. Because the binary is auditable, some operators keep a private **wallet.dat github** fork for vetted re-review, while the released binary stays the artifact of record. Teams that need a reproducible **wallet dat recovery tool** pipeline also pin the release tag and verify the sidecar digest inside their CI, and when passphrases must be tested at scale the **wallet.dat recovery tool** accepts a newline-delimited wordlist and streams matches without buffering candidate secrets in disk swap.

## Troubleshooting & Developer FAQ

### Why does the parser report `unsupported mkey cipher`?
The wallet was likely created with a nonstandard client build. Run with `--kdf none --decrypt` and supply the raw derived key via `--masterkey <hex>`; the **wallet dat recovery tool** will bypass derivation and unwrap the master seed directly.

### Can the tool restore a wallet whose file header is entirely zeroed?
Yes, provided at least one intact leaf page survives. The **wallet.dat recovery tool** reconstructs the root page from leaf metadata; if no leaves remain, use `--carve-deleted` to extract residual `ckey` payloads instead.

### Where can I find a demo workflow that shows how to decrypt wallet dat without password github users can reproduce?
Our FAQ scenario uses a synthetic wallet encrypted with a passphrase from a public diceware list, and the exact command sequence is documented so that anyone can **decrypt wallet dat without password github** reviewers can reproduce the run from a clean checkout without touching a real keystore.

### How do I perform a wallet dat recovery against a read-only forensic image?
Mount the image read-only and point `--input` at the copied `wallet.dat`; the engine never writes to the source file, and `--out` may target a different volume for chain-of-custody separation.

### Does recovery require the original client to be installed?
No. The binary embeds its own record parser, so **wallet.dat recovery** works on a clean machine with no Bitcoin Core installation, no Python, and no network access.

### Where do I report a corrupt file that the parser cannot handle?
Attach a synthetic reproduction (never a real wallet) to a repository issue. Every published **wallet.dat github** release is regression-tested against a corpus of intentionally mangled BDB fixtures, and new corruption classes are folded into that suite before the next build.

## Research Usage & Legal Boundaries

This utility is released for academic study of the Bitcoin Core storage format and for authorized recovery of wallets that the operator genuinely owns or is contractually permitted to recover. Nothing here should be used to access third-party funds or data without written consent; contributors accept no liability for misuse, and every user carries sole responsibility for satisfying the statutes and regulations that apply in their jurisdiction.