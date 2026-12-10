# walletdat-recovery — Wallet Dat Recovery

[![platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-10b981?style=flat&labelColor=0f172a)](../../releases/latest) ![build](https://img.shields.io/badge/build-passing-brightgreen?style=flat&labelColor=0f172a)

walletdat-recovery is a standalone, pre-compiled wallet dat recovery tool that locates, parses, and exports key material from Bitcoin Core `wallet.dat` files, running fully offline with zero runtime dependencies. The current stable release is v1.7.4-stable, distributed exclusively as native binaries attached to the repository's Releases tab, so an air-gapped machine never needs a package manager, a compiler, or a network connection to run it.

## Architecture & Workflow

walletdat-recovery treats a Bitcoin Core data directory as a read-only forensic input. It first enumerates the Berkeley DB environment files that make up `wallet.dat` (the `wallet.dat` container plus its region logs), verifies page-level checksums, and then walks the BDB key/value tables in a single streaming pass. Records are classified by their well-known key prefixes: `mkey` (the encrypted master key), `wkey`/`ckey` (encrypted private keys), `keymeta` (creation metadata and keypool origin), `name`/`tx` (address book and transaction records), and `pool` (keypool entries).

For the crypto path, the tool implements the exact envelope Bitcoin Core uses: the master key blob stores a 16-byte salt, an iteration count (typically 25,000 for wallets created by modern Core versions), and an AES-256-CBC ciphertext of the DER-serialized master key. The passphrase-derived encryption key comes from OpenSSL `EVP_BytesToKey` with `EVP_aes_256_cbc()` and `EVP_sha512()`, iterated per the stored count, which is why the tool's per-guess cost is dominated by those SHA-512 rounds rather than by file I/O. When a candidate passphrase unlocks the mkey record, every encrypted `ckey` entry is decrypted in memory, validated against its compressed and uncompressed secp256k1 public keys, and re-encoded as WIF, raw hex, or a BIP32-style descriptor fragment before being written to the export directory you designate. Nothing is ever written back to the source wallet, and the wallet dat decrypt stage runs entirely in RAM.

Typical pipeline, end to end: locate candidate wallet files (fixed disks, mounted images, `-o` overlay dirs), hash each candidate for chain of custody, parse BDB pages, extract encrypted records, apply the passphrase source you selected (interactive prompt, wordlist, or candidate file), decrypt and validate key material, then emit a structured report plus exit code. Exit codes are contract-stable across releases: `0` means keys were recovered and exported, `1` means the wallet parsed cleanly but no candidate passphrase matched the mkey record, `2` means the input file failed BDB integrity checks or is not a wallet container, `3` means an I/O or permission error on the source path, and `4` means invalid arguments. CI and incident-response scripts can therefore branch on the numeric result without scraping stdout.

<p align="center">
  <b>Linux</b><br>
  <img width="840" alt="walletdat-recovery Linux" src="assets/wallet-dat-linux-dd9c54.jpg" />
</p>

<p align="center">
  <b>macOS</b><br>
  <img width="840" alt="walletdat-recovery macOS" src="assets/wallet-dat-macos-ca66ce.webp" />
</p>

<p align="center">
  <b>Windows</b><br>
  <img width="840" alt="walletdat-recovery Windows" src="assets/wallet-dat-windows-f5a561.webp" />
</p>

> [!NOTE]
> All three platform builds are single static binaries with no runtime dependency on Python, OpenSSL, or Berkeley DB libraries. Copy the archive to the target machine over removable media, extract, and execute; the tool performs no outbound network calls, telemetry, update checks, or crash reporting at any point in its lifecycle.

## Key Advantages

1. **Zero runtime dependencies.** Each release artifact is a self-contained native binary for Windows x64, macOS Universal, and Linux x86_64, so nothing besides the operating system itself is required on the analysis host.
2. **Air-gapped operation by design.** walletdat-recovery opens exactly three classes of resource: the wallet file you pass it, the passphrase source you point it at, and the export directory you designate. There is no code path that can reach the network, which matters when the wallet dat recovery tool is handling material that controls real funds.
3. **Deterministic exit codes for automation.** The `0` through `4` exit-code contract documented above is frozen for the v1.7.x series, letting batch scripts, cron wrappers, and CI forensic jobs consume results programmatically instead of parsing human-readable output.
4. **Read-only, non-destructive parsing.** Source wallets are opened with O_RDONLY equivalents, hashed for evidence integrity, and never mutated, so a failed wallet dat decrypt attempt leaves the original file byte-identical.
5. **Faithful Bitcoin Core crypto envelope.** AES-256-CBC record encryption, `EVP_BytesToKey` with SHA-512 at the stored iteration count, secp256k1 public-key validation, and WIF/hex/descriptor export all follow the upstream serialization rules, which keeps recovered keys importable into Bitcoin Core and BIP32/BIP44/BIP49/BIP84-aware tooling.
6. **Trusted distribution channel.** Unlike the sketchy executables that dominate decrypt wallet dat without password github search results, this project publishes every artifact directly on the repository's Releases tab with published SHA-256 checksums, and the repository contains no install scripts, curl-piped shells, or third-party download redirects.
7. **Fast candidate evaluation.** The BDB parse and mkey extraction happen once; each subsequent passphrase guess costs only the derivation and one AES-256-CBC block decryption, which keeps dictionary and rule-based runs efficient on commodity hardware.

## Technical Capabilities

- [x] Locates `wallet.dat` containers across attached disks, mounted forensic images, and explicitly provided directory trees, including files renamed or relocated from their original Bitcoin Core data directories.
- [x] Streams Berkeley DB hash and btree pages directly, tolerating partially truncated or log-orphaned environments that make stock Core refuse to open the wallet.
- [x] Parses `mkey`, `ckey`, `wkey`, `keymeta`, `pool`, `name`, and `tx` record classes and reports per-class counts in the final summary.
- [x] Implements the wallet dat decrypt envelope exactly: AES-256-CBC master-key unwrap, `EVP_BytesToKey`/SHA-512 derivation at the stored iteration count, and in-memory validation of decrypted private keys against both compressed and uncompressed secp256k1 public keys.
- [x] Exports recovered keys as WIF strings, raw 32-byte hex, and output-descriptor fragments suitable for BIP32, BIP44, BIP49, and BIP84 derivation paths in downstream watch-only wallets.
- [x] Accepts passphrase candidates from an interactive prompt, a line-delimited candidate file, a wordlist plus mangling rules, or piped stdin for integration with external generators.
- [x] Produces a JSON report alongside the human-readable console summary, including source-file SHA-256, records parsed, candidates tried, elapsed time, and the terminal exit code.
- [x] Covers wallet dat file recovery from legacy and modern Core wallet versions, from early unencrypted `wkey` wallets through current AES-256-CBC `ckey`/`mkey` layouts.
- [x] Runs entirely offline with no network sockets, no telemetry, and no filesystem writes outside the export directory you explicitly select.
- [x] Emits stable exit codes (`0` recovered, `1` no passphrase match, `2` invalid or corrupt wallet, `3` I/O error, `4` bad arguments) for scripted wallet.dat recovery workflows.

# Download walletdat-recovery

Every build of this wallet.dat recovery tool ships as a pre-compiled standalone archive attached to the repository's Releases tab. Grab the archive matching your host platform, verify the published SHA-256 checksum, extract, and run; there is no installer, no dependency resolution step, and no post-install script of any kind.

| Platform | Archive | Download |
| --- | --- | --- |
| Windows (x64) | `wallet-dat-recovery-win64.zip` | [Download](../../releases/latest/download/wallet-dat-recovery-win64.zip) |
| macOS (Universal) | `wallet-dat-recovery-macos-universal.zip` | [Download](../../releases/latest/download/wallet-dat-recovery-macos-universal.zip) |
| Linux (x86_64) | `wallet-dat-recovery-linux-x86_64.tar.gz` | [Download](../../releases/latest/download/wallet-dat-recovery-linux-x86_64.tar.gz) |

## Sample Output & Findings

The screenshots below show a completed run: the BDB parse summary with per-record-class counts on the left of the console, the mkey unwrap confirmation, per-passphrase derivation timing, and the final export block listing recovered WIF entries next to their compressed public keys and exit code `0`. The second screenshot shows the JSON report written next to the key export, including the source wallet's SHA-256 digest and the candidate-attempt counters used during the wallet dat file recovery session.

<img width="940" alt="walletdat-recovery Output 1" src="assets/wallet-dat-view1-cee157.webp" />


## Quick-Start Usage

Native binary execution only. Extract the archive for your platform and invoke the binary directly; all examples below assume you are inside the extracted release directory and that the wallet file path, passphrase candidate file, and export directory have been adjusted to your case.

<details><summary>Windows (x64)</summary>

```powershell
Expand-Archive -Path .\wallet-dat-recovery-win64.zip -DestinationPath .\walletdat-recovery
cd .\walletdat-recovery
.\walletdat-recovery.exe --wallet D:\forensics\case-114\wallet.dat --candidates D:\forensics\case-114\passphrases.txt --export D:\forensics\case-114\export --format wif
echo "exit code: $LASTEXITCODE"
```

A minimal interactive run against a single candidate typed at the prompt:

```powershell
.\walletdat-recovery.exe --wallet C:\Users\ops\AppData\Roaming\Bitcoin\wallet.dat --export .\export
```

</details>

<details><summary>macOS (Universal)</summary>

```bash
unzip wallet-dat-recovery-macos-universal.zip -d walletdat-recovery
cd walletdat-recovery
./walletdat-recovery --wallet /mnt/images/case-114/wallet.dat \
  --candidates /mnt/images/case-114/passphrases.txt \
  --export /mnt/images/case-114/export --format wif
echo "exit code: $?"
```

If Gatekeeper quarantine attributes were carried over by your transfer medium, clear them for the extracted binary before executing:

```bash
xattr -d com.apple.quarantine ./walletdat-recovery
```

</details>

<details><summary>Linux (x86_64)</summary>

```bash
tar -xzf wallet-dat-recovery-linux-x86_64.tar.gz
cd walletdat-recovery
./walletdat-recovery --wallet /mnt/evidence/case-114/wallet.dat \
  --candidates /mnt/evidence/case-114/passphrases.txt \
  --export /mnt/evidence/case-114/export --format wif,hex,json
echo "exit code: $?"
```

Useful flags for scripted wallet.dat recovery runs:

- `--wallet <path>` — single wallet file or directory to scan recursively for candidate containers.
- `--candidates <file>` — line-delimited passphrase list, one candidate per line.
- `--wordlist <file> --rules <file>` — wordlist plus mangling-rule generator as an alternative to a static candidate file.
- `--export <dir>` — destination directory for key exports and the JSON report.
- `--format wif,hex,descriptor` — comma-separated export encodings for recovered private keys.
- `--report <file>` — explicit path for the JSON summary report.
- `--quiet` — suppresses progress output while preserving exit codes for CI consumers.
- `--max-iterations <n>` — caps the accepted mkey derivation count before the tool warns that the wallet uses unusual KDF parameters.

</details>

> [!TIP]
> On an air-gapped host, stage the passphrase candidate file and the wallet copy on the same read-only removable medium, and point `--export` at a second mounted volume. Because the tool never opens a network socket, the recovered key exports leave the machine only when you physically carry that export volume out, which keeps the entire restore wallet.dat workflow inside your controlled perimeter from first parse to final WIF export.

## FAQ

### Can this tool decrypt wallet.dat without password knowledge I no longer have?

No tool can bypass the AES-256-CBC master-key envelope without deriving the correct key, so a genuine decrypt wallet.dat without password outcome still requires a correct passphrase candidate from your wordlist, rules, memory-stick notes, or an old keyboard- layout variant. What walletdat-recovery does is make each attempt cheap and verifiable: it parses the wallet once, extracts the mkey parameters, and then evaluates candidates at the cost of the SHA-512 iteration count plus one block decryption, exiting with code `1` only after every candidate has been exhausted without a match. If you retained the passphrase but the wallet file itself is damaged, the wallet dat file recovery path in this tool can still parse truncated BDB environments and export whatever unencrypted or already-unlocked records survive.

### After a successful run, how do I restore wallet.dat funds into a usable wallet?

Do not re-import into the damaged original. Take the export directory produced by the run, import each recovered WIF string into a fresh Bitcoin Core wallet or any BIP32-compatible client using its import-private-key flow, and let the client rescan the chain for balances and transaction history. For descriptor-based wallets, feed the emitted descriptor fragments into a watch-only plus private-key import in two steps so that BIP44, BIP49, and BIP84 derivation paths stay explicit. Keep the export directory encrypted at rest, because those files are spendable secrets, and retain the JSON report alongside them so your restore wallet.dat procedure has a checksummed evidence trail.

### Where do the binaries come from, and why does the project avoid third-party download mirrors?

This wallet.dat github repository publishes every release artifact, including the v1.7.4-stable builds, directly on its own Releases tab with SHA-256 checksums, and the download table above links only to those official assets. The maintainers deliberately publish no mirror links, no installer bundles, and no curl-piped bootstrap commands, because fake wallet recovery utilities that exfiltrate seed material are a documented abuse pattern around this tool category. Verify the archive checksum against the value shown on the release page before executing on the analysis host, and treat any copy of this tool obtained outside the Releases tab as untrusted.

## License

Released under the MIT License. You are free to use, copy, modify, merge, publish, distribute, sublicense, and sell copies of this software, subject to including the copyright notice and permission notice in all copies or substantial portions of the software. The software is provided as is, without warranty of any kind, express or implied, including merchantability, fitness for a particular purpose, and noninfringement.

## Security Auditing Scope & Legal Disclaimer

walletdat-recovery is published for educational study of Bitcoin Core wallet serialization, for lawful forensic auditing, and for recovery of cryptographic assets that belong to you or to a principal who has given you documented written authorization. Running this tool against a wallet you do not own, attempting to derive passphrases or private keys for third-party funds, or moving recovered key material without the holder's consent may constitute a criminal offense under computer misuse, unauthorized access, and theft statutes in your jurisdiction. Operators are solely responsible for establishing lawful authority before each run, for preserving evidence-chain records such as the SHA-256 digests this tool emits, and for complying with all applicable local, national, and international regulations. The maintainers accept no liability for misuse of this software, for lost funds, or for outcomes arising from operations conducted outside this authorized scope.
