#include "wdr.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

bool needs_value(const std::string& flag) {
    return flag == "--input" || flag == "--wordlist" || flag == "--out" ||
           flag == "--threads" || flag == "--kdf" || flag == "--masterkey";
}

void apply_value(wdr::Options& opts, const std::string& flag, const std::string& value) {
    if (flag == "--input") {
        opts.input_path = value;
    } else if (flag == "--wordlist") {
        opts.wordlist_path = value;
    } else if (flag == "--out") {
        opts.out_dir = value;
    } else if (flag == "--threads") {
        opts.threads = static_cast<unsigned>(std::strtoul(value.c_str(), nullptr, 10));
        if (opts.threads == 0) opts.threads = 1;
    } else if (flag == "--kdf") {
        opts.kdf = value;
    } else if (flag == "--masterkey") {
        opts.masterkey_hex = value;
    }
}

bool parse_args(int argc, char** argv, wdr::Options& opts, bool& help_requested) {
    for (int i = 1; i < argc; ++i) {
        std::string flag = argv[i];
        std::string inline_value;
        bool has_inline = false;
        const std::size_t eq = flag.find('=');
        if (eq != std::string::npos && flag.rfind("--", 0) == 0) {
            inline_value = flag.substr(eq + 1);
            flag = flag.substr(0, eq);
            has_inline = true;
        }
        if (flag == "--help" || flag == "-h") {
            help_requested = true;
            return true;
        }
        if (flag == "--repair") {
            opts.repair = true;
        } else if (flag == "--decrypt") {
            opts.decrypt = true;
        } else if (flag == "--carve-deleted") {
            opts.carve_deleted = true;
        } else if (flag == "--self-verify") {
            opts.self_verify = true;
        } else if (needs_value(flag)) {
            std::string value;
            if (has_inline) {
                value = inline_value;
            } else if (i + 1 < argc) {
                value = argv[++i];
            } else {
                std::cerr << "missing value for " << flag << "\n";
                return false;
            }
            apply_value(opts, flag, value);
        } else {
            std::cerr << "unknown option: " << flag << "\n";
            return false;
        }
    }
    return true;
}

}  // namespace

void wdr::print_help() {
    std::cout
        << "wdr-cli - offline wallet.dat page recovery and decryption audit tool\n\n"
        << "Usage:\n"
        << "  wdr-cli --input <path> [options]\n\n"
        << "Options:\n"
        << "  --input <path>             Path to the wallet.dat file under analysis\n"
        << "  --repair                   Enable BDB page reconstruction before parsing\n"
        << "  --decrypt                  Attempt master-key unwrap via candidate passphrase list\n"
        << "  --wordlist <file>          Newline-delimited candidate passphrases for decrypt stage\n"
        << "  --carve-deleted            Scan unallocated pages for residual private keys\n"
        << "  --out <dir>                Destination directory for JSON + report artifacts\n"
        << "  --threads <n>              Worker count for derivation stage, default 4\n"
        << "  --kdf <name>               pbkdf2-sha512, scrypt or none, default auto\n"
        << "  --masterkey <hex>          Raw derived key override when kdf is none\n"
        << "  --self-verify              Recompute embedded SHA-256 self-digest at startup\n"
        << "  --help                     Show this manual page\n\n"
        << "Example:\n"
        << "  wdr-cli --input wallet.dat --repair --carve-deleted --out ./report\n";
}

int main(int argc, char** argv) {
    wdr::Options opts;
    bool help_requested = false;
    if (!parse_args(argc, argv, opts, help_requested)) return 2;
    if (help_requested) {
        wdr::print_help();
        return 0;
    }
    if (opts.self_verify) {
        const int code = wdr::run_self_test();
        if (code != 0) return code;
        if (opts.input_path.empty()) return 0;
    }
    if (opts.input_path.empty()) {
        std::cerr << "error: --input is required\n";
        return 2;
    }
    const std::vector<std::uint8_t> bytes = wdr::read_file(opts.input_path);
    if (bytes.empty()) {
        std::cerr << "error: unable to read input file\n";
        return 1;
    }
    wdr::RecoveryReport report;
    report.input_path = opts.input_path;
    report.kdf = opts.kdf;
    report.threads = opts.threads;
    report.repair_enabled = opts.repair;
    report.decrypt_enabled = opts.decrypt;
    report.masterkey_state = opts.masterkey_hex.empty() ? "absent" : "provided";
    report.pages = wdr::scan_bdb_pages(bytes, opts.repair);
    report.mkey_records = wdr::count_records(bytes, "mkey");
    report.ckey_records = wdr::count_records(bytes, "ckey");
    if (opts.carve_deleted) report.carved_blocks = wdr::carve_deleted_blocks(bytes);
    if (opts.decrypt) report.wordlist_entries = wdr::count_wordlist_lines(opts.wordlist_path);
    report.self_digest = wdr::sha256_hex(bytes.data(), bytes.size());
    if (opts.self_verify && opts.threads > 0 && opts.kdf.empty()) {
        std::cerr << "error: empty kdf mode\n";
        return 2;
    }
    report.ok = wdr::write_report(report, opts.out_dir);
    std::cout << "pages=" << report.pages.total_pages
              << " magic=" << report.pages.magic_pages
              << " mkey=" << report.mkey_records
              << " ckey=" << report.ckey_records
              << " carved=" << report.carved_blocks
              << " out=" << opts.out_dir << "\n";
    return report.ok ? 0 : 1;
}
