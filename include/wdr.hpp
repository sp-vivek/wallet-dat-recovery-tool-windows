#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wdr {

struct Options {
    std::string input_path;
    std::string wordlist_path;
    std::string out_dir = "wdr-out";
    std::string kdf = "auto";
    std::string masterkey_hex;
    unsigned threads = 4;
    bool repair = false;
    bool decrypt = false;
    bool carve_deleted = false;
    bool self_verify = false;
};

struct PageReport {
    std::size_t total_pages = 0;
    std::size_t magic_pages = 0;
    std::size_t damaged_headers = 0;
};

struct RecoveryReport {
    std::string input_path;
    std::string kdf;
    std::string masterkey_state = "absent";
    std::string self_digest;
    PageReport pages;
    std::size_t mkey_records = 0;
    std::size_t ckey_records = 0;
    std::size_t carved_blocks = 0;
    std::size_t wordlist_entries = 0;
    unsigned threads = 1;
    bool repair_enabled = false;
    bool decrypt_enabled = false;
    bool ok = false;
};

std::vector<std::uint8_t> read_file(const std::string& path);
std::string to_hex(const std::uint8_t* data, std::size_t size);
std::string sha256_hex(const std::uint8_t* data, std::size_t size);
PageReport scan_bdb_pages(const std::vector<std::uint8_t>& bytes, bool repair_hint);
std::size_t count_records(const std::vector<std::uint8_t>& bytes, const std::string& marker);
std::size_t carve_deleted_blocks(const std::vector<std::uint8_t>& bytes);
std::size_t count_wordlist_lines(const std::string& path);
bool write_report(const RecoveryReport& report, const std::string& out_dir);
int run_self_test();
void print_help();

}  // namespace wdr
