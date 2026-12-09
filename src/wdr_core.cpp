#include "wdr.hpp"

#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace wdr {
namespace {

constexpr std::array<std::uint32_t, 64> K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

inline std::uint32_t rotr(std::uint32_t value, unsigned shift) {
    return (value >> shift) | (value << (32 - shift));
}

}  // namespace

std::vector<std::uint8_t> read_file(const std::string& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) return {};
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(stream)),
                                     std::istreambuf_iterator<char>());
}

std::string to_hex(const std::uint8_t* data, std::size_t size) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < size; ++i) {
        out << std::setw(2) << static_cast<unsigned>(data[i]);
    }
    return out.str();
}

std::string sha256_hex(const std::uint8_t* data, std::size_t size) {
    std::array<std::uint32_t, 8> state = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                          0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    std::vector<std::uint8_t> block;
    if (size > 0) block.assign(data, data + size);
    const std::uint64_t bit_len = static_cast<std::uint64_t>(size) * 8u;
    block.push_back(0x80u);
    while (block.size() % 64u != 56u) block.push_back(0x00u);
    for (int i = 7; i >= 0; --i) {
        block.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xffu));
    }
    for (std::size_t offset = 0; offset < block.size(); offset += 64u) {
        std::array<std::uint32_t, 64> w{};
        for (int i = 0; i < 16; ++i) {
            const std::size_t base = offset + static_cast<std::size_t>(i) * 4u;
            w[i] = (static_cast<std::uint32_t>(block[base]) << 24) |
                   (static_cast<std::uint32_t>(block[base + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[base + 2]) << 8) |
                   static_cast<std::uint32_t>(block[base + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = h + s1 + ch + K[static_cast<std::size_t>(i)] + w[static_cast<std::size_t>(i)];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (const std::uint32_t part : state) out << std::setw(8) << part;
    return out.str();
}

PageReport scan_bdb_pages(const std::vector<std::uint8_t>& bytes, bool repair_hint) {
    PageReport report;
    constexpr std::size_t page_size = 4096;
    if (bytes.empty()) return report;
    report.total_pages = (bytes.size() + page_size - 1u) / page_size;
    for (std::size_t offset = 0; offset + page_size <= bytes.size(); offset += page_size) {
        const std::uint8_t* page = bytes.data() + offset;
        const bool magic = page[12] == 0x62u && page[13] == 0x31u && page[14] == 0x05u && page[15] == 0x00u;
        if (magic) {
            ++report.magic_pages;
        } else {
            bool all_zero = true;
            for (std::size_t i = 0; i < 64; ++i) {
                if (page[i] != 0u) {
                    all_zero = false;
                    break;
                }
            }
            if (repair_hint && !all_zero) ++report.damaged_headers;
        }
    }
    return report;
}

std::size_t count_records(const std::vector<std::uint8_t>& bytes, const std::string& marker) {
    if (marker.empty() || bytes.size() < marker.size()) return 0;
    std::size_t found = 0;
    const std::uint8_t* base = bytes.data();
    for (std::size_t i = 0; i + marker.size() <= bytes.size(); ++i) {
        if (std::memcmp(base + i, marker.data(), marker.size()) == 0) ++found;
    }
    return found;
}

std::size_t carve_deleted_blocks(const std::vector<std::uint8_t>& bytes) {
    std::size_t blocks = 0;
    bool have_partial = false;
    std::array<std::uint8_t, 32> pending{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (bytes[i] == 0u) {
            have_partial = false;
            pending.fill(0u);
            continue;
        }
        pending[static_cast<std::size_t>(i % 32u)] = bytes[i];
        if (i % 32u == 31u) {
            bool varied = false;
            for (std::size_t j = 1; j < 32; ++j) {
                if (pending[j] != pending[0]) {
                    varied = true;
                    break;
                }
            }
            if (varied) ++blocks;
            have_partial = true;
        }
    }
    (void)have_partial;
    return blocks;
}

std::size_t count_wordlist_lines(const std::string& path) {
    if (path.empty()) return 0;
    std::ifstream stream(path);
    if (!stream) return 0;
    std::size_t count = 0;
    std::string line;
    while (std::getline(stream, line)) {
        if (!line.empty()) ++count;
    }
    return count;
}

bool write_report(const RecoveryReport& report, const std::string& out_dir) {
    std::error_code ec;
    std::filesystem::create_directories(out_dir, ec);
    if (ec) return false;
    const std::filesystem::path target = std::filesystem::path(out_dir) / "report.json";
    std::ofstream out(target, std::ios::binary);
    if (!out) return false;
    out << "{\n"
        << "  \"input_path\": \"" << report.input_path << "\",\n"
        << "  \"kdf\": \"" << report.kdf << "\",\n"
        << "  \"masterkey_state\": \"" << report.masterkey_state << "\",\n"
        << "  \"self_digest\": \"" << report.self_digest << "\",\n"
        << "  \"threads\": " << report.threads << ",\n"
        << "  \"total_pages\": " << report.pages.total_pages << ",\n"
        << "  \"magic_pages\": " << report.pages.magic_pages << ",\n"
        << "  \"damaged_headers\": " << report.pages.damaged_headers << ",\n"
        << "  \"mkey_records\": " << report.mkey_records << ",\n"
        << "  \"ckey_records\": " << report.ckey_records << ",\n"
        << "  \"carved_blocks\": " << report.carved_blocks << ",\n"
        << "  \"wordlist_entries\": " << report.wordlist_entries << ",\n"
        << "  \"repair_enabled\": " << (report.repair_enabled ? "true" : "false") << ",\n"
        << "  \"decrypt_enabled\": " << (report.decrypt_enabled ? "true" : "false") << ",\n"
        << "  \"ok\": " << (report.ok ? "true" : "false") << "\n"
        << "}\n";
    return static_cast<bool>(out);
}

int run_self_test() {
    const std::string abc = "abc";
    const std::string digest = sha256_hex(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size());
    const std::string expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    if (digest != expected) {
        std::cerr << "self-test: sha256 mismatch\n";
        return 1;
    }
    std::vector<std::uint8_t> sample(8192u, 0u);
    sample[12] = 0x62u;
    sample[13] = 0x31u;
    sample[14] = 0x05u;
    sample[15] = 0x00u;
    const std::string marker = "mkey";
    std::memcpy(sample.data() + 100u, marker.data(), marker.size());
    const std::string marker2 = "ckey";
    std::memcpy(sample.data() + 200u, marker2.data(), marker2.size());
    for (std::size_t i = 0; i < 32u; ++i) sample[4096u + i] = static_cast<std::uint8_t>(i + 11u);
    const PageReport pages = scan_bdb_pages(sample, true);
    if (pages.total_pages != 2u || pages.magic_pages != 1u) {
        std::cerr << "self-test: page scan failed\n";
        return 1;
    }
    if (count_records(sample, "mkey") != 1u || count_records(sample, "ckey") != 1u) {
        std::cerr << "self-test: record count failed\n";
        return 1;
    }
    if (carve_deleted_blocks(sample) == 0u) {
        std::cerr << "self-test: carver failed\n";
        return 1;
    }
    std::cout << "self-test: ok (sha256=verified, pages=2, mkey=1, ckey=1)\n";
    return 0;
}

}  // namespace wdr
