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
