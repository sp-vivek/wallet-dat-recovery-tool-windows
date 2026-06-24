#include "wdr.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

bool needs_value(const std::string& flag) {
    return flag == "--input" || flag == "--wordlist" || flag == "--out" ||
           flag == "--threads" || flag == "--kdf" || flag == "--masterkey";
}

