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
