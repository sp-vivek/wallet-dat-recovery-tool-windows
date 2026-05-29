CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2 -Iinclude
SRC := $(wildcard src/*.cpp)
BIN := wdr-cli
