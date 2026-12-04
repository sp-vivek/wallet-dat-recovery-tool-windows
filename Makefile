CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2 -Iinclude
SRC := $(wildcard src/*.cpp)
BIN := wdr-cli

.PHONY: all test clean

all: $(BIN)

$(BIN): $(SRC) include/wdr.hpp
	$(CXX) $(CXXFLAGS) $(SRC) -o $(BIN)

test: $(BIN)
	./$(BIN) --self-test

clean:
	rm -f $(BIN)
