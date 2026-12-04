# Tornado-4D v5.0 (Zero-Keccak) — build & test
# GNU make 4.x: '>' is the recipe prefix (tab-free).
.RECIPEPREFIX = >

CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Wpedantic

.PHONY: all kat test bench analyze sanitize test_avx2 sanitize_avx2 bench_avx2 test_stream sanitize_stream test_avx512 nist_package clean

all: test

kat_gen: src/kat_gen.cpp include/tornado4d.hpp
>$(CXX) $(CXXFLAGS) -Iinclude $< -o $@

tests/kat_tornado4d_v5.hpp: kat_gen include/tornado4d.hpp
>./kat_gen $@

test_tornado4d: tests/test_tornado4d.cpp include/tornado4d.hpp tests/kat_tornado4d_v5.hpp
>$(CXX) $(CXXFLAGS) -Iinclude -Itests $< -o $@

test: test_tornado4d
>./test_tornado4d

bench: src/bench.cpp include/tornado4d.hpp
>$(CXX) $(CXXFLAGS) -Iinclude src/bench.cpp -o bench_tool
>./bench_tool

analyze: src/analyze_cordic.cpp include/tornado4d.hpp
>$(CXX) $(CXXFLAGS) -Iinclude src/analyze_cordic.cpp -o analyze_tool
>./analyze_tool

sanitize:
>$(CXX) $(CXXFLAGS) -g -fsanitize=address,undefined -Iinclude -Itests tests/test_tornado4d.cpp -o test_tornado4d_asan
>./test_tornado4d_asan

# ---- AVX2 targets ----------------------------------------------------------
AVX2FLAGS ?= -mavx2 -std=c++20 -O2 -Wall -Wextra -Wpedantic

test_tornado4d_avx2: tests/test_tornado4d_avx2.cpp include/tornado4d.hpp include/tornado4d_avx2.hpp include/tornado4d_kdf.hpp include/tornado4d_stream.hpp
>$(CXX) $(AVX2FLAGS) -Iinclude -Itests $< -o $@

test_avx2: test_tornado4d_avx2
>./test_tornado4d_avx2

sanitize_avx2:
>$(CXX) $(AVX2FLAGS) -g -fsanitize=address,undefined -Iinclude -Itests tests/test_tornado4d_avx2.cpp -o test_tornado4d_avx2_asan
>./test_tornado4d_avx2_asan

bench_avx2: src/bench.cpp include/tornado4d.hpp include/tornado4d_avx2.hpp
>$(CXX) $(AVX2FLAGS) -Iinclude src/bench.cpp -o bench_tool_avx2
>./bench_tool_avx2

# ---- Streaming + KDF tests (scalar fallback; no AVX2) ----------------------
STREAM_DEPS = include/tornado4d.hpp include/tornado4d_kdf.hpp \
              include/tornado4d_stream.hpp include/tornado4d_avx2.hpp \
              tests/kat_tornado4d_v5.hpp
STREAMFLAGS ?= -DT4D_NO_AVX2

test_tornado4d_stream: tests/test_tornado4d_stream.cpp $(STREAM_DEPS)
>$(CXX) $(CXXFLAGS) $(STREAMFLAGS) -Iinclude -Itests $< -o $@

test_stream: test_tornado4d_stream
>./test_tornado4d_stream

sanitize_stream:
>$(CXX) $(CXXFLAGS) $(STREAMFLAGS) -g -fsanitize=address,undefined -Iinclude -Itests tests/test_tornado4d_stream.cpp -o test_tornado4d_stream_asan
>./test_tornado4d_stream_asan

# ---- AVX-512 8-way tests (reports SKIP on non-AVX-512 hosts) ---------------
AVX512FLAGS ?= -std=c++20 -O2 -Wall -Wextra -Wpedantic

test_tornado4d_avx512: tests/test_tornado4d_avx512.cpp include/tornado4d.hpp include/tornado4d_avx512.hpp
>$(CXX) $(AVX512FLAGS) -Iinclude -Itests $< -o $@

test_avx512: test_tornado4d_avx512
>./test_tornado4d_avx512

sanitize_avx512:
>$(CXX) $(AVX512FLAGS) -g -fsanitize=address,undefined -Iinclude -Itests tests/test_tornado4d_avx512.cpp -o test_tornado4d_avx512_asan
>./test_tornado4d_avx512_asan

clean:
>rm -f kat_gen test_tornado4d test_tornado4d_asan bench_tool analyze_tool
>rm -f test_tornado4d_avx2 test_tornado4d_avx2_asan bench_tool_avx2
>rm -f test_tornado4d_stream test_tornado4d_stream_asan
>rm -f test_tornado4d_avx512 test_tornado4d_avx512_asan tornado4d_crypt

.PHONY: crypt
crypt: src/tornado4d_crypt.cpp include/tornado4d.hpp include/tornado4d_avx2.hpp include/tornado4d_kdf.hpp include/tornado4d_stream.hpp
>$(CXX) $(CXXFLAGS) -Iinclude $< -o tornado4d_crypt

nist_package: kat_gen
>chmod +x scripts/package_nist.sh
>./scripts/package_nist.sh
