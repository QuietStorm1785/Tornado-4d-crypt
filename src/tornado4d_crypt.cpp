// ============================================================================
// src/tornado4d_crypt.cpp — command-line file encrypt/decrypt utility
// ============================================================================
// File wire format (authenticated via TAE AD = 48-byte header):
//   [0..3]   magic    = "T4D5"
//   [4]      version  = 0x01
//   [5]      flags    = bit 0: 1 if password-KDF mode, 0 if raw keyfile mode
//   [6..7]   reserved = 0x0000
//   [8..11]  mem_kb   (uint32 LE; 0 in keyfile mode)
//   [12..15] passes   (uint32 LE; 0 in keyfile mode)
//   [16..31] salt     (16 random bytes in password mode; 0 in keyfile mode)
//   [32..47] nonce    (16 fresh random bytes per file)
//   [48 .. 48+N-1]    ciphertext (N bytes, N >= 0)
//   [48+N .. 48+N+31] tag (32 bytes)
// ============================================================================
#include "tornado4d.hpp"
#include "tornado4d_avx2.hpp"
#include "tornado4d_kdf.hpp"
#include "tornado4d_stream.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#endif

using namespace tornado4d::v5;

static constexpr size_t kHeaderBytes = 48;
static constexpr size_t kChunkBytes = 1u << 20;  // 1 MiB streaming chunks
static constexpr uint8_t kMagic[4] = { 'T', '4', 'D', '5' };
static constexpr uint8_t kFormatVersion = 0x01;
static constexpr uint8_t kFlagPassword = 0x01;

static void usage(const char* p) {
    fprintf(stderr,
        "Usage:\n"
        "  %s keygen <keyfile>\n"
        "  %s info <cipherfile>\n"
        "  %s encrypt <keyfile> <in> <out>\n"
        "  %s decrypt <keyfile> <in> <out>\n"
        "  %s encrypt --pass <pw> [--mem <KB>] [--passes <N>] <in> <out>\n"
        "  %s encrypt --pass-stdin [--mem <KB>] [--passes <N>] <in> <out>\n"
        "  %s decrypt --pass <pw> <in> <out>\n"
        "  %s decrypt --pass-stdin <in> <out>\n"
        "  Use '-' as <in> or <out> for stdin/stdout (pipe-friendly).\n"
        "  Add --progress for a live throughput counter (to stderr).\n"
        "Defaults: --mem 4096 --passes 3\n",
        p, p, p, p, p, p, p, p);
    exit(1);
}

static bool read_urandom(uint8_t* dst, size_t n) {
    FILE* r = fopen("/dev/urandom", "rb");
    if (!r) return false;
    const size_t got = fread(dst, 1, n, r);
    fclose(r);
    return got == n;
}

static void store32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t load32_le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool read_password_stdin(std::string& pw) {
#if defined(__unix__) || defined(__APPLE__)
    const bool is_tty = isatty(STDIN_FILENO) != 0;
    struct termios oldt{}, newt{};
    if (is_tty) {
        fprintf(stderr, "Password: ");
        fflush(stderr);
        if (tcgetattr(STDIN_FILENO, &oldt) == 0) {
            newt = oldt;
            newt.c_lflag &= (tcflag_t)~ECHO;
            tcsetattr(STDIN_FILENO, TCSANOW, &newt);
        }
    }
#endif
    pw.clear();
    int ch;
    while ((ch = fgetc(stdin)) != EOF && ch != '\n' && ch != '\r')
        pw.push_back((char)ch);
#if defined(__unix__) || defined(__APPLE__)
    if (is_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        fprintf(stderr, "\n");
    }
#endif
    return !ferror(stdin);
}

static int do_keygen(const char* path) {
    uint8_t k[64];
    if (!read_urandom(k, sizeof(k))) {
        fprintf(stderr, "error: failed to read /dev/urandom\n");
        return 1;
    }
#if defined(__unix__) || defined(__APPLE__)
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        secure_zero(k, sizeof(k));
        fprintf(stderr, "error: cannot create %s\n", path);
        return 1;
    }
    const ssize_t wrote = write(fd, k, sizeof(k));
    close(fd);
    secure_zero(k, sizeof(k));
    if (wrote != (ssize_t)sizeof(k)) {
        fprintf(stderr, "error: short write to %s\n", path);
        return 1;
    }
#else
    FILE* f = fopen(path, "wb");
    if (!f) {
        secure_zero(k, sizeof(k));
        fprintf(stderr, "error: cannot create %s\n", path);
        return 1;
    }
    const size_t wrote = fwrite(k, 1, sizeof(k), f);
    fclose(f);
    secure_zero(k, sizeof(k));
    if (wrote != sizeof(k)) {
        fprintf(stderr, "error: short write to %s\n", path);
        return 1;
    }
#endif
    fprintf(stderr, "wrote 512-bit key (0600) to %s\n", path);
    return 0;
}

static bool load_keyfile(const char* path, uint8_t key[64]) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    const size_t got = fread(key, 1, 64, f);
    fclose(f);
    return got == 64;
}

// Open "-" as stdin/stdout, otherwise a regular file.
static FILE* open_input(const char* path) {
    if (strcmp(path, "-") == 0) return stdin;
    return fopen(path, "rb");
}
static FILE* open_output(const char* path) {
    if (strcmp(path, "-") == 0) return stdout;
    return fopen(path, "wb");
}

// Live throughput counter (to stderr).
struct Progress {
    bool enabled = false;
    uint64_t done = 0;
    uint64_t last = 0;
    std::chrono::steady_clock::time_point t0{};
    const char* label = "";
    void add(uint64_t inc) {
        if (!enabled) return;
        if (done == 0) t0 = std::chrono::steady_clock::now();
        done += inc;
        if (done - last >= (1u << 22)) {
            last = done;
            const double secs = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - t0).count();
            const double mib = done / 1048576.0;
            fprintf(stderr, "\r%s %.1f MiB (%.0f MiB/s)",
                    label, mib, secs > 0.0 ? mib / secs : 0.0);
            fflush(stderr);
        }
    }
    void finish() {
        if (!enabled) return;
        const double secs = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - t0).count();
        const double mib = done / 1048576.0;
        fprintf(stderr, "\r%s %.1f MiB in %.2fs (%.0f MiB/s)\n",
                label, mib, secs, secs > 0.0 ? mib / secs : 0.0);
    }
};

// Read up to n bytes, returning count (0 on EOF, handles short reads).
static size_t read_fully(FILE* f, uint8_t* buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        const size_t r = fread(buf + got, 1, n - got, f);
        if (r == 0) break;
        got += r;
    }
    return got;
}
// Prepare the 48-byte authenticated header and derive the working key.
static bool setup_header_and_key(bool use_pass, const uint8_t fresh_nonce[16],
                                 uint32_t mem_kb, uint32_t passes,
                                 const char* kf, const std::string& password,
                                 uint8_t hdr[kHeaderBytes], uint8_t key[64]) {
    memset(hdr, 0, kHeaderBytes);
    memcpy(hdr, kMagic, 4);
    hdr[4] = kFormatVersion;
    hdr[5] = use_pass ? kFlagPassword : 0;
    memcpy(hdr + 32, fresh_nonce, 16);
    if (use_pass) {
        store32_le(hdr + 8, mem_kb);
        store32_le(hdr + 12, passes);
        if (!read_urandom(hdr + 16, 16)) {
            fprintf(stderr, "error: failed to generate random salt\n");
            return false;
        }
        if (!tornado4d::v5::kdf::derive(
                mem_kb, passes,
                reinterpret_cast<const uint8_t*>(password.data()),
                password.size(), hdr + 16, key)) {
            fprintf(stderr, "error: KDF failed\n");
            return false;
        }
    } else if (!load_keyfile(kf, key)) {
        fprintf(stderr, "error: bad key file %s\n", kf);
        return false;
    }
    return true;
}

static int stream_encrypt(FILE* fin, FILE* fout, bool use_pass, const char* kf,
                          const std::string& password, uint32_t mem_kb,
                          uint32_t passes, bool show_progress) {
    uint8_t nonce[16];
    if (!read_urandom(nonce, 16)) {
        fprintf(stderr, "error: failed to generate random nonce\n");
        return 1;
    }
    uint8_t hdr[kHeaderBytes], key[64] = {0};
    ExpandedKey ek{};
    if (!setup_header_and_key(use_pass, nonce, mem_kb, passes, kf, password, hdr, key)) {
        secure_zero(key, sizeof(key));
        return 1;
    }
    expand_key(key, ek);

    if (fwrite(hdr, 1, kHeaderBytes, fout) != kHeaderBytes) {
        fprintf(stderr, "error: write failed\n");
        secure_zero(key, sizeof(key)); secure_zero(&ek, sizeof(ek));
        return 1;
    }

    tornado4d::v5::stream::SealCtx sc;
    tornado4d::v5::stream::seal_init(sc, ek, nonce);
    tornado4d::v5::stream::seal_aad(sc, hdr, kHeaderBytes);

    Progress prog; prog.enabled = show_progress; prog.label = "Encrypting";
    std::vector<uint8_t> inbuf(kChunkBytes), outbuf(kChunkBytes + 64);
    int rc = 0;
    size_t n;
    while ((n = read_fully(fin, inbuf.data(), inbuf.size())) > 0) {
        const size_t wn = tornado4d::v5::stream::seal_update(
            sc, inbuf.data(), n, outbuf.data());
        if (wn && fwrite(outbuf.data(), 1, wn, fout) != wn) {
            fprintf(stderr, "error: write failed\n"); rc = 1; break;
        }
        prog.add(n);
    }
    if (rc == 0 && ferror(fin)) { fprintf(stderr, "error: read failed\n"); rc = 1; }
    if (rc == 0) {
        uint8_t tail[64], tag[32];
        const size_t t = tornado4d::v5::stream::seal_final(sc, tail, sizeof(tail), tag);
        if ((t && fwrite(tail, 1, t, fout) != t) ||
            fwrite(tag, 1, 32, fout) != 32) {
            fprintf(stderr, "error: write failed\n"); rc = 1;
        }
    }
    if (fflush(fout) != 0) { fprintf(stderr, "error: flush failed\n"); rc = 1; }
    prog.finish();
    if (!inbuf.empty()) secure_zero(inbuf.data(), inbuf.size());
    if (!outbuf.empty()) secure_zero(outbuf.data(), outbuf.size());
    secure_zero(key, sizeof(key));
    secure_zero(&ek, sizeof(ek));
    return rc;
}
static int stream_decrypt(FILE* fin, FILE* fout, bool use_pass, const char* kf,
                          const std::string& password, bool show_progress) {
    uint8_t hdr[kHeaderBytes];
    if (read_fully(fin, hdr, kHeaderBytes) != kHeaderBytes) {
        fprintf(stderr, "DECRYPT FAILED (file too short)\n");
        return 1;
    }
    if (memcmp(hdr, kMagic, 4) != 0 || hdr[4] != kFormatVersion) {
        fprintf(stderr, "DECRYPT FAILED (bad header)\n");
        return 1;
    }
    const bool file_uses_pass = (hdr[5] & kFlagPassword) != 0;
    if (file_uses_pass != use_pass) {
        fprintf(stderr, "DECRYPT FAILED (mode mismatch: file %s password)\n",
                file_uses_pass ? "requires" : "does not use");
        return 1;
    }

    uint8_t key[64] = {0};
    ExpandedKey ek{};
    if (use_pass) {
        if (!tornado4d::v5::kdf::derive(
                load32_le(hdr + 8), load32_le(hdr + 12),
                reinterpret_cast<const uint8_t*>(password.data()),
                password.size(), hdr + 16, key)) {
            fprintf(stderr, "DECRYPT FAILED (KDF error)\n");
            return 1;
        }
    } else if (!load_keyfile(kf, key)) {
        fprintf(stderr, "error: bad key file %s\n", kf);
        return 1;
    }
    expand_key(key, ek);

    tornado4d::v5::stream::OpenCtx oc;
    tornado4d::v5::stream::open_init(oc, ek, hdr + 32);
    tornado4d::v5::stream::open_aad(oc, hdr, kHeaderBytes);

    Progress prog; prog.enabled = show_progress; prog.label = "Decrypting";
    std::vector<uint8_t> inbuf(kChunkBytes + 32), outbuf(kChunkBytes + 64);
    std::vector<uint8_t> pend;  // trailing bytes held back (last 32 = tag)
    pend.reserve(kChunkBytes + 64);
    int rc = 0;
    size_t n;
    while ((n = read_fully(fin, inbuf.data(), inbuf.size())) > 0) {
        pend.insert(pend.end(), inbuf.data(), inbuf.data() + n);
        if (pend.size() > 32) {
            const size_t proc = pend.size() - 32;
            const size_t wn = tornado4d::v5::stream::open_update(
                oc, pend.data(), proc, outbuf.data());
            if (wn && fwrite(outbuf.data(), 1, wn, fout) != wn) {
                fprintf(stderr, "error: write failed\n"); rc = 1; break;
            }
            prog.add(proc);
            pend.erase(pend.begin(), pend.begin() + proc);
        }
    }
    if (rc == 0 && ferror(fin)) { fprintf(stderr, "error: read failed\n"); rc = 1; }
    if (rc == 0) {
        if (pend.size() != 32) {
            fprintf(stderr, "DECRYPT FAILED (truncated)\n"); rc = 1;
        } else {
            uint8_t otail[64];
            const bool ok = tornado4d::v5::stream::open_final(
                oc, otail, sizeof(otail), pend.data());
            if (ok) {
                const size_t rem = oc.tail_len;
                if (rem && fwrite(otail, 1, rem, fout) != rem) {
                    fprintf(stderr, "error: write failed\n"); rc = 1; }
            } else {
                fprintf(stderr, "DECRYPT FAILED\n"); rc = 1;
            }
        }
    }
    if (rc == 0 && fflush(fout) != 0) { fprintf(stderr, "error: flush failed\n"); rc = 1; }
    prog.finish();
    if (!inbuf.empty()) secure_zero(inbuf.data(), inbuf.size());
    if (!outbuf.empty()) secure_zero(outbuf.data(), outbuf.size());
    if (!pend.empty()) secure_zero(pend.data(), pend.size());
    secure_zero(key, sizeof(key));
    secure_zero(&ek, sizeof(ek));
    return rc;
}
// Print header metadata without decrypting.
static int do_info(const char* inf) {
    FILE* f = open_input(inf);
    if (!f) { fprintf(stderr, "error: cannot read %s\n", inf); return 1; }
    uint8_t hdr[kHeaderBytes];
    if (read_fully(f, hdr, kHeaderBytes) != kHeaderBytes) {
        fprintf(stderr, "error: not a Tornado-4D file (too short)\n");
        if (f != stdin) fclose(f);
        return 1;
    }
    if (memcmp(hdr, kMagic, 4) != 0) {
        fprintf(stderr, "error: not a Tornado-4D file (bad magic)\n");
        if (f != stdin) fclose(f);
        return 1;
    }
    long long total = -1;
    if (f != stdin) {
        const long pos = ftell(f);
        if (fseek(f, 0, SEEK_END) == 0) { total = ftell(f); if (pos >= 0) fseek(f, pos, SEEK_SET); }
    }
    const bool pw = (hdr[5] & kFlagPassword) != 0;
    printf("Tornado-4D v5.0 encrypted file\n");
    printf("  format version : %u\n", hdr[4]);
    printf("  key mode       : %s\n",
           pw ? "password (memory-hard KDF)" : "raw 512-bit keyfile");
    if (pw) {
        printf("  kdf mem_kb     : %u\n", load32_le(hdr + 8));
        printf("  kdf passes     : %u\n", load32_le(hdr + 12));
    }
    printf("  salt           : ");
    for (int i = 0; i < 16; ++i) printf("%02x", hdr[16 + i]);
    printf("\n  nonce          : ");
    for (int i = 0; i < 16; ++i) printf("%02x", hdr[32 + i]);
    printf("\n");
    if (total >= 0) {
        printf("  ciphertext len : %lld bytes\n",
               total - (long long)kHeaderBytes - 32);
        printf("  total file     : %lld bytes\n", total);
    }
    if (f != stdin) fclose(f);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) usage(argv[0]);
    const char* mode = argv[1];

    if (strcmp(mode, "keygen") == 0) {
        if (argc != 3) usage(argv[0]);
        return do_keygen(argv[2]);
    }
    if (strcmp(mode, "info") == 0) {
        if (argc != 3) usage(argv[0]);
        return do_info(argv[2]);
    }
    const bool is_enc = (strcmp(mode, "encrypt") == 0);
    const bool is_dec = (strcmp(mode, "decrypt") == 0);
    if (!is_enc && !is_dec) usage(argv[0]);

    uint32_t mem_kb = 4096, passes = 3;
    bool use_pass = false, pass_stdin = false, show_progress = false;
    std::string password;
    int arg = 2;
    while (arg < argc && argv[arg][0] == '-' && strcmp(argv[arg], "-") != 0) {
        if (strcmp(argv[arg], "--pass") == 0 && arg + 1 < argc) {
            use_pass = true; password = argv[arg + 1]; arg += 2;
        } else if (strcmp(argv[arg], "--pass-stdin") == 0) {
            use_pass = true; pass_stdin = true; arg += 1;
        } else if (strcmp(argv[arg], "--mem") == 0 && arg + 1 < argc) {
            long v = atol(argv[arg + 1]);
            if (v <= 0) { fprintf(stderr, "error: --mem must be > 0\n"); return 1; }
            mem_kb = (uint32_t)v; arg += 2;
        } else if (strcmp(argv[arg], "--passes") == 0 && arg + 1 < argc) {
            long v = atol(argv[arg + 1]);
            if (v <= 0) { fprintf(stderr, "error: --passes must be > 0\n"); return 1; }
            passes = (uint32_t)v; arg += 2;
        } else if (strcmp(argv[arg], "--progress") == 0) {
            show_progress = true; arg += 1;
        } else {
            usage(argv[0]);
        }
    }

    const char *kf = nullptr, *inf = nullptr, *outf = nullptr;
    if (use_pass) {
        if (arg + 2 != argc) usage(argv[0]);
        inf = argv[arg]; outf = argv[arg + 1];
    } else {
        if (arg + 3 != argc) usage(argv[0]);
        kf = argv[arg]; inf = argv[arg + 1]; outf = argv[arg + 2];
    }
    if (pass_stdin) {
        if (strcmp(inf, "-") == 0) {
            fprintf(stderr, "error: --pass-stdin cannot be combined with '-' input\n");
            return 1;
        }
        if (!read_password_stdin(password)) {
            fprintf(stderr, "error: failed to read password\n");
            return 1;
        }
    }

    FILE* fin = open_input(inf);
    if (!fin) { fprintf(stderr, "error: cannot read %s\n", inf); return 1; }

    // Decryption to a real path writes to a temp file, renamed only after
    // authentication succeeds (plaintext never released on failure).
    std::string tmp_path, final_path;
    FILE* fout = nullptr;
    const bool to_stdout = (strcmp(outf, "-") == 0);
    if (is_dec && !to_stdout) {
        final_path = outf;
        tmp_path = std::string(outf) + ".part";
        fout = fopen(tmp_path.c_str(), "wb");
    } else {
        fout = open_output(outf);
    }
    if (!fout) {
        fprintf(stderr, "error: cannot write %s\n", outf);
        if (fin != stdin) fclose(fin);
        return 1;
    }

    const int rc = is_enc
        ? stream_encrypt(fin, fout, use_pass, kf, password, mem_kb, passes, show_progress)
        : stream_decrypt(fin, fout, use_pass, kf, password, show_progress);

    if (fin != stdin) fclose(fin);
    if (fout != stdout) fclose(fout);

    if (is_dec && !to_stdout) {
        if (rc == 0) {
            if (rename(tmp_path.c_str(), final_path.c_str()) != 0) {
                fprintf(stderr, "error: cannot rename %s\n", tmp_path.c_str());
                remove(tmp_path.c_str());
                if (!password.empty()) secure_zero(&password[0], password.size());
                return 1;
            }
            fprintf(stderr, "decrypted -> %s\n", final_path.c_str());
        } else {
            remove(tmp_path.c_str());
        }
    }

    if (!password.empty()) secure_zero(&password[0], password.size());
    return rc;
}
