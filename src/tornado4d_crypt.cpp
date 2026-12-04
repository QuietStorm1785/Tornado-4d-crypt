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
static constexpr uint8_t kMagic[4] = { 'T', '4', 'D', '5' };
static constexpr uint8_t kFormatVersion = 0x01;
static constexpr uint8_t kFlagPassword = 0x01;

static void usage(const char* p) {
    fprintf(stderr,
        "Usage:\n"
        "  %s keygen <keyfile>\n"
        "  %s encrypt <keyfile> <in> <out>\n"
        "  %s decrypt <keyfile> <in> <out>\n"
        "  %s encrypt --pass <pw> [--mem <KB>] [--passes <N>] <in> <out>\n"
        "  %s encrypt --pass-stdin [--mem <KB>] [--passes <N>] <in> <out>\n"
        "  %s decrypt --pass <pw> <in> <out>\n"
        "  %s decrypt --pass-stdin <in> <out>\n"
        "Defaults: --mem 4096 --passes 3\n",
        p, p, p, p, p, p, p);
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

static bool read_file_all(const char* path, std::vector<uint8_t>& out) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    uint8_t chunk[8192];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0)
        out.insert(out.end(), chunk, chunk + n);
    const bool err = ferror(f) != 0;
    fclose(f);
    return !err;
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

static int do_encrypt(const char* inf, const char* outf, bool use_pass,
                      const char* kf, const std::string& password,
                      uint32_t mem_kb, uint32_t passes) {
    std::vector<uint8_t> pt;
    if (!read_file_all(inf, pt)) {
        fprintf(stderr, "error: cannot read %s\n", inf);
        return 1;
    }

    uint8_t key[64] = {0};
    ExpandedKey ek{};
    uint8_t hdr[kHeaderBytes] = {0};
    memcpy(hdr, kMagic, 4);
    hdr[4] = kFormatVersion;
    hdr[5] = use_pass ? kFlagPassword : 0;

    int rc = 1;
    if (!read_urandom(hdr + 32, 16)) {
        fprintf(stderr, "error: failed to generate random nonce\n");
        goto done;
    }

    if (use_pass) {
        store32_le(hdr + 8, mem_kb);
        store32_le(hdr + 12, passes);
        if (!read_urandom(hdr + 16, 16)) {
            fprintf(stderr, "error: failed to generate random salt\n");
            goto done;
        }
        if (!tornado4d::v5::kdf::derive(
                mem_kb, passes,
                reinterpret_cast<const uint8_t*>(password.data()),
                password.size(), hdr + 16, key)) {
            fprintf(stderr, "error: KDF failed\n");
            goto done;
        }
    } else if (!load_keyfile(kf, key)) {
        fprintf(stderr, "error: bad key file %s\n", kf);
        goto done;
    }

    expand_key(key, ek);
    {
        std::vector<uint8_t> ct(pt.size());
        uint8_t tag[32];
        tornado4d::v5::avx2::tae_seal(
            ek, hdr + 32, hdr, kHeaderBytes,
            pt.empty() ? nullptr : pt.data(), pt.size(),
            ct.empty() ? nullptr : ct.data(), tag);

        FILE* fo = fopen(outf, "wb");
        if (!fo) {
            fprintf(stderr, "error: cannot write %s\n", outf);
            goto done;
        }
        const bool ok =
            fwrite(hdr, 1, kHeaderBytes, fo) == kHeaderBytes &&
            (ct.empty() || fwrite(ct.data(), 1, ct.size(), fo) == ct.size()) &&
            fwrite(tag, 1, 32, fo) == 32;
        fclose(fo);
        if (!ok) {
            fprintf(stderr, "error: write failed for %s\n", outf);
            goto done;
        }
        fprintf(stderr, "encrypted %zu bytes -> %s\n", ct.size(), outf);
        rc = 0;
    }

done:
    if (!pt.empty()) secure_zero(pt.data(), pt.size());
    secure_zero(key, sizeof(key));
    secure_zero(&ek, sizeof(ek));
    return rc;
}
static int do_decrypt(const char* inf, const char* outf, bool use_pass,
                      const char* kf, const std::string& password) {
    std::vector<uint8_t> raw;
    if (!read_file_all(inf, raw)) {
        fprintf(stderr, "error: cannot read %s\n", inf);
        return 1;
    }
    if (raw.size() < kHeaderBytes + 32) {
        fprintf(stderr, "DECRYPT FAILED (file too short)\n");
        return 1;
    }
    const uint8_t* hdr = raw.data();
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
    int rc = 1;

    if (use_pass) {
        const uint32_t file_mem = load32_le(hdr + 8);
        const uint32_t file_passes = load32_le(hdr + 12);
        if (!tornado4d::v5::kdf::derive(
                file_mem, file_passes,
                reinterpret_cast<const uint8_t*>(password.data()),
                password.size(), hdr + 16, key)) {
            fprintf(stderr, "DECRYPT FAILED (KDF error)\n");
            goto done;
        }
    } else if (!load_keyfile(kf, key)) {
        fprintf(stderr, "error: bad key file %s\n", kf);
        goto done;
    }

    expand_key(key, ek);
    {
        const size_t ct_len = raw.size() - kHeaderBytes - 32;
        const uint8_t* ct = raw.data() + kHeaderBytes;
        const uint8_t* tag = raw.data() + kHeaderBytes + ct_len;
        std::vector<uint8_t> pt(ct_len);
        const bool ok = tornado4d::v5::avx2::tae_open(
            ek, hdr + 32, hdr, kHeaderBytes,
            ct_len ? ct : nullptr, ct_len, tag,
            ct_len ? pt.data() : nullptr);
        if (!ok) {
            fprintf(stderr, "DECRYPT FAILED\n");
            goto done;
        }
        FILE* fo = fopen(outf, "wb");
        if (!fo) {
            if (!pt.empty()) secure_zero(pt.data(), pt.size());
            fprintf(stderr, "error: cannot write %s\n", outf);
            goto done;
        }
        const bool wok = pt.empty() || fwrite(pt.data(), 1, pt.size(), fo) == pt.size();
        fclose(fo);
        if (!pt.empty()) secure_zero(pt.data(), pt.size());
        if (!wok) {
            fprintf(stderr, "error: write failed for %s\n", outf);
            goto done;
        }
        fprintf(stderr, "decrypted %zu bytes -> %s\n", ct_len, outf);
        rc = 0;
    }

done:
    secure_zero(key, sizeof(key));
    secure_zero(&ek, sizeof(ek));
    return rc;
}

int main(int argc, char** argv) {
    if (argc < 2) usage(argv[0]);
    const char* mode = argv[1];

    if (strcmp(mode, "keygen") == 0) {
        if (argc != 3) usage(argv[0]);
        return do_keygen(argv[2]);
    }
    const bool is_enc = (strcmp(mode, "encrypt") == 0);
    const bool is_dec = (strcmp(mode, "decrypt") == 0);
    if (!is_enc && !is_dec) usage(argv[0]);

    uint32_t mem_kb = 4096, passes = 3;
    bool use_pass = false, pass_stdin = false;
    std::string password;
    int arg = 2;
    while (arg < argc && argv[arg][0] == '-') {
        if (strcmp(argv[arg], "--pass") == 0 && arg + 1 < argc) {
            use_pass = true;
            password = argv[arg + 1];
            arg += 2;
        } else if (strcmp(argv[arg], "--pass-stdin") == 0) {
            use_pass = true;
            pass_stdin = true;
            arg += 1;
        } else if (strcmp(argv[arg], "--mem") == 0 && arg + 1 < argc) {
            long v = atol(argv[arg + 1]);
            if (v <= 0) { fprintf(stderr, "error: --mem must be > 0\n"); return 1; }
            mem_kb = (uint32_t)v;
            arg += 2;
        } else if (strcmp(argv[arg], "--passes") == 0 && arg + 1 < argc) {
            long v = atol(argv[arg + 1]);
            if (v <= 0) { fprintf(stderr, "error: --passes must be > 0\n"); return 1; }
            passes = (uint32_t)v;
            arg += 2;
        } else {
            usage(argv[0]);
        }
    }

    if (pass_stdin && !read_password_stdin(password)) {
        fprintf(stderr, "error: failed to read password\n");
        return 1;
    }

    const char *kf = nullptr, *inf = nullptr, *outf = nullptr;
    if (use_pass) {
        if (arg + 2 != argc) usage(argv[0]);
        inf = argv[arg];
        outf = argv[arg + 1];
    } else {
        if (arg + 3 != argc) usage(argv[0]);
        kf = argv[arg];
        inf = argv[arg + 1];
        outf = argv[arg + 2];
    }

    const int rc = is_enc
        ? do_encrypt(inf, outf, use_pass, kf, password, mem_kb, passes)
        : do_decrypt(inf, outf, use_pass, kf, password);

    if (!password.empty()) secure_zero(&password[0], password.size());
    return rc;
}
