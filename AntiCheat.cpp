// AntiCheat.cpp
// Javelin Project - Minimal Anti-Cheat guards
// Features: debugger detection, suspicious process scan, self-integrity (SHA-256 + CRC32)
//
// Integrity model (fixes feat #3 / #4):
//   The running executable carries a trailer of the form
//       [JAVELIN-INTEG]<64 hex chars>
//   where the 64 hex chars are the SHA-256 of the executable with that
//   64-char field zeroed. A seal step (run once after each build, before
//   shipping) computes that hash and patches the field in place:
//       ./javelin-anticheat --seal
//   At runtime the guard locates the trailer, zeroes the field in memory,
//   hashes the rest of the image, and compares. An unsealed executable has
//   no trailer and the check is skipped (verification is optional).
//
// CLI:
//   ./javelin-anticheat              full checks (debugger, processes, integrity)
//   ./javelin-anticheat --seal       stamp/refresh the integrity trailer
//   ./javelin-anticheat --print-hash print path, sealed state, SHA-256, CRC32
//
// Exit codes:
//   0     all clear (or integrity check disabled while unsealed)
//   0xDEB debugger detected
//   0xBAD suspicious process detected
//   0xC1C integrity mismatch (tampered or wrong expected hash)

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#else
#include <cstdio>
#include <dirent.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include <unistd.h>
#endif

static const char* kTag = "[Javelin AntiCheat] ";

// Exit codes (see header comment; 0xCRC was an invalid hex literal before).
static const int EXIT_DEBUGGER = 0xDEB;
static const int EXIT_BAD_PROCESS = 0xBAD;
static const int EXIT_INTEGRITY = 0xC1C;

// --- Configurable lists ---
static std::vector<std::string> kSuspiciousProcesses = {
    "cheatengine.exe",
    "ollydbg.exe",
    "x64dbg.exe",
    "httpdebuggerui.exe",
    "ida.exe",
    "ida64.exe",
    "scylla.exe",
    "processhacker.exe"
};

// --- Utils ---
static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

static std::string toHexLower(const std::vector<uint8_t>& bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

// Simple CRC32 (polynomial 0xEDB88320). Kept for change detection / quick
// sanity output; SHA-256 below is the integrity primitive.
static uint32_t crc32(const std::vector<uint8_t>& data) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint8_t b : data) {
        crc ^= b;
        for (int i = 0; i < 8; ++i) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

// --- SHA-256 (FIPS 180-4) ---
struct Sha256 {
    uint32_t h[8];
    uint64_t bitlen = 0;
    uint8_t buf[64];
    size_t buflen = 0;

    Sha256() {
        h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
    }

    static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void block(const uint8_t* p) {
        static const uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(p[i*4]) << 24) | (uint32_t(p[i*4+1]) << 16) |
                   (uint32_t(p[i*4+2]) << 8) | uint32_t(p[i*4+3]);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    void update(const uint8_t* p, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            buf[buflen++] = p[i];
            if (buflen == 64) { block(buf); bitlen += 512; buflen = 0; }
        }
    }

    std::vector<uint8_t> finish() {
        uint64_t bits = bitlen + uint64_t(buflen) * 8;
        buf[buflen++] = 0x80;
        if (buflen > 56) {
            while (buflen < 64) buf[buflen++] = 0;
            block(buf); buflen = 0;
        }
        while (buflen < 56) buf[buflen++] = 0;
        for (int i = 7; i >= 0; --i) buf[buflen++] = uint8_t(bits >> (i * 8));
        block(buf);
        std::vector<uint8_t> out(32);
        for (int i = 0; i < 8; ++i) {
            out[i*4+0] = uint8_t(h[i] >> 24); out[i*4+1] = uint8_t(h[i] >> 16);
            out[i*4+2] = uint8_t(h[i] >> 8);  out[i*4+3] = uint8_t(h[i]);
        }
        return out;
    }
};

static std::string sha256Hex(const std::vector<uint8_t>& data) {
    Sha256 ctx;
    ctx.update(data.data(), data.size());
    return toHexLower(ctx.finish());
}

// --- Self-integrity seal ---
// Trailer layout: 15-byte tag, then exactly 64 hex chars (the hash field).
static const char kIntegrityTag[15] = {'[','J','A','V','E','L','I','N','-','I','N','T','E','G',']'};
static const size_t kHashFieldLen = 64;

struct IntegrityStatus {
    std::string path;
    bool sealed = false;
    std::string expectedHex; // contents of the seal field (when sealed)
    std::string actualHex;   // hash of the image with the field zeroed
    uint32_t crc = 0;        // CRC32 of the whole file (whole-image reference)
};

static bool readFile(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streamsize size = f.tellg();
    if (size <= 0) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    if (!f.read(reinterpret_cast<char*>(out.data()), size)) return false;
    return true;
}

static std::string selfExecutablePath() {
#ifdef _WIN32
    char path[MAX_PATH]{};
    DWORD n = GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    return std::string(path);
#elif defined(__APPLE__)
    uint32_t size = 0;
    if (_NSGetExecutablePath(nullptr, &size) != 0 && size == 0) return {};
    std::vector<char> buf(size);
    if (_NSGetExecutablePath(buf.data(), &size) != 0) return {};
    return std::string(buf.data());
#else
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf);
#endif
}

// Locate the seal trailer; returns offset of the hash field, or npos.
// The trailer always sits at the very end, so only the last 4 KiB is scanned.
static size_t findHashField(const std::vector<uint8_t>& image) {
    if (image.size() < sizeof(kIntegrityTag) + kHashFieldLen) return std::string::npos;
    size_t windowStart = image.size() >= 4096 ? image.size() - 4096 : 0;
    std::string tail(image.begin() + windowStart, image.end());
    size_t pos = tail.rfind(std::string(kIntegrityTag, sizeof(kIntegrityTag)));
    if (pos == std::string::npos) return std::string::npos;
    size_t fieldOffset = windowStart + pos + sizeof(kIntegrityTag);
    if (fieldOffset + kHashFieldLen > image.size()) return std::string::npos;
    return fieldOffset;
}

static IntegrityStatus inspectSelfImage(const std::string& path, std::vector<uint8_t>& image) {
    IntegrityStatus st;
    st.path = path;
    st.crc = crc32(image);
    size_t field = findHashField(image);
    if (field == std::string::npos) return st; // unsealed
    st.sealed = true;
    st.expectedHex.assign(image.begin() + field, image.begin() + field + kHashFieldLen);
    // Hash the image with the hash field zeroed (the seal step defines the
    // digest over this view, so patching the field cannot change the hash).
    std::vector<uint8_t> view = image;
    std::memset(view.data() + field, '0', kHashFieldLen);
    st.actualHex = sha256Hex(view);
    return st;
}

static IntegrityStatus inspectSelf() {
    std::string path = selfExecutablePath();
    std::vector<uint8_t> image;
    if (path.empty() || !readFile(path, image)) return {};
    return inspectSelfImage(path, image);
}

// --- Checks ---
#ifdef _WIN32
static bool checkDebugger() {
    if (IsDebuggerPresent()) return true;

    // Secondary anti-debug: CheckBeingDebugged flag in PEB (best-effort)
#ifdef _M_IX86
    // 32-bit: fs:[30h] -> PEB, offset 2 = BeingDebugged (BYTE)
    __try {
        BYTE* peb = *(BYTE**)_readfsdword(0x30);
        if (peb && peb[2]) return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
#elif defined(_M_X64)
    // 64-bit: gs:[60h] -> PEB
    __try {
        BYTE* peb = *(BYTE**)_readgsqword(0x60);
        if (peb && peb[2]) return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
#endif

    return false;
}

static bool checkSuspiciousProcesses() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32First(snap, &pe)) {
        CloseHandle(snap);
        return false;
    }

    do {
        std::string name = toLower(pe.szExeFile);
        for (const auto& bad : kSuspiciousProcesses) {
            if (name == toLower(bad)) {
                CloseHandle(snap);
                return true;
            }
        }
    } while (Process32Next(snap, &pe));

    CloseHandle(snap);
    return false;
}
#else
// POSIX builds: kept so the guard compiles and can be exercised on dev
// machines / CI; the Windows implementation above is the shipping target.
static bool checkDebugger() {
    // No portable equivalent of IsDebuggerPresent in this minimal guard.
    return false;
}

static bool checkSuspiciousProcesses() {
    DIR* dir = opendir("/proc");
    if (!dir) return false;
    bool found = false;
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr && !found) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        std::string commPath = std::string("/proc/") + ent->d_name + "/comm";
        std::ifstream f(commPath);
        if (!f) continue;
        std::string name;
        std::getline(f, name);
        for (const auto& bad : kSuspiciousProcesses) {
            if (name == bad) { found = true; break; }
        }
    }
    closedir(dir);
    return found;
}
#endif

// --- Entry helper (legacy CRC32 baseline; prefer the seal flow below) ---
#ifndef JAVELIN_EXPECTED_CRC32
#define JAVELIN_EXPECTED_CRC32 0u  // Set this at build time (e.g., /DJAVELIN_EXPECTED_CRC32=0x12345678)
#endif

static bool checkSelfIntegrity(uint32_t expectedCrc) {
    std::string path = selfExecutablePath();
    std::vector<uint8_t> bytes;
    if (path.empty() || !readFile(path, bytes)) return false;
    return crc32(bytes) == expectedCrc;
}

// --- Seal: stamp the integrity trailer into the built executable ---
static int cmdSeal(const std::string& target) {
    std::vector<uint8_t> image;
    if (!readFile(target, image)) {
        std::cerr << kTag << "--seal: cannot read " << target << "\n";
        return 1;
    }
    size_t field = findHashField(image);
    if (field == std::string::npos) {
        // Append trailer: tag + zeroed hash field, then patch.
        image.insert(image.end(), kIntegrityTag, kIntegrityTag + sizeof(kIntegrityTag));
        image.insert(image.end(), kHashFieldLen, '0');
        field = image.size() - kHashFieldLen;
    }
    std::vector<uint8_t> view = image;
    std::memset(view.data() + field, '0', kHashFieldLen);
    std::string hash = sha256Hex(view);
    std::memcpy(image.data() + field, hash.data(), kHashFieldLen);

    std::ofstream f(target, std::ios::binary | std::ios::trunc);
    if (!f) {
        std::cerr << kTag << "--seal: cannot write " << target << "\n";
        return 1;
    }
    f.write(reinterpret_cast<const char*>(image.data()), image.size());
    if (!f) {
        std::cerr << kTag << "--seal: write failed\n";
        return 1;
    }
    std::cout << kTag << "sealed " << target << "\n  SHA-256: " << hash << "\n";
    return 0;
}

static int cmdPrintHash(const std::string& target) {
    std::vector<uint8_t> image;
    if (!readFile(target, image)) {
        std::cerr << kTag << "--print-hash: cannot read " << target << "\n";
        return 1;
    }
    IntegrityStatus st = inspectSelfImage(target, image);
    std::cout << "path:   " << st.path << "\n"
              << "sealed: " << (st.sealed ? "yes" : "no") << "\n"
              << "sha256: " << (st.sealed ? st.actualHex : sha256Hex(image)) << "\n"
              << "crc32:  " << toHexLower({uint8_t(st.crc >> 24), uint8_t(st.crc >> 16),
                                           uint8_t(st.crc >> 8), uint8_t(st.crc)}) << "\n";
    return 0;
}

int main(int argc, char** argv) {
    std::string arg1 = argc > 1 ? argv[1] : "";

    if (arg1 == "--seal") {
        std::string target = argc > 2 ? argv[2] : selfExecutablePath();
        if (target.empty()) {
            std::cerr << kTag << "--seal: cannot resolve executable path\n";
            return 1;
        }
        return cmdSeal(target);
    }

    if (arg1 == "--print-hash") {
        std::string target = argc > 2 ? argv[2] : selfExecutablePath();
        if (target.empty()) {
            std::cerr << kTag << "--print-hash: cannot resolve executable path\n";
            return 1;
        }
        return cmdPrintHash(target);
    }

    std::cout << kTag << "starting checks...\n";

    if (checkDebugger()) {
        std::cerr << kTag << "Debugger detected. Exiting.\n";
        return EXIT_DEBUGGER;
    }

    if (checkSuspiciousProcesses()) {
        std::cerr << kTag << "Suspicious process detected. Exiting.\n";
        return EXIT_BAD_PROCESS;
    }

    if (JAVELIN_EXPECTED_CRC32 != 0u) {
        if (!checkSelfIntegrity(JAVELIN_EXPECTED_CRC32)) {
            std::cerr << kTag << "Integrity check failed (CRC mismatch). Exiting.\n";
            return EXIT_INTEGRITY;
        }
    }

    IntegrityStatus st = inspectSelf();
    if (!st.sealed) {
        std::cout << kTag << "Executable not sealed; integrity check disabled. "
                     "(Build, then run: ./<binary> --seal)\n";
    } else if (st.actualHex != toLower(st.expectedHex)) {
        std::cerr << kTag << "Integrity check failed (SHA-256 mismatch). Exiting.\n"
                  << "  expected: " << toLower(st.expectedHex) << "\n"
                  << "  actual:   " << st.actualHex << "\n";
        return EXIT_INTEGRITY;
    } else {
        std::cout << kTag << "Integrity OK (SHA-256 " << st.actualHex.substr(0, 16) << "…).\n";
    }

    std::cout << kTag << "All clear. Continue.\n";
    return 0;
}