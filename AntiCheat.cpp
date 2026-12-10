// AntiCheat.cpp
// Javelin Project - Minimal Anti-Cheat guards
// Features: debugger detection, suspicious process scan, self-integrity (CRC32 + SHA-256)
//
// Integrity verification (see README.md, "Integrity Verification"):
//   * C++: compute CRC32 or SHA-256 of the *running executable* and compare to a
//     build-time constant:
//       -DJAVELIN_EXPECTED_SHA256="<64-hex>"   (optional)
//       -DJAVELIN_EXPECTED_CRC32=0x<8-hex>    (optional, legacy path)
//     When neither is set the guard is disabled (opt-in).
//   * A mismatch (or an unreadable executable) results in a guarded exit (code 3).
//   * Run the built binary with --print-hash to show its current baselines.

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

// Guarded exit codes. Windows reports process exit codes as 16-bit values, so
// keep all codes within the 16-bit range.
static const int kExitDebugger = 0xDEB;   // 3563, "DEB"ugger
static const int kExitBadProcess = 0xBAD; // 4765, "BAD" process
static const int kExitIntegrity = 3;      // integrity verification failed

static const char* kTag = "[Javelin AntiCheat] ";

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

// --- Build-time integrity constants (optional; empty/zero = guard disabled) ---
#ifndef JAVELIN_EXPECTED_SHA256
#define JAVELIN_EXPECTED_SHA256 ""
#endif
#ifndef JAVELIN_EXPECTED_CRC32
#define JAVELIN_EXPECTED_CRC32 0u // Set this at build time (e.g., -DJAVELIN_EXPECTED_CRC32=0x12345678)
#endif

// --- Utils ---
static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

// Simple CRC32 (polynomial 0xEDB88320)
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

// FIPS 180-4 SHA-256, self-contained so the guard builds with any C++17
// compiler (MSVC, MinGW-w64, Clang) and any standard library.
class Sha256 {
public:
    Sha256() { reset(); }

    void update(const uint8_t* data, size_t len) {
        length_ += len;
        while (len > 0) {
            size_t take = 64 - buflen_;
            if (take > len) take = len;
            for (size_t i = 0; i < take; ++i) {
                buf_[buflen_++] = data[i];
                if (buflen_ == 64) {
                    transform(buf_);
                    buflen_ = 0;
                }
            }
            data += take;
            len -= take;
        }
    }

    std::vector<uint8_t> digest() {
        uint64_t bits = length_ * 8u;
        uint8_t pad0 = 0x80;
        uint8_t zero = 0x00;
        update(&pad0, 1);
        while (buflen_ != 56) update(&zero, 1);
        for (int i = 7; i >= 0; --i) {
            uint8_t b = static_cast<uint8_t>(bits >> (i * 8));
            update(&b, 1);
        }
        std::vector<uint8_t> out(32);
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>(h_[i] >> 24);
            out[i * 4 + 1] = static_cast<uint8_t>(h_[i] >> 16);
            out[i * 4 + 2] = static_cast<uint8_t>(h_[i] >> 8);
            out[i * 4 + 3] = static_cast<uint8_t>(h_[i]);
        }
        return out;
    }

private:
    void reset() {
        h_[0] = 0x6a09e667u; h_[1] = 0xbb67ae85u;
        h_[2] = 0x3c6ef372u; h_[3] = 0xa54ff53au;
        h_[4] = 0x510e527fu; h_[5] = 0x9b05688cu;
        h_[6] = 0x1f83d9abu; h_[7] = 0x5be0cd19u;
        buflen_ = 0;
        length_ = 0;
    }

    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void transform(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u,
            0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) |
                   (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(p[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(p[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    uint32_t h_[8];
    uint8_t buf_[64];
    size_t buflen_;
    uint64_t length_;
};

static std::string sha256Hex(const std::vector<uint8_t>& data) {
    Sha256 s;
    s.update(data.data(), data.size());
    std::vector<uint8_t> d = s.digest();
    static const char* hexd = "0123456789abcdef";
    std::string out(64, '0');
    for (int i = 0; i < 32; ++i) {
        out[i * 2] = hexd[d[i] >> 4];
        out[i * 2 + 1] = hexd[d[i] & 0xF];
    }
    return out;
}

static std::string hexU32(uint32_t v) {
    static const char* hexd = "0123456789ABCDEF";
    std::string s(8, '0');
    for (int i = 7; i >= 0; --i) {
        s[i] = hexd[v & 0xF];
        v >>= 4;
    }
    return s;
}

// Reads the file at *path* (UTF-8) fully into memory.
static bool readFile(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streamoff size = f.tellg();
    if (size <= 0) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    if (!f.read(reinterpret_cast<char*>(out.data()), size)) return false;
    return true;
}

// Resolves the path of the running executable. Fails closed (returns false)
// if the path cannot be resolved or is truncated.
static bool getSelfPath(std::string& out) {
#ifdef _WIN32
    wchar_t w[32768];
    const DWORD cap = static_cast<DWORD>(sizeof(w) / sizeof(w[0]));
    DWORD n = GetModuleFileNameW(nullptr, w, cap);
    if (n == 0 || n >= cap) return false; // failure or truncated path
    int len = WideCharToMultiByte(CP_UTF8, 0, w, static_cast<int>(n), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return false;
    out.resize(static_cast<size_t>(len));
    WideCharToMultiByte(CP_UTF8, 0, w, static_cast<int>(n), &out[0], len, nullptr, nullptr);
    return true;
#else
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return false;
    buf[n] = '\0';
    out.assign(buf);
    return true;
#endif
}

// --- Checks ---
static bool checkDebugger() {
    if (IsDebuggerPresent()) return true;

    // Secondary anti-debug: CheckBeingDebugged flag in PEB (best-effort, MSVC only)
#ifdef _MSC_VER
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
#endif // _MSC_VER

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

// --- Self-integrity ---
static bool checkSelfIntegrityCrc(uint32_t expectedCrc) {
    std::string path;
    if (!getSelfPath(path)) return false;
    std::vector<uint8_t> bytes;
    if (!readFile(path, bytes)) return false;
    return crc32(bytes) == expectedCrc;
}

static bool checkSelfIntegritySha256(const std::string& expectedHex) {
    std::string path;
    if (!getSelfPath(path)) return false;
    std::vector<uint8_t> bytes;
    if (!readFile(path, bytes)) return false;
    return sha256Hex(bytes) == toLower(expectedHex);
}

// Utility mode: print the baselines of the running executable so they can be
// recorded as build-time constants (see README.md).
static int printSelfHashes() {
    std::string path;
    if (!getSelfPath(path)) {
        std::cerr << kTag << "Could not resolve executable path.\n";
        return kExitIntegrity;
    }
    std::vector<uint8_t> bytes;
    if (!readFile(path, bytes)) {
        std::cerr << kTag << "Could not read executable file: " << path << "\n";
        return kExitIntegrity;
    }
    std::cout << "path:   " << path << "\n";
    std::cout << "crc32:  0x" << hexU32(crc32(bytes)) << "\n";
    std::cout << "sha256: " << sha256Hex(bytes) << "\n";
    return 0;
}

int main(int argc, char** argv) {
    bool printHash = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--print-hash" || a == "--print-hashes") printHash = true;
    }
    if (printHash) return printSelfHashes();

    std::cout << kTag << "starting checks...\n";

    if (checkDebugger()) {
        std::cerr << kTag << "Debugger detected. Exiting.\n";
        return kExitDebugger;
    }

    if (checkSuspiciousProcesses()) {
        std::cerr << kTag << "Suspicious process detected. Exiting.\n";
        return kExitBadProcess;
    }

    if (std::string(JAVELIN_EXPECTED_SHA256).size() > 0) {
        if (!checkSelfIntegritySha256(JAVELIN_EXPECTED_SHA256)) {
            std::cerr << kTag << "Integrity check failed (SHA-256 mismatch). Exiting.\n";
            return kExitIntegrity; // guarded exit on non-matching hash
        }
        std::cout << kTag << "SHA-256 integrity OK.\n";
    }

    if (JAVELIN_EXPECTED_CRC32 != 0u) {
        if (!checkSelfIntegrityCrc(JAVELIN_EXPECTED_CRC32)) {
            std::cerr << kTag << "Integrity check failed (CRC mismatch). Exiting.\n";
            return kExitIntegrity; // guarded exit on non-matching hash
        }
        std::cout << kTag << "CRC32 integrity OK.\n";
    }

    std::cout << kTag << "All clear. Continue.\n";
    return 0;
}
