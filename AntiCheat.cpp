// AntiCheat.cpp
// Javelin Project - Minimal Anti-Cheat guards
// Features: debugger detection, suspicious process scan, self-integrity (CRC32 + SHA-256)

#include <windows.h>
#include <intrin.h>
#include <tlhelp32.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static const char* kTag = "[Javelin AntiCheat] ";
static constexpr int kExitIntegrityFailed = 0x49; // 'I' (73): non-zero even if truncated to 8 bits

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

// --- Post-build / Masked Seal Slot (avoids self-referential hash paradox) ---
// The 16-byte prefix locates the 64-byte hex slot inside the compiled binary.
// During self-SHA-256 computation, the 64 digest bytes immediately following
// "JAVELIN_SHA256:" are treated as '0' so stamping the digest does not alter the hash.
alignas(16) static volatile const char kEmbeddedSha256Slot[81] =
    "JAVELIN_SHA256:0000000000000000000000000000000000000000000000000000000000000000";

// --- Build-time Integrity Constants ---
#ifndef JAVELIN_EXPECTED_CRC32
#define JAVELIN_EXPECTED_CRC32 0u // e.g. /DJAVELIN_EXPECTED_CRC32=0x12345678u
#endif

#ifndef JAVELIN_EXPECTED_SHA256
#define JAVELIN_EXPECTED_SHA256 "" // e.g. /DJAVELIN_EXPECTED_SHA256="64-char-hex"
#endif

// --- Utils ---
static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

static std::string narrowFromWide(const wchar_t* ws) {
    if (!ws || !*ws) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), needed, nullptr, nullptr);
    return out;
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

// Minimal dependency-free FIPS 180-4 SHA-256 implementation
namespace detail {

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static std::string sha256Hex(const uint8_t* data, size_t len) {
    static constexpr uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    uint64_t bitLen = static_cast<uint64_t>(len) * 8ull;
    size_t paddedLen = ((len + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(paddedLen, 0);
    if (len > 0) {
        std::memcpy(msg.data(), data, len);
    }
    msg[len] = 0x80u;
    for (int i = 0; i < 8; ++i) {
        msg[paddedLen - 1 - i] = static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFu);
    }

    for (size_t offset = 0; offset < paddedLen; offset += 64) {
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            size_t j = offset + static_cast<size_t>(i) * 4;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2]) << 8) |
                   (static_cast<uint32_t>(msg[j + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint32_t word : h) {
        oss << std::setw(8) << word;
    }
    return oss.str();
}

static bool constantTimeHexEquals(const std::string& a, const std::string& b) {
    if (a.size() != 64 || b.size() != 64) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < 64; ++i) {
        unsigned char ca = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(a[i])));
        unsigned char cb = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(b[i])));
        diff |= static_cast<unsigned char>(ca ^ cb);
    }
    return diff == 0;
}

static void normalizeExecutableBytesForSelfHash(std::vector<uint8_t>& bytes, const std::string& compileTimeHex) {
    static const char kPrefix[] = "JAVELIN_SHA256:";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
    for (size_t i = 0; i + kPrefixLen + 64 <= bytes.size(); ++i) {
        if (std::memcmp(bytes.data() + i, kPrefix, kPrefixLen) == 0) {
            std::memset(bytes.data() + i + kPrefixLen, '0', 64);
        }
    }
    if (compileTimeHex.size() == 64) {
        for (size_t i = 0; i + 64 <= bytes.size(); ++i) {
            if (std::memcmp(bytes.data() + i, compileTimeHex.data(), 64) == 0) {
                std::memset(bytes.data() + i, '0', 64);
            }
        }
    }
}

} // namespace detail

static bool readRunningExecutable(std::vector<uint8_t>& out) {
    std::wstring buf(MAX_PATH, L'\0');
    DWORD copied = 0;
    while (true) {
        copied = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (copied == 0) return false;
        if (copied < buf.size() - 1) {
            buf.resize(copied);
            break;
        }
        if (buf.size() >= 32768) return false;
        buf.resize(buf.size() * 2, L'\0');
    }

    std::ifstream f(buf, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamsize size = f.tellg();
    if (size <= 0) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), size));
}

// --- Checks ---
static bool checkDebugger() {
    if (IsDebuggerPresent()) return true;

#ifdef _M_IX86
    __try {
        BYTE* peb = reinterpret_cast<BYTE*>(__readfsdword(0x30));
        if (peb && peb[2]) return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
#elif defined(_M_X64)
    __try {
        BYTE* peb = reinterpret_cast<BYTE*>(__readgsqword(0x60));
        if (peb && peb[2]) return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
#endif

    return false;
}

static bool checkSuspiciousProcesses() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) {
        CloseHandle(snap);
        return false;
    }

    do {
        std::string name = toLower(narrowFromWide(pe.szExeFile));
        for (const auto& bad : kSuspiciousProcesses) {
            if (name == toLower(bad)) {
                CloseHandle(snap);
                return true;
            }
        }
    } while (Process32NextW(snap, &pe));

    CloseHandle(snap);
    return false;
}

static bool checkSelfIntegrityCrc32(uint32_t expectedCrc) {
    std::vector<uint8_t> bytes;
    if (!readRunningExecutable(bytes)) return false;
    return crc32(bytes) == expectedCrc;
}

static std::string readEmbeddedSlotSha256() {
    std::string slot;
    slot.reserve(64);
    for (size_t i = 15; i < 15 + 64; ++i) {
        slot.push_back(kEmbeddedSha256Slot[i]);
    }
    bool allZero = std::all_of(slot.begin(), slot.end(), [](char c) { return c == '0'; });
    return allZero ? std::string{} : slot;
}

static bool isValidHex64(const std::string& s) {
    if (s.size() != 64) return false;
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
}

static bool checkSelfIntegritySha256(const std::string& expectedHex, const std::string& compileTimeLiteral) {
    if (!isValidHex64(expectedHex)) return false;
    std::vector<uint8_t> bytes;
    if (!readRunningExecutable(bytes)) return false;
    detail::normalizeExecutableBytesForSelfHash(bytes, compileTimeLiteral);
    std::string actualHex = detail::sha256Hex(bytes.data(), bytes.size());
    return detail::constantTimeHexEquals(actualHex, expectedHex);
}

int main(int argc, char* argv[]) {
    if (argc >= 2 && std::string(argv[1]) == "--print-self-hash") {
        std::vector<uint8_t> bytes;
        if (!readRunningExecutable(bytes)) {
            std::cerr << kTag << "Failed to read running executable.\n";
            return 1;
        }
        uint32_t rawCrc = crc32(bytes);
        std::string compileLit(JAVELIN_EXPECTED_SHA256);
        detail::normalizeExecutableBytesForSelfHash(bytes, compileLit);
        std::string invSha = detail::sha256Hex(bytes.data(), bytes.size());
        std::cout << "CRC32=0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << rawCrc
                  << "\nSHA256=" << std::nouppercase << invSha << "\n";
        return 0;
    }

    std::cout << kTag << "starting checks...\n";

    if (checkDebugger()) {
        std::cerr << kTag << "Debugger detected. Exiting.\n";
        return 0xDEB;
    }

    if (checkSuspiciousProcesses()) {
        std::cerr << kTag << "Suspicious process detected. Exiting.\n";
        return 0xBAD;
    }

    if (JAVELIN_EXPECTED_CRC32 != 0u) {
        if (!checkSelfIntegrityCrc32(JAVELIN_EXPECTED_CRC32)) {
            std::cerr << kTag << "Integrity check failed (CRC32 mismatch). Exiting.\n";
            return kExitIntegrityFailed;
        }
    }

    const std::string compileSha(JAVELIN_EXPECTED_SHA256);
    const std::string slotSha = readEmbeddedSlotSha256();
    const std::string effectiveSha = !compileSha.empty() ? compileSha : slotSha;
    if (!effectiveSha.empty()) {
        if (!checkSelfIntegritySha256(effectiveSha, compileSha)) {
            std::cerr << kTag << "Integrity check failed (SHA-256 mismatch). Exiting.\n";
            return kExitIntegrityFailed;
        }
    }

    std::cout << kTag << "All clear. Continue.\n";
    return 0;
}
