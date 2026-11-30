// AntiCheat.cpp
// Javelin Project - Windows anti-cheat guards
// Features: debugger detection, suspicious process scan, optional self-integrity
// (SHA-256 preferred, legacy CRC32 retained for compatibility).
//
// Build:
//   cl /EHsc /W4 /DJAVELIN_EXPECTED_SHA256="\"<64 hex chars>\"" AntiCheat.cpp
// Or set JAVELIN_EXPECTED_SHA256 in the runtime environment.

#include <windows.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <algorithm>
#include <cstdlib>

#pragma comment(lib, "bcrypt.lib")

static const char* kTag = "[Javelin AntiCheat] ";

static std::vector<std::string> kSuspiciousProcesses = {
    "cheatengine.exe", "ollydbg.exe", "x64dbg.exe", "x32dbg.exe",
    "httpdebuggerui.exe", "ida.exe", "ida64.exe", "scylla.exe",
    "processhacker.exe", "cheat engine.exe"
};

static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static std::string envVar(const char* name) {
    DWORD len = GetEnvironmentVariableA(name, nullptr, 0);
    if (len == 0) return std::string();
    std::string value(len, '\0');
    GetEnvironmentVariableA(name, &value[0], len);
    return value;
}

static uint32_t crc32(const std::vector<uint8_t>& data) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint8_t b : data) {
        crc ^= b;
        for (int i = 0; i < 8; ++i) {
            uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static bool readFileBytes(const std::wstring& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streamsize size = f.tellg();
    if (size <= 0) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), size));
}

static bool modulePath(std::wstring& out) {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    out.assign(path, n);
    return true;
}

static bool sha256File(const std::wstring& path, std::string& hexOut) {
    std::vector<uint8_t> bytes;
    if (!readFileBytes(path, bytes)) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    do {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) break;
        if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0))) break;
        DWORD cbHash = 0, cbData = 0;
        if (!BCRYPT_SUCCESS(BCryptGetProperty(hash, BCRYPT_HASH_LENGTH, &cbHash, sizeof(cbHash), &cbData, 0))) break;
        std::vector<uint8_t> digest(cbHash);
        if (!BCRYPT_SUCCESS(BCryptHashData(hash, bytes.data(), static_cast<DWORD>(bytes.size()), 0))) break;
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest.data(), static_cast<DWORD>(digest.size()), 0))) break;
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (uint8_t b : digest) oss << std::setw(2) << static_cast<int>(b);
        hexOut = oss.str();
        ok = (hexOut.size() == 64);
    } while (false);

    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static bool checkDebugger() {
    if (IsDebuggerPresent()) return true;
#if defined(_M_IX86)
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
    PROCESSENTRY32A pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32First(snap, &pe)) {
        do {
            std::string name = toLower(pe.szExeFile);
            for (const auto& bad : kSuspiciousProcesses) {
                if (name == toLower(bad)) { found = true; break; }
            }
        } while (!found && Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static std::string expectedSha256() {
    std::string e = toLower(envVar("JAVELIN_EXPECTED_SHA256"));
    if (!e.empty()) return e;
#ifdef JAVELIN_EXPECTED_SHA256
    return toLower(std::string(JAVELIN_EXPECTED_SHA256));
#else
    return std::string();
#endif
}

#ifndef JAVELIN_EXPECTED_CRC32
#define JAVELIN_EXPECTED_CRC32 0u
#endif

int main() {
    std::cout << kTag << "starting checks...\n";

    std::wstring self;
    if (!modulePath(self)) {
        std::cerr << kTag << "Cannot locate own executable. Exiting.\n";
        return 13;
    }

    std::string expectedSha = expectedSha256();
    if (!expectedSha.empty()) {
        std::string actualSha;
        if (!sha256File(self, actualSha) || actualSha != expectedSha) {
            std::cerr << kTag << "Integrity check failed (SHA-256 mismatch). Exiting.\n";
            return 10;
        }
        std::cout << kTag << "SHA-256 integrity OK.\n";
    } else if (JAVELIN_EXPECTED_CRC32 != 0u) {
        std::vector<uint8_t> bytes;
        if (!readFileBytes(self, bytes) || crc32(bytes) != JAVELIN_EXPECTED_CRC32) {
            std::cerr << kTag << "Integrity check failed (legacy CRC32 mismatch). Exiting.\n";
            return 10;
        }
        std::cout << kTag << "Legacy CRC32 integrity OK.\n";
    } else {
        std::cout << kTag << "JAVELIN_EXPECTED_SHA256 not set; integrity check skipped.\n";
    }

    if (checkDebugger()) {
        std::cerr << kTag << "Debugger detected. Exiting.\n";
        return 11;
    }
    if (checkSuspiciousProcesses()) {
        std::cerr << kTag << "Suspicious process detected. Exiting.\n";
        return 12;
    }

    std::cout << kTag << "All clear. Continue.\n";
    return 0;
}
