#include <iostream>
#include <fstream>
#include <windows.h>
#include <wincrypt.h>

const std::string EXPECTED_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

bool verifyExecutableIntegrity() {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return false;
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return false;
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return false;
    }
    char buffer[1024];
    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
        CryptHashData(hHash, (BYTE*)buffer, (DWORD)file.gcount(), 0);
    }
    BYTE rgbHash[32];
    DWORD cbHash = 32;
    CryptGetHashParam(hHash, HP_HASHVAL, rgbHash, &cbHash, 0);
    char sHash[65] = {0};
    for (DWORD i = 0; i < cbHash; i++) {
        sprintf_s(&sHash[i * 2], 3, "%02x", rgbHash[i]);
    }
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return (EXPECTED_HASH.compare(0, 64, sHash) == 0);
}