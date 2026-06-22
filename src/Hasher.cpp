#include "Hasher.h"
#include <windows.h>
#include <bcrypt.h>
#include <fstream>
#include <vector>
#include <sstream>
#include <iomanip>
#include <stdexcept>

// Используем Windows CNG (Cryptography Next Generation) — встроено в Windows Vista+
// Линковать с: bcrypt.lib

#pragma comment(lib, "bcrypt.lib")

namespace {

std::string bytesToHex(const std::vector<BYTE>& bytes) {
    std::ostringstream oss;
    for (auto b : bytes)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    return oss.str();
}

std::vector<BYTE> readFileBytes(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f.is_open())
        throw std::runtime_error("Cannot open file: " + path);
    std::streamsize size = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<BYTE> buf(static_cast<size_t>(size));
    if (!f.read(reinterpret_cast<char*>(buf.data()), size))
        throw std::runtime_error("Read error: " + path);
    return buf;
}

std::string hashData(LPCWSTR algorithm, const BYTE* data, DWORD dataLen) {
    BCRYPT_ALG_HANDLE hAlg   = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    DWORD hashLen = 0, cbData = 0;
    std::string result;

    try {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, algorithm, nullptr, 0)))
            throw std::runtime_error("BCryptOpenAlgorithmProvider failed");

        if (!BCRYPT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH,
                (PBYTE)&hashLen, sizeof(DWORD), &cbData, 0)))
            throw std::runtime_error("BCryptGetProperty failed");

        if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0)))
            throw std::runtime_error("BCryptCreateHash failed");

        if (!BCRYPT_SUCCESS(BCryptHashData(hHash, const_cast<PUCHAR>(data), dataLen, 0)))
            throw std::runtime_error("BCryptHashData failed");

        std::vector<BYTE> hash(hashLen);
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hHash, hash.data(), hashLen, 0)))
            throw std::runtime_error("BCryptFinishHash failed");

        result = bytesToHex(hash);
    }
    catch (...) {
        if (hHash) BCryptDestroyHash(hHash);
        if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
        throw;
    }

    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}

} // namespace

std::string Hasher::md5File(const std::string& path) {
    try {
        auto data = readFileBytes(path);
        return hashData(BCRYPT_MD5_ALGORITHM, data.data(), (DWORD)data.size());
    } catch (const std::exception& e) {
        return std::string("ERROR:") + e.what();
    }
}

std::string Hasher::sha256File(const std::string& path) {
    try {
        auto data = readFileBytes(path);
        return hashData(BCRYPT_SHA256_ALGORITHM, data.data(), (DWORD)data.size());
    } catch (const std::exception& e) {
        return std::string("ERROR:") + e.what();
    }
}

std::string Hasher::sha256String(const std::string& data) {
    return hashData(BCRYPT_SHA256_ALGORITHM,
                    reinterpret_cast<const BYTE*>(data.data()),
                    (DWORD)data.size());
}
