#pragma once
#include <string>

class Hasher {
public:
    // Возвращает MD5 хэш файла в hex-строке
    static std::string md5File(const std::string& path);

    // Возвращает SHA256 хэш файла в hex-строке
    static std::string sha256File(const std::string& path);

    // Возвращает SHA256 строки (для тестов)
    static std::string sha256String(const std::string& data);
};
