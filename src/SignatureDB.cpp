#include "SignatureDB.h"
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>

// Простой JSON-парсер вручную (без сторонних зависимостей)
// Формат файла:
// {
//   "md5_or_sha256_hex": {"name": "...", "severity": "...", "description": "..."},
//   ...
// }

SignatureDB::SignatureDB() {
    loadDefaults();
}

void SignatureDB::loadDefaults() {
    // EICAR test file - стандартный тест-файл для проверки антивируса
    // MD5  : 44d88612fea8a8f36de82e1278abb02f
    // SHA256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
    db_["44d88612fea8a8f36de82e1278abb02f"] = {
        "EICAR-Test-File", "low",
        "Стандартный тест-файл антивируса. Не является реальной угрозой."
    };
    db_["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"] = {
        "EICAR-Test-File", "low",
        "Стандартный тест-файл антивируса (SHA256). Не является реальной угрозой."
    };
    // Добавь сюда реальные хэши из баз типа MalwareBazaar
}

bool SignatureDB::loadFromFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) {
        std::cerr << "[SignatureDB] Не удалось открыть файл: " << path << "\n";
        return false;
    }

    // Читаем весь файл в строку
    std::string content((std::istreambuf_iterator<char>(f)),
                         std::istreambuf_iterator<char>());

    // Убираем UTF-8 BOM если есть
    if (content.size() >= 3 &&
        (unsigned char)content[0] == 0xEF &&
        (unsigned char)content[1] == 0xBB &&
        (unsigned char)content[2] == 0xBF) {
        content = content.substr(3);
    }

    // Парсим построчно
    std::istringstream ss(content);
    std::string line;

    while (std::getline(ss, line)) {
        // Убираем \r (Windows line endings)
        if (!line.empty() && line.back() == '\r')
            line.pop_back();

        // Убираем ведущие пробелы
        size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        line = line.substr(start);

        // Строка должна начинаться с " (хэш)
        if (line.empty() || line[0] != '"') continue;

        // Извлекаем хэш
        size_t hashEnd = line.find('"', 1);
        if (hashEnd == std::string::npos) continue;
        std::string hash = line.substr(1, hashEnd - 1);

        // Хэш должен быть 32 (MD5) или 64 (SHA256) символа
        if (hash.size() != 32 && hash.size() != 64) continue;

        // Извлекаем значение поля по ключу
        auto extract = [&](const std::string& key) -> std::string {
            std::string search = "\"" + key + "\": \"";
            size_t pos = line.find(search);
            if (pos == std::string::npos) return "";
            pos += search.size();
            size_t endPos = line.find('"', pos);
            if (endPos == std::string::npos) return "";
            return line.substr(pos, endPos - pos);
        };

        ThreatInfo info;
        info.name        = extract("name");
        info.severity    = extract("severity");
        info.description = extract("description");

        if (!info.name.empty()) {
            std::transform(hash.begin(), hash.end(), hash.begin(), ::tolower);
            db_[hash] = info;
        }
    }
    return true;
}

bool SignatureDB::saveToFile(const std::string& path) const {
    // Открываем в бинарном режиме чтобы контролировать кодировку
    std::ofstream f(path, std::ios::binary);
    if (!f.is_open()) return false;

    // UTF-8 BOM — чтобы Windows корректно читал кириллицу
    f << "\xEF\xBB\xBF";

    f << "{\n";
    size_t i = 0;
    for (const auto& [hash, info] : db_) {
        f << "  \"" << hash << "\": {"
          << "\"name\": \"" << info.name << "\", "
          << "\"severity\": \"" << info.severity << "\", "
          << "\"description\": \"" << info.description << "\"}";
        if (++i < db_.size()) f << ",";
        f << "\n";
    }
    f << "}\n";
    return true;
}

bool SignatureDB::addSignature(const std::string& hash, const ThreatInfo& info) {
    std::string h = hash;
    std::transform(h.begin(), h.end(), h.begin(), ::tolower);
    db_[h] = info;
    return true;
}

bool SignatureDB::isMalicious(const std::string& hash, ThreatInfo& outInfo) const {
    std::string h = hash;
    std::transform(h.begin(), h.end(), h.begin(), ::tolower);
    auto it = db_.find(h);
    if (it != db_.end()) {
        outInfo = it->second;
        return true;
    }
    return false;
}
