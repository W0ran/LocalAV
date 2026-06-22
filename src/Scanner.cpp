#include "Scanner.h"
#include "Hasher.h"
#include "Logger.h"
#include <windows.h>
#include <filesystem>
#include <iostream>
#include <fstream>

namespace fs = std::filesystem;

Scanner::Scanner(SignatureDB& db) : db_(db) {}

ScanResult Scanner::scanFile(const std::string& path) {
    ScanResult result;
    result.filePath = path;
    result.isThreat = false;

    // Проверяем что файл существует и читаем
    if (!fs::exists(path)) {
        LOG.warn("Файл не найден: " + path);
        return result;
    }
    if (fs::is_directory(path)) {
        return result;
    }

    // Пропускаем файлы > 500MB (слишком долго хэшировать)
    std::error_code ec;
    auto size = fs::file_size(path, ec);
    if (!ec && size > 500ULL * 1024 * 1024) {
        LOG.debug("Пропущен (> 500MB): " + path);
        return result;
    }

    // Считаем оба хэша
    std::string md5    = Hasher::md5File(path);
    std::string sha256 = Hasher::sha256File(path);

    result.hash = sha256; // основной хэш

    if (md5.substr(0, 6) == "ERROR:" || sha256.substr(0, 6) == "ERROR:") {
        LOG.error("Ошибка хэширования: " + path + " -> " + md5);
        return result;
    }

    ThreatInfo info;
    // Проверяем сначала MD5, потом SHA256
    if (db_.isMalicious(md5, info) || db_.isMalicious(sha256, info)) {
        result.isThreat = true;
        result.threat   = info;
        LOG.threat("[УГРОЗА] " + info.severity + " | " + info.name +
                   " | " + path);
    } else {
        LOG.debug("[OK] " + path);
    }

    return result;
}

ScanStats Scanner::scanDirectory(const std::string& dir,
                                  bool autoQuarantine,
                                  const Callback& cb) {
    ScanStats stats;

    if (!fs::exists(dir)) {
        LOG.error("Директория не найдена: " + dir);
        return stats;
    }

    LOG.info("Начало сканирования: " + dir);

    // Если передан одиночный файл — сканируем напрямую
    if (fs::is_regular_file(dir)) {
        stats.scanned++;
        ScanResult res;
        try { res = scanFile(dir); }
        catch (const std::exception& ex) {
            LOG.error(std::string("Исключение: ") + ex.what());
            stats.errors++;
            return stats;
        }
        if (res.isThreat) {
            stats.threats++;
            if (autoQuarantine && quarantineFile(dir)) stats.quarantined++;
        }
        if (cb) cb(res);
        LOG.info("Сканирование завершено. Проверено: 1 | Угрозы: " +
                 std::to_string(stats.threats));
        return stats;
    }

    for (const auto& entry : fs::recursive_directory_iterator(
             dir,
             fs::directory_options::skip_permission_denied)) {
        if (!entry.is_regular_file()) continue;

        stats.scanned++;
        std::string filePath = entry.path().string();

        ScanResult res;
        try {
            res = scanFile(filePath);
        } catch (const std::exception& ex) {
            LOG.error(std::string("Исключение при сканировании: ") + ex.what());
            stats.errors++;
            continue;
        }

        if (res.isThreat) {
            stats.threats++;
            if (autoQuarantine) {
                if (quarantineFile(filePath)) {
                    stats.quarantined++;
                    LOG.info("[КАРАНТИН] " + filePath);
                }
            }
        }

        if (cb) cb(res);
    }

    LOG.info("Сканирование завершено. Проверено: " +
             std::to_string(stats.scanned) +
             " | Угрозы: " + std::to_string(stats.threats) +
             " | Ошибки: " + std::to_string(stats.errors));

    return stats;
}

bool Scanner::quarantineFile(const std::string& path) {
    try {
        fs::path src(path);
        fs::path dst = fs::path(quarantineDir_) /
                       (src.filename().string() + ".quarantined");

        fs::create_directories(quarantineDir_);
        fs::rename(src, dst);
        return true;
    } catch (const std::exception& ex) {
        LOG.error("Ошибка карантина: " + path + " -> " + ex.what());
        return false;
    }
}
