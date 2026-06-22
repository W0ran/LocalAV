#include "Quarantine.h"
#include "Logger.h"
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <chrono>
#include <iomanip>
#include <random>
#include <algorithm>

namespace fs = std::filesystem;

Quarantine::Quarantine(const std::string& quarDir)
    : quarDir_(quarDir)
    , manifestPath_(quarDir + "\\manifest.txt")
{
    fs::create_directories(quarDir_);
    loadManifest();
}

std::string Quarantine::generateId() const {
    static std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<int> dist(0, 15);
    const char* hex = "0123456789abcdef";
    std::string id(12, '0');
    for (auto& c : id) c = hex[dist(rng)];
    return id;
}

std::string Quarantine::currentTimestamp() const {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

std::string Quarantine::moveToQuarantine(const std::string& filePath,
                                          const std::string& hash,
                                          const std::string& threatName) {
    if (!fs::exists(filePath)) {
        LOG.error("[Quarantine] Файл не найден: " + filePath);
        return "";
    }

    std::string id  = generateId();
    fs::path    dst = fs::path(quarDir_) / (id + ".quar");

    try {
        fs::rename(filePath, dst);
    } catch (const std::exception& ex) {
        LOG.error("[Quarantine] Ошибка перемещения: " + std::string(ex.what()));
        return "";
    }

    QuarantineEntry entry;
    entry.id           = id;
    entry.originalPath = filePath;
    entry.quarPath     = dst.string();
    entry.hash         = hash;
    entry.threatName   = threatName;
    entry.timestamp    = currentTimestamp();

    entries_.push_back(entry);
    saveManifest();

    LOG.info("[Quarantine] Добавлен: " + filePath + " -> ID=" + id);
    return id;
}

bool Quarantine::restore(const std::string& id) {
    auto it = std::find_if(entries_.begin(), entries_.end(),
        [&](const QuarantineEntry& e) { return e.id == id; });
    if (it == entries_.end()) {
        LOG.warn("[Quarantine] ID не найден: " + id);
        return false;
    }

    try {
        fs::rename(it->quarPath, it->originalPath);
        entries_.erase(it);
        saveManifest();
        LOG.info("[Quarantine] Восстановлен: " + it->originalPath);
        return true;
    } catch (const std::exception& ex) {
        LOG.error("[Quarantine] Ошибка восстановления: " + std::string(ex.what()));
        return false;
    }
}

bool Quarantine::purge(const std::string& id) {
    auto it = std::find_if(entries_.begin(), entries_.end(),
        [&](const QuarantineEntry& e) { return e.id == id; });
    if (it == entries_.end()) return false;

    std::error_code ec;
    fs::remove(it->quarPath, ec);
    entries_.erase(it);
    saveManifest();
    LOG.info("[Quarantine] Удалён навсегда: ID=" + id);
    return true;
}

void Quarantine::purgeAll() {
    for (const auto& e : entries_) {
        std::error_code ec;
        fs::remove(e.quarPath, ec);
    }
    entries_.clear();
    saveManifest();
    LOG.info("[Quarantine] Карантин очищен");
}

std::vector<QuarantineEntry> Quarantine::list() const {
    return entries_;
}

void Quarantine::loadManifest() {
    entries_.clear();
    std::ifstream f(manifestPath_);
    if (!f.is_open()) return;

    // Формат строки: id|originalPath|quarPath|hash|threatName|timestamp
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ss(line);
        QuarantineEntry e;
        std::getline(ss, e.id,           '|');
        std::getline(ss, e.originalPath, '|');
        std::getline(ss, e.quarPath,     '|');
        std::getline(ss, e.hash,         '|');
        std::getline(ss, e.threatName,   '|');
        std::getline(ss, e.timestamp,    '|');
        if (!e.id.empty()) entries_.push_back(e);
    }
}

void Quarantine::saveManifest() const {
    std::ofstream f(manifestPath_, std::ios::trunc);
    if (!f.is_open()) return;
    f << "# id|originalPath|quarPath|hash|threatName|timestamp\n";
    for (const auto& e : entries_) {
        f << e.id         << "|"
          << e.originalPath << "|"
          << e.quarPath    << "|"
          << e.hash        << "|"
          << e.threatName  << "|"
          << e.timestamp   << "\n";
    }
}
