#pragma once
#include <string>
#include <unordered_map>
#include <vector>

struct ThreatInfo {
    std::string name;       // Название угрозы
    std::string severity;   // "low", "medium", "high", "critical"
    std::string description;
};

class SignatureDB {
public:
    SignatureDB();
    bool loadFromFile(const std::string& path);
    bool saveToFile(const std::string& path) const;
    bool addSignature(const std::string& hash, const ThreatInfo& info);
    bool isMalicious(const std::string& hash, ThreatInfo& outInfo) const;
    size_t size() const { return db_.size(); }
    void loadDefaults(); // встроенные тестовые сигнатуры EICAR и др.

private:
    std::unordered_map<std::string, ThreatInfo> db_;
};
