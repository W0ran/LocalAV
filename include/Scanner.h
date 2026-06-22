#pragma once
#include <string>
#include <vector>
#include <functional>
#include "SignatureDB.h"

struct ScanResult {
    std::string filePath;
    std::string hash;
    bool isThreat;
    ThreatInfo threat;
};

struct ScanStats {
    int scanned   = 0;
    int threats   = 0;
    int errors    = 0;
    int quarantined = 0;
};

class Scanner {
public:
    explicit Scanner(SignatureDB& db);

    // Колбэк: вызывается при каждой находке (угроза или чистый файл)
    using Callback = std::function<void(const ScanResult&)>;

    // Сканировать один файл
    ScanResult scanFile(const std::string& path);

    // Рекурсивно сканировать папку
    ScanStats scanDirectory(const std::string& dir,
                            bool autoQuarantine = false,
                            const Callback& cb  = nullptr);

    void setQuarantineDir(const std::string& dir) { quarantineDir_ = dir; }

private:
    SignatureDB& db_;
    std::string quarantineDir_ = "quarantine";

    bool quarantineFile(const std::string& path);
};
