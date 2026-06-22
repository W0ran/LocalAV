#pragma once
#include <string>
#include <vector>

struct QuarantineEntry {
    std::string id;           // уникальный ID записи
    std::string originalPath; // откуда взят файл
    std::string quarPath;     // куда перемещён
    std::string hash;
    std::string threatName;
    std::string timestamp;
};

class Quarantine {
public:
    explicit Quarantine(const std::string& quarDir);

    // Переместить файл в карантин, вернуть ID записи
    std::string moveToQuarantine(const std::string& filePath,
                                  const std::string& hash,
                                  const std::string& threatName);

    // Восстановить файл из карантина по ID
    bool restore(const std::string& id);

    // Удалить файл из карантина навсегда
    bool purge(const std::string& id);

    // Удалить всё из карантина
    void purgeAll();

    // Список всех записей
    std::vector<QuarantineEntry> list() const;

    // Загрузить/сохранить метаданные карантина
    void loadManifest();
    void saveManifest() const;

private:
    std::string quarDir_;
    std::string manifestPath_;
    std::vector<QuarantineEntry> entries_;

    std::string generateId() const;
    std::string currentTimestamp() const;
};
