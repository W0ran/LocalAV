/*
 * LocalAV — локальный антивирус для Windows
 * Использование:
 *   LocalAV.exe scan   <путь> [--quarantine] [--verbose]
 *   LocalAV.exe monitor                     [--verbose]
 *   LocalAV.exe quarantine list
 *   LocalAV.exe quarantine restore <id>
 *   LocalAV.exe quarantine purge   <id>
 *   LocalAV.exe quarantine purge-all
 *   LocalAV.exe db     add <hash> <name> <severity> [description]
 *   LocalAV.exe db     save
 */

#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <csignal>
#include <atomic>

#include "Logger.h"
#include "SignatureDB.h"
#include "Scanner.h"
#include "ProcessMonitor.h"
#include "Quarantine.h"

static const std::string DB_PATH         = "signatures.json";
static const std::string QUARANTINE_DIR  = "quarantine";
static const std::string LOG_FILE        = "av_log.txt";

std::atomic<bool> g_stop{false};

void onSignal(int) { g_stop = true; }

void printHelp() {
    std::cout << R"(
LocalAV — локальный антивирус
==============================
  scan   <путь> [--quarantine] [--verbose]
         Сканировать файл или папку.
         --quarantine  автоматически перемещать угрозы в карантин
         --verbose     показывать все файлы, а не только угрозы

  monitor [--verbose]
         Запустить фоновый мониторинг процессов.
         Нажмите Ctrl+C для остановки.

  quarantine list
         Показать содержимое карантина.

  quarantine restore <id>
         Восстановить файл из карантина.

  quarantine purge <id>
         Удалить файл из карантина навсегда.

  quarantine purge-all
         Очистить весь карантин.

  db add <hash> <name> <severity> [description]
         Добавить сигнатуру вручную.
         severity: low | medium | high | critical

  db save
         Сохранить текущую БД в файл.
)";
}

int main(int argc, char* argv[]) {
    SetConsoleOutputCP(CP_UTF8);

    if (argc < 2) { printHelp(); return 0; }

    // Флаги
    bool flagQuarantine = false;
    bool flagVerbose    = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--quarantine") flagQuarantine = true;
        if (a == "--verbose")    flagVerbose    = true;
    }

    // Инициализация
    LOG.init(LOG_FILE, flagVerbose);
    LOG.info("=== LocalAV старт ===");

    SignatureDB db;
    db.loadFromFile(DB_PATH);
    LOG.info("База сигнатур загружена: " + std::to_string(db.size()) + " записей");

    Quarantine quarantine(QUARANTINE_DIR);

    std::string cmd = argv[1];

    // ─── scan ───────────────────────────────────────────────────────────────
    if (cmd == "scan") {
        if (argc < 3) { std::cerr << "Укажите путь для сканирования.\n"; return 1; }
        std::string path = argv[2];

        Scanner scanner(db);
        scanner.setQuarantineDir(QUARANTINE_DIR);

        std::cout << "Сканирование: " << path << "\n";
        std::cout << "База сигнатур: " << db.size() << " записей\n\n";

        auto stats = scanner.scanDirectory(
            path,
            flagQuarantine,
            [](const ScanResult& r) {
                if (r.isThreat) {
                    std::cout << "[!] УГРОЗА: " << r.filePath
                              << "\n    Название: " << r.threat.name
                              << "\n    Серьёзность: " << r.threat.severity
                              << "\n    Хэш: " << r.hash << "\n\n";
                }
            }
        );

        std::cout << "\n╔══════════════════════════════╗\n";
        std::cout << "║       Результаты сканирования ║\n";
        std::cout << "╠══════════════════════════════╣\n";
        std::cout << "║ Проверено файлов : " << stats.scanned    << "\n";
        std::cout << "║ Угрозы найдены   : " << stats.threats    << "\n";
        std::cout << "║ В карантин       : " << stats.quarantined<< "\n";
        std::cout << "║ Ошибки           : " << stats.errors     << "\n";
        std::cout << "╚══════════════════════════════╝\n";

    // ─── monitor ────────────────────────────────────────────────────────────
    } else if (cmd == "monitor") {
        std::signal(SIGINT, onSignal);

        ProcessMonitor monitor(db);
        monitor.start([](const ProcessEvent& evt) {
            if (evt.isThreat) {
                std::cout << "\n[!!!] ОПАСНЫЙ ПРОЦЕСС ОБНАРУЖЕН!\n"
                          << "      PID  : " << evt.pid << "\n"
                          << "      Имя  : " << evt.name << "\n"
                          << "      Путь : " << evt.exePath << "\n"
                          << "      Угроза: " << evt.threat.name
                          << " [" << evt.threat.severity << "]\n\n";
            } else if (!evt.exePath.empty()) {
                // Тихий лог нового чистого процесса
                std::cout << "[+] " << evt.name << " (PID=" << evt.pid << ")\n";
            }
        });

        std::cout << "Мониторинг запущен. Ctrl+C для остановки.\n\n";
        while (!g_stop) Sleep(500);
        monitor.stop();
        std::cout << "\nМониторинг остановлен.\n";

    // ─── quarantine ─────────────────────────────────────────────────────────
    } else if (cmd == "quarantine") {
        if (argc < 3) { std::cerr << "Нужна подкоманда: list/restore/purge/purge-all\n"; return 1; }
        std::string sub = argv[2];

        if (sub == "list") {
            auto entries = quarantine.list();
            if (entries.empty()) {
                std::cout << "Карантин пуст.\n";
            } else {
                std::cout << "Карантин (" << entries.size() << " файлов):\n\n";
                for (const auto& e : entries) {
                    std::cout << "ID:         " << e.id          << "\n"
                              << "Оригинал:   " << e.originalPath << "\n"
                              << "Угроза:     " << e.threatName  << "\n"
                              << "Дата:       " << e.timestamp   << "\n"
                              << "Хэш:        " << e.hash        << "\n"
                              << "─────────────────────────────────\n";
                }
            }
        } else if (sub == "restore") {
            if (argc < 4) { std::cerr << "Укажите ID.\n"; return 1; }
            quarantine.restore(argv[3]);
        } else if (sub == "purge") {
            if (argc < 4) { std::cerr << "Укажите ID.\n"; return 1; }
            quarantine.purge(argv[3]);
        } else if (sub == "purge-all") {
            quarantine.purgeAll();
            std::cout << "Карантин очищен.\n";
        } else {
            std::cerr << "Неизвестная подкоманда: " << sub << "\n";
        }

    // ─── db ─────────────────────────────────────────────────────────────────
    } else if (cmd == "db") {
        if (argc < 3) { std::cerr << "Нужна подкоманда: add/save\n"; return 1; }
        std::string sub = argv[2];

        if (sub == "add") {
            if (argc < 6) {
                std::cerr << "Использование: db add <hash> <name> <severity> [description]\n";
                return 1;
            }
            ThreatInfo info;
            info.name        = argv[4];
            info.severity    = argv[5];
            info.description = (argc > 6) ? argv[6] : "";
            db.addSignature(argv[3], info);
            db.saveToFile(DB_PATH);
            std::cout << "Добавлено: " << argv[3] << " -> " << info.name << "\n";

        } else if (sub == "save") {
            db.saveToFile(DB_PATH);
            std::cout << "База сохранена: " << DB_PATH << "\n";
        }

    } else {
        std::cerr << "Неизвестная команда: " << cmd << "\n\n";
        printHelp();
        return 1;
    }

    LOG.info("=== LocalAV завершён ===");
    return 0;
}
