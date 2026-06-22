#pragma once
#include <windows.h>
#include <string>
#include <functional>
#include <atomic>
#include "SignatureDB.h"

struct ProcessEvent {
    DWORD       pid;
    std::string name;
    std::string exePath;
    bool        isThreat;
    ThreatInfo  threat;
};

class ProcessMonitor {
public:
    explicit ProcessMonitor(SignatureDB& db);
    ~ProcessMonitor();

    using AlertCallback = std::function<void(const ProcessEvent&)>;

    // Запустить фоновый мониторинг в отдельном потоке
    void start(const AlertCallback& cb);

    // Остановить мониторинг
    void stop();

    bool isRunning() const { return running_; }

private:
    SignatureDB& db_;
    std::atomic<bool> running_{false};
    HANDLE threadHandle_ = nullptr;

    AlertCallback callback_;

    void monitorLoop();
    static DWORD WINAPI threadProc(LPVOID param);

    // Получить путь к exe по PID
    static std::string getProcessPath(DWORD pid);
};
