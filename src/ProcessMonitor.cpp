#include "ProcessMonitor.h"
#include "Hasher.h"
#include "Logger.h"
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <unordered_set>
#include <chrono>
#include <thread>

#pragma comment(lib, "psapi.lib")

ProcessMonitor::ProcessMonitor(SignatureDB& db) : db_(db) {}

ProcessMonitor::~ProcessMonitor() {
    stop();
}

void ProcessMonitor::start(const AlertCallback& cb) {
    if (running_) return;
    callback_ = cb;
    running_  = true;
    threadHandle_ = CreateThread(nullptr, 0, threadProc, this, 0, nullptr);
    LOG.info("Мониторинг процессов запущен");
}

void ProcessMonitor::stop() {
    if (!running_) return;
    running_ = false;
    if (threadHandle_) {
        WaitForSingleObject(threadHandle_, 3000);
        CloseHandle(threadHandle_);
        threadHandle_ = nullptr;
    }
    LOG.info("Мониторинг процессов остановлен");
}

DWORD WINAPI ProcessMonitor::threadProc(LPVOID param) {
    auto* self = static_cast<ProcessMonitor*>(param);
    self->monitorLoop();
    return 0;
}

void ProcessMonitor::monitorLoop() {
    // Набор уже известных PID — чтобы не проверять одно и то же
    std::unordered_set<DWORD> knownPids;

    // Первый снимок — заполняем известные PID без проверки
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe32{};
            pe32.dwSize = sizeof(pe32);
            if (Process32First(snap, &pe32)) {
                do { knownPids.insert(pe32.th32ProcessID); } 
                while (Process32Next(snap, &pe32));
            }
            CloseHandle(snap);
        }
    }

    while (running_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) continue;

        PROCESSENTRY32 pe32{};
        pe32.dwSize = sizeof(pe32);

        if (!Process32First(snap, &pe32)) {
            CloseHandle(snap);
            continue;
        }

        do {
            DWORD pid = pe32.th32ProcessID;
            if (knownPids.count(pid)) continue; // уже видели

            knownPids.insert(pid);

            ProcessEvent evt;
            evt.pid      = pid;
            evt.name     = pe32.szExeFile;
            evt.exePath  = getProcessPath(pid);
            evt.isThreat = false;

            if (!evt.exePath.empty()) {
                std::string md5    = Hasher::md5File(evt.exePath);
                std::string sha256 = Hasher::sha256File(evt.exePath);

                ThreatInfo info;
                if (db_.isMalicious(md5, info) || db_.isMalicious(sha256, info)) {
                    evt.isThreat = true;
                    evt.threat   = info;
                    LOG.threat("[ПРОЦЕСС-УГРОЗА] PID=" + std::to_string(pid) +
                               " | " + evt.name +
                               " | " + info.name +
                               " [" + info.severity + "]");
                } else {
                    LOG.debug("[ПРОЦЕСС-OK] PID=" + std::to_string(pid) +
                              " " + evt.name);
                }
            }

            if (callback_) callback_(evt);

        } while (Process32Next(snap, &pe32));

        CloseHandle(snap);

        // Чистим PID старых завершившихся процессов раз в 60 сек
        // (опционально — для снижения роста множества)
    }
}

std::string ProcessMonitor::getProcessPath(DWORD pid) {
    HANDLE hProc = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return "";

    char buf[MAX_PATH] = {};
    DWORD size = MAX_PATH;
    QueryFullProcessImageNameA(hProc, 0, buf, &size);
    CloseHandle(hProc);
    return std::string(buf);
}
