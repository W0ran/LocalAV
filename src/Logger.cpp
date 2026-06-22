#include "Logger.h"
#include <windows.h>
#include <iostream>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::init(const std::string& logFile, bool verbose) {
    std::lock_guard<std::mutex> lock(mtx_);
    verbose_ = verbose;
    file_.open(logFile, std::ios::app);
}

std::string Logger::timestamp() const {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

std::string Logger::levelStr(LogLevel l) const {
    switch (l) {
        case LogLevel::LVL_DEBUG:  return "DEBUG ";
        case LogLevel::LVL_INFO:   return "INFO  ";
        case LogLevel::LVL_WARN:   return "WARN  ";
        case LogLevel::LVL_THREAT: return "THREAT";
        case LogLevel::LVL_ERROR:  return "ERROR ";
    }
    return "?";
}

void Logger::log(LogLevel level, const std::string& msg) {
    std::lock_guard<std::mutex> lock(mtx_);

    std::string entry = "[" + timestamp() + "] [" + levelStr(level) + "] " + msg;

    // В файл пишем всегда
    if (file_.is_open()) file_ << entry << "\n" << std::flush;

    // В консоль: если verbose — всё; иначе только WARN и выше
    bool shouldPrint = verbose_ ||
                       level == LogLevel::LVL_WARN   ||
                       level == LogLevel::LVL_THREAT ||
                       level == LogLevel::LVL_ERROR;

    if (shouldPrint) {
        HANDLE hCon = GetStdHandle(STD_OUTPUT_HANDLE);
        WORD color = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
        switch (level) {
            case LogLevel::LVL_THREAT:
                color = FOREGROUND_RED | FOREGROUND_INTENSITY; break;
            case LogLevel::LVL_ERROR:
                color = FOREGROUND_RED; break;
            case LogLevel::LVL_WARN:
                color = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY; break;
            case LogLevel::LVL_INFO:
                color = FOREGROUND_GREEN | FOREGROUND_INTENSITY; break;
            default: break;
        }
        SetConsoleTextAttribute(hCon, color);
        std::cout << entry << "\n";
        SetConsoleTextAttribute(hCon,
            FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE); // сброс
    }
}
