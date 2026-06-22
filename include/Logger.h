#pragma once
#include <string>
#include <fstream>
#include <mutex>

// Используем LVL_ префикс — DEBUG и ERROR — зарезервированные макросы WinAPI
enum class LogLevel { LVL_DEBUG, LVL_INFO, LVL_WARN, LVL_THREAT, LVL_ERROR };

class Logger {
public:
    static Logger& instance();

    void init(const std::string& logFile = "av_log.txt", bool verbose = false);
    void log(LogLevel level, const std::string& msg);

    void debug  (const std::string& m) { log(LogLevel::LVL_DEBUG,  m); }
    void info   (const std::string& m) { log(LogLevel::LVL_INFO,   m); }
    void warn   (const std::string& m) { log(LogLevel::LVL_WARN,   m); }
    void threat (const std::string& m) { log(LogLevel::LVL_THREAT, m); }
    void error  (const std::string& m) { log(LogLevel::LVL_ERROR,  m); }

private:
    Logger() = default;
    std::ofstream file_;
    std::mutex mtx_;
    bool verbose_ = false;

    std::string levelStr(LogLevel l) const;
    std::string timestamp() const;
};

#define LOG Logger::instance()
