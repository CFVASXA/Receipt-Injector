// Logger.h - Receipt C++ 重写：五级日志 + 双通道（内存环形缓冲 + 文件持久化）
#pragma once

#include "common.h"
#include <mutex>
#include <deque>
#include <fstream>
#include <functional>
#include <ctime>

namespace receipt {

enum class LogLevel { Debug = 0, Info = 1, Warn = 2, Error = 3, Fatal = 4 };

struct LogEntry {
    std::wstring time;       // HH:mm:ss.fff
    LogLevel level = LogLevel::Info;
    uint32_t threadId = 0;
    std::wstring message;
    std::wstring stackTrace;

    const wchar_t* levelTag() const {
        switch (level) {
            case LogLevel::Debug: return L"DBG";
            case LogLevel::Info:  return L"INF";
            case LogLevel::Warn:  return L"WRN";
            case LogLevel::Error: return L"ERR";
            case LogLevel::Fatal: return L"FTL";
        }
        return L"???";
    }

    std::wstring toDisplayText() const {
        std::wstring s = time + L" [" + levelTag() + L"] " + message;
        if (!stackTrace.empty())
            s += L"  \u21b3 " + stackTrace;
        return s;
    }
};

// 日志系统：内存环形缓冲 + 文件持久化（%LOCALAPPDATA%\Receipt\logs\）
class Logger {
public:
    using OnEntryFn = std::function<void(const LogEntry&)>;

    static Logger& instance() {
        static Logger inst;
        return inst;
    }

    // 初始化（幂等）
    void init() {
        std::lock_guard<std::mutex> lk(mtx_);
        if (inited_) return;
        inited_ = true;

        wchar_t baseDir[MAX_PATH] = {0};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", baseDir, MAX_PATH) == 0)
            GetTempPathW(MAX_PATH, baseDir);

        std::wstring logDir = std::wstring(baseDir) + L"\\Receipt\\logs";
        CreateDirectoryW((std::wstring(baseDir) + L"\\Receipt").c_str(), nullptr);
        CreateDirectoryW(logDir.c_str(), nullptr);

        wchar_t date[16] = {0};
        time_t now = time(nullptr);
        struct tm t;
        localtime_s(&t, &now);
        wcsftime(date, 16, L"%Y%m%d", &t);
        logFile_ = logDir + L"\\Receipt-" + date + L".log";

        std::ofstream ofs(logFile_, std::ios::app | std::ios::binary);
        if (ofs) {
            ofs << "Receipt 启动环境快照\r\n";
            ofs << envSnapshot();
            ofs << "============================================================\r\n";
        }    }

    void write(LogLevel level, const std::wstring& msg, const std::wstring& stackTrace = L"") {
        LogEntry e;
        e.level = level;
        e.threadId = GetCurrentThreadId();
        e.message = msg;
        e.stackTrace = stackTrace;

        wchar_t ts[32] = {0};
        SYSTEMTIME st;
        GetLocalTime(&st);
        swprintf_s(ts, L"%02d:%02d:%02d.%03d", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        e.time = ts;

        {
            std::lock_guard<std::mutex> lk(mtx_);
            ring_.push_back(e);
            while (ring_.size() > kMaxInMemory) ring_.pop_front();
        }
        if (onEntry_) { try { onEntry_(e); } catch (...) {} }

        appendToFile(e);
    }

    void debug(const std::wstring& m)   { write(LogLevel::Debug, m); }
    void info(const std::wstring& m)    { write(LogLevel::Info, m); }
    void warn(const std::wstring& m)    { write(LogLevel::Warn, m); }
    void error(const std::wstring& m)   { write(LogLevel::Error, m); }
    void fatal(const std::wstring& m)   { write(LogLevel::Fatal, m); }

    std::vector<LogEntry> snapshot() {
        std::lock_guard<std::mutex> lk(mtx_);
        return std::vector<LogEntry>(ring_.begin(), ring_.end());
    }

    void clearMemory() {
        std::lock_guard<std::mutex> lk(mtx_);
        ring_.clear();
    }

    void setOnEntry(OnEntryFn fn) { onEntry_ = std::move(fn); }
    const std::wstring& logFilePath() const { return logFile_; }

private:
    static constexpr size_t kMaxInMemory = 2000;
    std::mutex mtx_;
    std::deque<LogEntry> ring_;
    std::wstring logFile_;
    bool inited_ = false;
    OnEntryFn onEntry_;

    std::string envSnapshot() const {
        std::string s;
        s += "  时间          : " + nowStr() + "\n";
        s += "  是否64位      : 是\n";
        s += "  是否管理员    : " + std::string(isElevated() ? "是" : "否") + "\n";
        return s;
    }

    static std::string nowStr() {
        time_t now = time(nullptr);
        struct tm t;
        localtime_s(&t, &now);
        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &t);
        return buf;
    }

    static bool isElevated() {
        HANDLE tok = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
        TOKEN_ELEVATION te{};
        DWORD sz = 0;
        bool elevated = false;
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &sz))
            elevated = te.TokenIsElevated != 0;
        CloseHandle(tok);
        return elevated;
    }

    void appendToFile(const LogEntry& e) {
        if (logFile_.empty()) return;
        std::ofstream ofs(logFile_, std::ios::app | std::ios::binary);
        if (!ofs) return;
        std::string tag = narrow(e.levelTag());
        std::string msg = narrow(e.message);
        char hdr[128];
        sprintf_s(hdr, "%s [%s][TID:%u] ", narrow(e.time).c_str(), tag.c_str(), e.threadId);
        ofs << hdr << msg << "\r\n";
    }

    static std::string narrow(const std::wstring& w) {
        if (w.empty()) return {};
        int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string s(len, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, &s[0], len, nullptr, nullptr);
        while (!s.empty() && s.back() == '\0') s.pop_back();
        return s;
    }
};

#define RLOG_DEBUG(msg)  ::receipt::Logger::instance().debug(msg)
#define RLOG_INFO(msg)   ::receipt::Logger::instance().info(msg)
#define RLOG_WARN(msg)   ::receipt::Logger::instance().warn(msg)
#define RLOG_ERROR(msg)  ::receipt::Logger::instance().error(msg)
#define RLOG_FATAL(msg)  ::receipt::Logger::instance().fatal(msg)

} // namespace receipt
