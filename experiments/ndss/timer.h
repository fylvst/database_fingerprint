#pragma once
/**
 * timer.h — Lightweight timing & memory utilities for benchmarks.
 */
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#include <psapi.h>
#elif defined(__APPLE__)
#include <mach/mach.h>
#include <sys/resource.h>
#else
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace bench {

using Clock = std::chrono::steady_clock;

class Timer {
public:
    void start() { begin_ = Clock::now(); }
    double elapsed_ms() const {
        return std::chrono::duration<double, std::milli>(Clock::now() - begin_).count();
    }
private:
    Clock::time_point begin_;
};

/// Peak resident set size (bytes) of the calling process.
inline size_t peak_rss_bytes() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS info{};
    return GetProcessMemoryInfo(GetCurrentProcess(), &info, sizeof(info))
               ? static_cast<size_t>(info.PeakWorkingSetSize)
               : 0;
#else
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
#if defined(__APPLE__)
    return static_cast<size_t>(ru.ru_maxrss);
#else
    return static_cast<size_t>(ru.ru_maxrss) * 1024ULL;
#endif
#endif
}

/// Current resident set size of the calling process.
inline size_t current_rss_bytes() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS info{};
    return GetProcessMemoryInfo(GetCurrentProcess(), &info, sizeof(info))
               ? static_cast<size_t>(info.WorkingSetSize)
               : 0;
#elif defined(__APPLE__)
    mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  reinterpret_cast<task_info_t>(&info), &count) != KERN_SUCCESS) {
        return 0;
    }
    return static_cast<size_t>(info.resident_size);
#else
    long total_pages = 0;
    long resident_pages = 0;
    FILE* statm = std::fopen("/proc/self/statm", "r");
    if (statm == nullptr || std::fscanf(statm, "%ld %ld", &total_pages, &resident_pages) != 2) {
        if (statm != nullptr) std::fclose(statm);
        return 0;
    }
    std::fclose(statm);
    return static_cast<size_t>(resident_pages) * static_cast<size_t>(sysconf(_SC_PAGESIZE));
#endif
}

}  // namespace bench
