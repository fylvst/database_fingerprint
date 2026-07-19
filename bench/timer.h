#pragma once
/**
 * timer.h — Lightweight timing & memory utilities for benchmarks.
 */
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <mach/mach.h>
#include <sys/resource.h>
#include <string>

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
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    return static_cast<size_t>(ru.ru_maxrss) * 1024ULL;  // macOS: bytes
}

/// Current RSS via mach API (more accurate for in-flight measurements).
inline size_t current_rss_bytes() {
    mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  reinterpret_cast<task_info_t>(&info), &count) != KERN_SUCCESS) {
        return 0;
    }
    return static_cast<size_t>(info.resident_size);
}

}  // namespace bench
