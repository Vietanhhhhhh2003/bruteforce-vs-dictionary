/**
 * @file   utils.hpp
 * @brief  Tiện ích dùng chung: trim chuỗi, bộ đếm thời gian, BenchmarkResult.
 *
 * CS451 – Homework 1: Password Analysis & Attack Toolkit
 * Chuẩn: C++17
 */
#pragma once

#include <string>
#include <chrono>
#include <iostream>
#include <iomanip>
#include <algorithm>
#include <cctype>

// ─────────────────────────────────────────────────────────────────────────────
// 1. STRING UTILITIES
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Xóa khoảng trắng (space, tab, CR, LF…) ở đầu và cuối chuỗi (in-place).
 * @param s Chuỗi cần được trim.
 */
inline void trim(std::string& s) {
    // Cắt bên trái
    s.erase(s.begin(),
            std::find_if(s.begin(), s.end(),
                         [](unsigned char c){ return !std::isspace(c); }));
    // Cắt bên phải
    s.erase(std::find_if(s.rbegin(), s.rend(),
                         [](unsigned char c){ return !std::isspace(c); }).base(),
            s.end());
}

/** @brief Trả về bản sao đã trim (không thay đổi bản gốc). */
inline std::string trimCopy(std::string s) { trim(s); return s; }

// ─────────────────────────────────────────────────────────────────────────────
// 2. STOPWATCH – Đo thời gian thực
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @class Stopwatch
 * @brief Bộ đovề hiệu suất độ chính xác cao dựa trên std::chrono.
 *
 * Dùng:
 *   Stopwatch sw;      // tự động start ngay khi khởi tạo
 *   sw.start();        // hoặc reset thủ công
 *   double ms = sw.elapsed_ms();
 *   double aps = sw.attempts_per_second(n);
 */
class Stopwatch {
    using Clock     = std::chrono::high_resolution_clock;
    using TimePoint = Clock::time_point;
    TimePoint _start;
public:
    Stopwatch() : _start(Clock::now()) {}

    /** Đặt lại điểm bắt đầu. */
    void start() { _start = Clock::now(); }

    /** Trả về số milli-giây đã trôi qua. */
    double elapsed_ms() const {
        return std::chrono::duration<double, std::milli>(Clock::now() - _start).count();
    }

    /** Trả về số giây đã trôi qua. */
    double elapsed_sec() const { return elapsed_ms() / 1000.0; }

    /**
     * @brief Tính tốc độ thử: attempts / giây.
     * @param attempts Tổng số lần thử từ trước đến nay.
     */
    double attempts_per_second(long long attempts) const {
        double sec = elapsed_sec();
        return (sec > 0.0) ? (static_cast<double>(attempts) / sec) : 0.0;
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// 3. BenchmarkResult – Kết quả & Benchmarking
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @struct BenchmarkResult
 * @brief  Ghi lại kết quả sau mỗi cuộc tấn công:
 *         T (thời gian), N (tổng lần thử), trạng thái thành công/thất bại.
 */
struct BenchmarkResult {
    bool        success        = false;   ///< Tìm thấy mật khẩu?
    long long   total_attempts = 0;       ///< Tổng số lần thử (N)
    double      elapsed_ms_val = 0.0;     ///< Thời gian trôi qua T (ms)
    std::string found_value;              ///< Giá trị tìm được (nếu có)

    /** In bảng kết quả đẹp ra stdout. */
    void print() const {
        double aps = (elapsed_ms_val > 0.0)
            ? static_cast<double>(total_attempts) / (elapsed_ms_val / 1000.0)
            : 0.0;

        std::cout << "\n"
            << "  ┌─────────────────────────────────────┐\n"
            << "  │          BENCHMARK RESULTS          │\n"
            << "  ├─────────────────────┬───────────────┤\n";
        std::cout << "  │ Status              │ "
            << std::setw(13) << std::left
            << (success ? "✔  FOUND" : "✘  NOT FOUND") << " │\n";
        std::cout << "  │ Total Attempts (N)  │ "
            << std::setw(13) << std::left << total_attempts << " │\n";
        std::cout << "  │ Time T (ms)         │ "
            << std::setw(13) << std::left << std::fixed << std::setprecision(3)
            << elapsed_ms_val << " │\n";
        std::cout << "  │ Speed (att/sec)     │ "
            << std::setw(13) << std::left << std::fixed << std::setprecision(0)
            << aps << " │\n";
        if (success && !found_value.empty()) {
            std::cout << "  │ Password Found      │ "
                << std::setw(13) << std::left << found_value << " │\n";
        }
        std::cout << "  └─────────────────────┴───────────────┘\n\n";
    }
};
