/**
 * @file   bruteforce_attack.hpp
 * @brief  Task B  – Brute-Force Attack (iterative combination generator).
 *         Bonus 2 – Hashed Cracking (băm mỗi ứng viên trước khi so sánh).
 *
 * Thuật toán:
 *  - Độ phức tạp O(C^L) với C = |charset|, L = max_length.
 *  - Duyệt từ độ dài 1 → max_length; trong mỗi độ dài dùng mảng chỉ số
 *    (index-array counter) để sinh tuần tự mọi tổ hợp.
 *  - Hiển thị "Attempts per second" định kỳ (mỗi REPORT_INTERVAL lần thử).
 *
 * CS451 – Homework 1
 */
#pragma once

#include <string>
#include <vector>
#include <iostream>
#include <iomanip>
#include <functional>
#include "utils.hpp"
#include "hash_utils.hpp"

/**
 * @class BruteForceAttacker
 * @brief Vét cạn tổ hợp ký tự, hỗ trợ cả plaintext lẫn hashed target.
 */
class BruteForceAttacker {
public:
    // ─── Cấu hình mặc định ──────────────────────────────────────────────────

    /// Tập ký tự mặc định: a-z, 0-9 (C = 36, nên O(36^L))
    static constexpr const char* DEFAULT_CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789";

    /// Số lần thử giữa hai lần cập nhật tốc độ lên màn hình
    static constexpr long long REPORT_INTERVAL = 500'000LL;

    // ─── Plaintext Attack (Task B) ───────────────────────────────────────────

    /**
     * @brief Vét cạn để tìm mật khẩu plaintext.
     *
     * Độ phức tạp: O(C^1 + C^2 + ... + C^L) ≈ O(C^L)
     *              với C = charset.size(), L = max_length.
     *
     * @param target     Mật khẩu cần tìm.
     * @param max_length Độ dài tối đa thử duyệt.
     * @param charset    Tập ký tự (mặc định: a-z + 0-9).
     * @return BenchmarkResult.
     */
    BenchmarkResult attack(const std::string& target,
                           int max_length,
                           const std::string& charset = DEFAULT_CHARSET) const
    {
        return run(target, /*useHash=*/false, HashAlgo::MD5, "",
                   max_length, charset);
    }

    // ─── Hashed Attack (Bonus 2) ─────────────────────────────────────────────

    /**
     * @brief Vét cạn với đích là mã băm.
     * @param targetHash Mã băm hex cần so khớp.
     * @param algo       Thuật toán (MD5/SHA1/SHA256).
     * @param max_length Độ dài tối đa.
     * @param charset    Tập ký tự.
     */
    BenchmarkResult attackHashed(const std::string& targetHash,
                                 HashAlgo algo,
                                 int max_length,
                                 const std::string& charset = DEFAULT_CHARSET) const
    {
        return run("", /*useHash=*/true, algo, targetHash, max_length, charset);
    }

private:

    /**
     * @brief Kernel chung cho cả hai chế độ brute-force.
     *
     * Thuật toán index-array counter:
     *   idx[] là mảng L phần tử, mỗi phần tử ∈ [0, C-1].
     *   Đếm từ idx=[0] đến [C-1,C-1,...,C-1] như đếm nhị phân cơ số C.
     *   Ghép idx[0..L-1] → charset[idx[0]]..charset[idx[L-1]] = ứng viên.
     */
    BenchmarkResult run(const std::string& plainTarget,
                        bool useHash,
                        HashAlgo algo,
                        const std::string& hashTarget,
                        int max_length,
                        const std::string& charset) const
    {
        BenchmarkResult result;
        Stopwatch sw;
        sw.start();

        long long attempts = 0;
        const int C = static_cast<int>(charset.size());

        // Duyệt từng độ dài L = 1 → max_length
        for (int L = 1; L <= max_length; ++L) {

            // In tiêu đề độ dài hiện tại
            std::cout << "  [BF] Đang thử độ dài " << L
                      << "  (O(" << C << "^" << L << ") = ";
            long long total = 1;
            for(int k=0;k<L;++k) {
                if(total > 1'000'000'000LL) { std::cout << ">1B"; total = -1; break; }
                total *= C;
            }
            if(total != -1) std::cout << total;
            std::cout << " tổ hợp)\n";

            // Mảng chỉ số, khởi tạo về [0, 0, ..., 0]
            std::vector<int> idx(L, 0);

            while (true) {
                // Xây dựng chuỗi ứng viên từ idx[]
                std::string candidate(L, ' ');
                for (int i = 0; i < L; ++i)
                    candidate[i] = charset[idx[i]];

                ++attempts;

                // So sánh (plaintext hoặc băm)
                bool matched = useHash
                    ? (hashString(candidate, algo) == hashTarget)
                    : (candidate == plainTarget);

                if (matched) {
                    result.success        = true;
                    result.found_value    = candidate;
                    result.total_attempts = attempts;
                    result.elapsed_ms_val = sw.elapsed_ms();
                    return result;
                }

                // Hiển thị tốc độ định kỳ
                if (attempts % REPORT_INTERVAL == 0) {
                    double aps = sw.attempts_per_second(attempts);
                    std::cout << "  [BF] "
                              << std::setw(12) << attempts << " lần thử | "
                              << std::fixed << std::setprecision(0)
                              << aps << " att/sec | "
                              << std::setprecision(1)
                              << sw.elapsed_sec() << "s trôi qua\n";
                }

                // Tăng idx[] (counter base-C, MSB = idx[0])
                int pos = L - 1;
                while (pos >= 0) {
                    if (++idx[pos] < C) break;
                    idx[pos--] = 0;
                }
                if (pos < 0) break;   // Đã thử hết mọi tổ hợp độ dài L
            }
        }

        result.total_attempts = attempts;
        result.elapsed_ms_val = sw.elapsed_ms();
        return result;
    }
};
