/**
 * @file   generator.hpp
 * @brief  Task D1 – Secure Password Generator.
 *
 * Yêu cầu:
 *  - Dùng std::random_device + std::mt19937_64 (bảo mật, không dùng rand()).
 *  - Độ dài tối thiểu 8, mặc định 12.
 *  - Đảm bảo có ít nhất 1 ký tự từ mỗi nhóm: chữ hoa, thường, số, đặc biệt.
 *  - Trộn ngẫu nhiên kết quả (std::shuffle) để tránh pattern cố định.
 *
 * CS451 – Homework 1
 */
#pragma once

#include <string>
#include <random>
#include <algorithm>
#include <stdexcept>

/**
 * @class SecureGenerator
 * @brief Sinh mật khẩu ngẫu nhiên bảo mật dựa trên <random>.
 */
class SecureGenerator {
public:
    // ─── Bốn nhóm ký tự bắt buộc ───────────────────────────────────────────
    static constexpr const char* UPPER   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static constexpr const char* LOWER   = "abcdefghijklmnopqrstuvwxyz";
    static constexpr const char* DIGITS  = "0123456789";
    static constexpr const char* SPECIAL = "!@#$%^&*()_+-=[]{}|;:,.<>?";

    /**
     * @brief Sinh một mật khẩu ngẫu nhiên bảo mật.
     * @param length Độ dài mong muốn (phải >= 8).
     * @return Chuỗi mật khẩu đã sinh.
     * @throws std::invalid_argument Nếu length < 8.
     */
    std::string generate(int length = 12) {
        if (length < 8)
            throw std::invalid_argument("Độ dài mật khẩu phải >= 8.");

        // Nguồn ngẫu nhiên bảo mật (hardware entropy nếu có)
        std::random_device rd;
        std::mt19937_64 rng(rd());     // 64-bit Mersenne Twister

        std::string charset = std::string(UPPER) + LOWER + DIGITS + SPECIAL;
        std::uniform_int_distribution<size_t> distAll(0, charset.size() - 1);

        // Đảm bảo ít nhất 1 ký tự từ mỗi nhóm
        std::string pwd;
        pwd += pickRandom(UPPER,   rng);
        pwd += pickRandom(LOWER,   rng);
        pwd += pickRandom(DIGITS,  rng);
        pwd += pickRandom(SPECIAL, rng);

        // Điền thêm phần còn lại từ tập hợp đầy đủ
        for (int i = 4; i < length; ++i)
            pwd += charset[distAll(rng)];

        // Trộn ngẫu nhiên để không lộ cấu trúc "Hoa+Thường+Số+Đặc biệt + ..."
        std::shuffle(pwd.begin(), pwd.end(), rng);

        return pwd;
    }

    /**
     * @brief Tính độ mạnh ước lượng: số bit entropy.
     *        entropy = length * log2(charset_size)
     */
    static double entropyBits(int length) {
        // Charset size = 26+26+10+27 = 89 ký tự
        const double log2_89 = 6.476; // log2(89) ≈ 6.476
        return length * log2_89;
    }

private:
    /** Lấy một ký tự ngẫu nhiên từ tập con. */
    template<class RNG>
    static char pickRandom(const char* pool, RNG& rng) {
        size_t len = std::string(pool).size();
        std::uniform_int_distribution<size_t> dist(0, len - 1);
        return pool[dist(rng)];
    }
};
