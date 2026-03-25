/**
 * @file   validator.hpp
 * @brief  Task D2 – Insecure Password Validator.
 *
 * Kiểm tra các điều kiện bảo mật và gắn cờ "Insecure" nếu vi phạm:
 *  1. Độ dài < 8
 *  2. Thiếu bất kỳ nhóm ký tự bắt buộc nào (hoa, thường, số, đặc biệt)
 *  3. Nằm trong danh sách đen (blacklist)
 *  4. Có chuỗi lặp lại (aaaaa) – sliding window
 *  5. Có quy luật tuần hoàn (121212) – period detection
 *
 * CS451 – Homework 1
 */
#pragma once

#include <string>
#include <vector>
#include <unordered_set>
#include <algorithm>
#include <cctype>

// ─────────────────────────────────────────────────────────────────────────────
// Kết quả kiểm tra
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @struct ValidationResult
 * @brief  Kết quả sau khi kiểm tra mật khẩu; chứa cờ an toàn và danh sách lỗi.
 */
struct ValidationResult {
    bool                     is_secure = true; ///< true = an toàn, false = có vi phạm
    std::vector<std::string> violations;       ///< Danh sách các vi phạm tìm được

    /** In kết quả kiểm tra ra màn hình. */
    void print() const {
        std::cout << "\n  ┌─────────────────────────────────────────┐\n";
        std::cout << "  │          PASSWORD VALIDATION            │\n";
        std::cout << "  ├─────────────────────────────────────────┤\n";
        if (is_secure) {
            std::cout << "  │  ✔  SECURE  – Mật khẩu đủ tiêu chuẩn  │\n";
        } else {
            std::cout << "  │  ✘  INSECURE – Vi phạm phát hiện:      │\n";
            for (auto& v : violations)
                std::cout << "  │    • " << std::left << std::setw(36) << v << "│\n";
        }
        std::cout << "  └─────────────────────────────────────────┘\n\n";
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// Validator class
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @class Validator
 * @brief Kiểm tra độ an toàn của mật khẩu theo nhiều tiêu chí.
 */
class Validator {
public:
    /**
     * @brief Chạy toàn bộ các kiểm tra và trả về ValidationResult.
     * @param pwd Mật khẩu cần kiểm tra.
     */
    ValidationResult validate(const std::string& pwd) const {
        ValidationResult res;
        auto& V = res.violations;

        // 1. Kiểm tra độ dài
        if (pwd.size() < MIN_LENGTH) {
            V.push_back("Độ dài < " + std::to_string(MIN_LENGTH) + " ký tự");
        }

        // 2. Kiểm tra các nhóm ký tự
        bool hasUpper=false, hasLower=false, hasDigit=false, hasSpecial=false;
        const std::string special = "!@#$%^&*()_+-=[]{}|;:,.<>?";
        for (char c : pwd) {
            if (std::isupper((unsigned char)c)) hasUpper   = true;
            if (std::islower((unsigned char)c)) hasLower   = true;
            if (std::isdigit((unsigned char)c)) hasDigit   = true;
            if (special.find(c) != std::string::npos) hasSpecial = true;
        }
        if (!hasUpper)   V.push_back("Thiếu chữ hoa (A-Z)");
        if (!hasLower)   V.push_back("Thiếu chữ thường (a-z)");
        if (!hasDigit)   V.push_back("Thiếu chữ số (0-9)");
        if (!hasSpecial) V.push_back("Thiếu ký tự đặc biệt (!@#...)");

        // 3. Kiểm tra blacklist
        std::string lower_pwd = pwd;
        std::transform(lower_pwd.begin(), lower_pwd.end(), lower_pwd.begin(),
                       [](unsigned char c){ return std::tolower(c); });
        if (BLACKLIST.count(lower_pwd))
            V.push_back("Mật khẩu có trong danh sách đen");

        // 4. Kiểm tra ký tự lặp liên tiếp (aaaaa) – chuỗi >= 4 ký tự giống nhau
        if (hasRepeatedRun(pwd, 4))
            V.push_back("Có chuỗi ký tự lặp lại (vd: aaaa)");

        // 5. Kiểm tra quy luật tuần hoàn (121212) – chu kỳ <= half length
        if (hasPeriodicPattern(pwd))
            V.push_back("Có quy luật tuần hoàn (vd: 121212)");

        res.is_secure = V.empty();
        return res;
    }

private:
    static constexpr size_t MIN_LENGTH = 8;

    // Danh sách đen phổ biến (lowercase để so sánh case-insensitive)
    const std::unordered_set<std::string> BLACKLIST = {
        "123456","password","12345678","qwerty","123456789","12345",
        "1234","111111","1234567","dragon","123123","baseball","iloveyou",
        "trustno1","letmein","monkey","master","admin","welcome",
        "shadow","sunshine","password1","princess","azerty","abc123",
        "football","pass","passw0rd","qwerty123","test","root"
    };

    /**
     * @brief Kiểm tra có chuỗi ký tự giống nhau liên tiếp >= n hay không.
     */
    static bool hasRepeatedRun(const std::string& s, int n) {
        if ((int)s.size() < n) return false;
        int cnt = 1;
        for (size_t i = 1; i < s.size(); ++i) {
            if (s[i] == s[i-1]) { ++cnt; if (cnt >= n) return true; }
            else cnt = 1;
        }
        return false;
    }

    /**
     * @brief Phát hiện quy luật tuần hoàn: chuỗi s = period + period + ...
     *        Kiểm tra tất cả chu kỳ p từ 1 đến len/2.
     *        Nếu s[i] == s[i % p] với mọi i thì chuỗi có chu kỳ p.
     */
    static bool hasPeriodicPattern(const std::string& s) {
        size_t len = s.size();
        // Chỉ kiểm tra nếu chuỗi đủ dài để lặp ít nhất 3 lần
        for (size_t p = 1; p <= len / 3; ++p) {
            bool ok = true;
            for (size_t i = p; i < len; ++i) {
                if (s[i] != s[i % p]) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
};
