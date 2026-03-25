/**
 * @file   dictionary_attack.hpp
 * @brief  Task A  – Dictionary Attack (buffered line-by-line reading).
 *         Bonus 1 – Rule-Based transforms: leet speak, prefix/suffix, capitalize.
 *
 * Thiết kế:
 *  - Đọc file từ điển từng dòng một (không nạp toàn bộ vào RAM) → xử lý file 100MB+.
 *  - Mỗi từ được trim trước khi so sánh.
 *  - Bonus 1: với mỗi từ, tạo thêm các biến thể theo rule trước khi so sánh.
 *
 * CS451 – Homework 1
 */
#pragma once

#include <string>
#include <fstream>
#include <iostream>
#include <vector>
#include <algorithm>
#include <cctype>
#include "utils.hpp"
#include "hash_utils.hpp"

// ─────────────────────────────────────────────────────────────────────────────
// Rule-Based Transform Engine  (Bonus 1)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @class RuleEngine
 * @brief Sinh các biến thể của một từ theo bộ quy tắc:
 *        1. Leet-speak  (a→4, e→3, i→1, o→0, s→5, t→7)
 *        2. Capitalize  (Viết hoa chữ đầu)
 *        3. ALL UPPER / all lower
 *        4. Reverse     (đảo ngược chuỗi)
 *        5. Hậu tố (suffix): "!", "@", "1", "123", "2025", "2024"
 *        6. Tiền tố (prefix): "1", "!"
 */
class RuleEngine {
public:
    /**
     * @brief Sinh tất cả biến thể của từ gốc.
     * @param word Từ gốc.
     * @return Vector gồm từ gốc + các biến thể (không trùng lặp về thứ tự,
     *         nhưng có thể trùng giá trị nếu rule không thay đổi gì).
     */
    static std::vector<std::string> expand(const std::string& word) {
        std::vector<std::string> variants;
        variants.push_back(word);                         // gốc

        std::string leet    = leetSpeak(word);
        std::string upper   = toUpper(word);
        std::string lower   = toLower(word);
        std::string cap     = capitalize(word);
        std::string rev     = reversed(word);

        variants.push_back(leet);
        variants.push_back(upper);
        variants.push_back(lower);
        variants.push_back(cap);
        variants.push_back(rev);
        variants.push_back(leetSpeak(cap));               // leet + capitalize

        // Hậu tố (suffix) áp dụng cho từ gốc, leet-speak, và capitalized
        const std::vector<std::string> bases = { word, leet, cap };
        const std::vector<std::string> suffixes = { "1","123","!","@","2025","2024","#1" };
        for (const auto& base : bases)
            for (const auto& sfx : suffixes)
                variants.push_back(base + sfx);

        // Tiền tố (prefix) áp dụng cho từ gốc và leet
        const std::vector<std::string> prefixes = { "1", "!" };
        for (const auto& pfx : prefixes) {
            variants.push_back(pfx + word);
            variants.push_back(pfx + leet);
        }

        return variants;
    }

private:
    /** Áp dụng bảng thay thế leet speak. */
    static std::string leetSpeak(const std::string& s) {
        std::string out = s;
        for (char& c : out) {
            switch (std::tolower((unsigned char)c)) {
                case 'a': c = '4'; break;
                case 'e': c = '3'; break;
                case 'i': c = '1'; break;
                case 'o': c = '0'; break;
                case 's': c = '5'; break;
                case 't': c = '7'; break;
                default : break;
            }
        }
        return out;
    }

    static std::string toUpper(std::string s) {
        std::transform(s.begin(),s.end(),s.begin(),
                       [](unsigned char c){return std::toupper(c);});
        return s;
    }

    static std::string toLower(std::string s) {
        std::transform(s.begin(),s.end(),s.begin(),
                       [](unsigned char c){return std::tolower(c);});
        return s;
    }

    static std::string capitalize(std::string s) {
        if (!s.empty()) s[0] = (char)std::toupper((unsigned char)s[0]);
        for (size_t i=1;i<s.size();++i) s[i]=(char)std::tolower((unsigned char)s[i]);
        return s;
    }

    static std::string reversed(std::string s) {
        std::reverse(s.begin(), s.end());
        return s;
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// DictionaryAttacker class
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @class DictionaryAttacker
 * @brief Thực hiện Dictionary Attack và Rule-Based Dictionary Attack.
 *        Hỗ trợ so sánh plaintext lẫn hashed (Bonus 2 integration).
 */
class DictionaryAttacker {
public:
    /**
     * @brief Tấn công từ điển thuần (Task A).
     *
     * Đọc file từng dòng (buffered), trim, so sánh chính xác.
     *
     * @param filepath  Đường dẫn file .txt từ điển.
     * @param target    Mật khẩu cần tìm (plaintext).
     * @return BenchmarkResult gồm: N, T, trạng thái, giá trị tìm được.
     */
    BenchmarkResult attack(const std::string& filepath,
                           const std::string& target) const {
        return runAttack(filepath, target, /*ruleMode=*/false,
                         /*useHash=*/false, HashAlgo::MD5, "");
    }

    /**
     * @brief Tấn công từ điển với biến thể Rule-Based (Bonus 1).
     * @param filepath Đường dẫn file từ điển.
     * @param target   Mật khẩu cần tìm (plaintext).
     */
    BenchmarkResult attackRuleBased(const std::string& filepath,
                                    const std::string& target) const {
        return runAttack(filepath, target, /*ruleMode=*/true,
                         /*useHash=*/false, HashAlgo::MD5, "");
    }

    /**
     * @brief Tấn công từ điển với đích là mã băm (Bonus 2 – dict mode).
     * @param filepath   Đường dẫn file từ điển.
     * @param targetHash Mã băm hex cần tìm.
     * @param algo       Thuật toán băm.
     * @param ruleMode   Có áp dụng Rule-Based không.
     */
    BenchmarkResult attackHashed(const std::string& filepath,
                                 const std::string& targetHash,
                                 HashAlgo algo,
                                 bool ruleMode = false) const {
        return runAttack(filepath, /*target plaintext=*/"",
                         ruleMode, /*useHash=*/true, algo, targetHash);
    }

private:
    /**
     * @brief Kernel chung cho mọi chế độ tấn công từ điển.
     */
    BenchmarkResult runAttack(const std::string& filepath,
                              const std::string& plainTarget,
                              bool ruleMode,
                              bool useHash,
                              HashAlgo algo,
                              const std::string& hashTarget) const
    {
        BenchmarkResult result;
        Stopwatch sw;
        sw.start();

        std::ifstream ifs(filepath);
        if (!ifs.is_open()) {
            std::cerr << "[!] Không mở được file: " << filepath << "\n";
            return result;
        }

        std::string line;
        long long attempts = 0;

        // Đọc từng dòng (buffered I/O – tránh nạp cả file vào RAM)
        while (std::getline(ifs, line)) {
            trim(line);
            if (line.empty()) continue;

            // Tập hợp ứng viên: chỉ bản thân hoặc + biến thể rule
            std::vector<std::string> candidates;
            if (ruleMode) {
                candidates = RuleEngine::expand(line);
            } else {
                candidates.push_back(line);
            }

            for (const auto& cand : candidates) {
                ++attempts;

                bool matched = false;
                if (useHash) {
                    // Băm ứng viên và so sánh
                    matched = (hashString(cand, algo) == hashTarget);
                } else {
                    // So sánh plaintext chính xác
                    matched = (cand == plainTarget);
                }

                if (matched) {
                    result.success        = true;
                    result.found_value    = cand;
                    result.total_attempts = attempts;
                    result.elapsed_ms_val = sw.elapsed_ms();
                    return result;
                }
            }
        }

        result.total_attempts = attempts;
        result.elapsed_ms_val = sw.elapsed_ms();
        return result;
    }
};
