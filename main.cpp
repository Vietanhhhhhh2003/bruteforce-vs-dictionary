/**
 * @file   main.cpp
 * @brief  CS451 – Homework 1: Password Analysis & Attack Toolkit
 *         Điểm vào chương trình; chứa vòng lặp menu CLI.
 *
 * Tính năng:
 *  [1] Dictionary Attack          (Task A)
 *  [2] Brute-Force Attack         (Task B)
 *  [3] Generate Secure Password   (Task D1)
 *  [4] Validate Password Strength (Task D2)
 *  [5] Rule-Based Dictionary      (Bonus 1)
 *  [6] Hashed Cracking            (Bonus 2 – Brute-Force)
 *  [7] Hashed Dict Attack         (Bonus 2 – Dictionary)
 *
 * Chuẩn: C++17
 **/

#include <iostream>
#include <string>
#include <limits>
#include <iomanip>

// Các module của toolkit
#include "utils.hpp"
#include "hash_utils.hpp"
#include "generator.hpp"
#include "validator.hpp"
#include "dictionary_attack.hpp"
#include "bruteforce_attack.hpp"

// ─────────────────────────────────────────────────────────────────────────────
// Helpers: Đọc input an toàn
// ─────────────────────────────────────────────────────────────────────────────

/** Đọc một dòng từ stdin, trim khoảng trắng. */
static std::string readLine(const std::string& prompt = "") {
    if (!prompt.empty()) std::cout << prompt;
    std::string s;
    std::getline(std::cin, s);
    trim(s);
    return s;
}

/** Đọc số nguyên dương từ stdin với giá trị mặc định. */
static int readInt(const std::string& prompt, int defaultVal = 0) {
    std::cout << prompt;
    std::string raw;
    std::getline(std::cin, raw);
    trim(raw);
    if (raw.empty()) return defaultVal;
    try { return std::stoi(raw); }
    catch (...) { return defaultVal; }
}

// ─────────────────────────────────────────────────────────────────────────────
// In banner / menu
// ─────────────────────────────────────────────────────────────────────────────

static void printBanner() {
    std::cout << R"(
  ╔═══════════════════════════════════════════════════════╗
  ║     PASSWORD ANALYSIS & ATTACK TOOLKIT  v1.0          ║
  ║     CS451 – Homework 1   |   C++17 Edition            ║
  ╚═══════════════════════════════════════════════════════╝
)";
}

static void printMenu() {
    std::cout << R"(
  ╔═════════════════════════════════════════════╗
  ║               MAIN MENU                    ║
  ╠═════════════════════════════════════════════╣
  ║  [1]  Dictionary Attack         (Task A)   ║
  ║  [2]  Brute-Force Attack        (Task B)   ║
  ║  [3]  Generate Secure Password  (Task D1)  ║
  ║  [4]  Validate Password         (Task D2)  ║
  ║  [5]  Rule-Based Dict Attack    (Bonus 1)  ║
  ║  [6]  Hashed Brute-Force        (Bonus 2)  ║
  ║  [7]  Hashed Dict Attack        (Bonus 2)  ║
  ║  [0]  Exit                                 ║
  ╚═════════════════════════════════════════════╝
  Chọn: )";
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Task A – Dictionary Attack
// ─────────────────────────────────────────────────────────────────────────────

static void handleDictionaryAttack() {
    std::cout << "\n  ── Dictionary Attack (Task A) ──────────────────\n";
    std::string filepath = readLine("  File từ điển (.txt) [password.txt]: ");
    if (filepath.empty()) filepath = "password.txt";
    std::string target = readLine("  Mật khẩu cần tìm: ");
    if (target.empty()) { std::cout << "  [!] Không có mục tiêu.\n"; return; }

    std::cout << "\n  [*] Đang tấn công... (đọc file theo dòng)\n";
    DictionaryAttacker attacker;
    BenchmarkResult res = attacker.attack(filepath, target);
    res.print();
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Task B – Brute-Force Attack
// ─────────────────────────────────────────────────────────────────────────────

static void handleBruteForce() {
    std::cout << "\n  ── Brute-Force Attack (Task B) ─────────────────\n";
    std::string target = readLine("  Mật khẩu cần tìm: ");
    if (target.empty()) { std::cout << "  [!] Không có mục tiêu.\n"; return; }
    int maxLen = readInt("  Độ dài tối đa [mặc định 6]: ", 6);
    std::string charset = readLine("  Tập ký tự [Enter để dùng mặc định a-z+0-9]: ");
    if (charset.empty()) charset = BruteForceAttacker::DEFAULT_CHARSET;

    std::cout << "\n  [*] Đang vét cạn...\n";
    std::cout << "  Charset: \"" << charset << "\"  |  max_length = " << maxLen << "\n\n";
    BruteForceAttacker bf;
    BenchmarkResult res = bf.attack(target, maxLen, charset);
    res.print();
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Task D1 – Secure Generator
// ─────────────────────────────────────────────────────────────────────────────

static void handleGenerator() {
    std::cout << "\n  ── Secure Password Generator (Task D1) ─────────\n";
    int len = readInt("  Độ dài mật khẩu [mặc định 12]: ", 12);
    if (len < 8) { std::cout << "  [!] Độ dài phải >= 8; đặt lại 8.\n"; len = 8; }

    SecureGenerator gen;
    try {
        std::string pwd = gen.generate(len);
        double bits = SecureGenerator::entropyBits(len);
        std::cout << "\n  Mật khẩu: " << pwd << "\n";
        std::cout << "  Entropy ≈ " << std::fixed << std::setprecision(1)
                  << bits << " bits\n";
        std::cout << "  (Nguồn: std::random_device + std::mt19937_64)\n\n";
    } catch (std::exception& e) {
        std::cerr << "  [!] Lỗi: " << e.what() << "\n";
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Task D2 – Validator
// ─────────────────────────────────────────────────────────────────────────────

static void handleValidator() {
    std::cout << "\n  ── Password Validator (Task D2) ─────────────────\n";
    std::string pwd = readLine("  Nhập mật khẩu cần kiểm tra: ");
    if (pwd.empty()) { std::cout << "  [!] Chuỗi rỗng.\n"; return; }

    Validator v;
    ValidationResult res = v.validate(pwd);
    res.print();
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Bonus 1 – Rule-Based Dictionary
// ─────────────────────────────────────────────────────────────────────────────

static void handleRuleBased() {
    std::cout << "\n  ── Rule-Based Dictionary Attack (Bonus 1) ───────\n";
    std::string filepath = readLine("  File từ điển (.txt) [password.txt]: ");
    if (filepath.empty()) filepath = "password.txt";
    std::string target = readLine("  Mật khẩu cần tìm: ");
    if (target.empty()) { std::cout << "  [!] Không có mục tiêu.\n"; return; }

    std::cout << "\n  [*] Áp dụng: leet speak, suffix, prefix, capitalize, reverse...\n";
    DictionaryAttacker attacker;
    BenchmarkResult res = attacker.attackRuleBased(filepath, target);
    res.print();
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Bonus 2 – Hashed Brute-Force
// ─────────────────────────────────────────────────────────────────────────────

static void handleHashedBruteForce() {
    std::cout << "\n  ── Hashed Brute-Force (Bonus 2) ─────────────────\n";
    std::cout << "  Thuật toán: (1) MD5  (2) SHA-1  (3) SHA-256\n";
    int choice = readInt("  Chọn [1]: ", 1);
    HashAlgo algo = (choice==2) ? HashAlgo::SHA1
                  : (choice==3) ? HashAlgo::SHA256
                  :               HashAlgo::MD5;
    std::cout << "  Đã chọn: " << algoName(algo) << "\n";

    std::string hashTarget = readLine("  Nhập mã băm (hex): ");
    // Chuyển về lowercase để so sánh thống nhất
    std::transform(hashTarget.begin(), hashTarget.end(), hashTarget.begin(),
                   [](unsigned char c){ return std::tolower(c); });

    int maxLen = readInt("  Độ dài tối đa [mặc định 4]: ", 4);
    std::string charset = readLine("  Tập ký tự [Enter để dùng mặc định]: ");
    if (charset.empty()) charset = BruteForceAttacker::DEFAULT_CHARSET;

    std::cout << "\n  [*] Đang vét cạn + băm " << algoName(algo) << "...\n\n";
    BruteForceAttacker bf;
    BenchmarkResult res = bf.attackHashed(hashTarget, algo, maxLen, charset);
    res.print();
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler: Bonus 2 – Hashed Dictionary
// ─────────────────────────────────────────────────────────────────────────────

static void handleHashedDict() {
    std::cout << "\n  ── Hashed Dictionary Attack (Bonus 2) ───────────\n";
    std::string filepath = readLine("  File từ điển [password.txt]: ");
    if (filepath.empty()) filepath = "password.txt";

    std::cout << "  Thuật toán: (1) MD5  (2) SHA-1  (3) SHA-256\n";
    int choice = readInt("  Chọn [1]: ", 1);
    HashAlgo algo = (choice==2) ? HashAlgo::SHA1
                  : (choice==3) ? HashAlgo::SHA256
                  :               HashAlgo::MD5;

    std::string hashTarget = readLine("  Nhập mã băm (hex): ");
    std::transform(hashTarget.begin(), hashTarget.end(), hashTarget.begin(),
                   [](unsigned char c){ return std::tolower(c); });

    bool useRules = (readLine("  Dùng Rule-Based? (y/n) [n]: ") == "y");

    std::cout << "\n  [*] Đang tấn công từ điển + băm " << algoName(algo) << "...\n";
    DictionaryAttacker attacker;
    BenchmarkResult res = attacker.attackHashed(filepath, hashTarget, algo, useRules);
    res.print();
}

// ─────────────────────────────────────────────────────────────────────────────
// main()
// ─────────────────────────────────────────────────────────────────────────────

int main() {
    // Thiết lập UTF-8 (Windows console)
#ifdef _WIN32
    system("chcp 65001 > nul");
#endif

    printBanner();

    while (true) {
        printMenu();
        std::string raw;
        std::getline(std::cin, raw);
        trim(raw);
        if (raw.empty()) continue;

        int choice = 0;
        try { choice = std::stoi(raw); } catch (...) { choice = -1; }

        switch (choice) {
            case 1: handleDictionaryAttack();  break;
            case 2: handleBruteForce();        break;
            case 3: handleGenerator();         break;
            case 4: handleValidator();         break;
            case 5: handleRuleBased();         break;
            case 6: handleHashedBruteForce();  break;
            case 7: handleHashedDict();        break;
            case 0:
                std::cout << "\n  [*] Thoát. Goodbye!\n\n";
                return 0;
            default:
                std::cout << "\n  [!] Lựa chọn không hợp lệ. Thử lại.\n";
        }
    }
}
