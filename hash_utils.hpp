/**
 * @file   hash_utils.hpp
 * @brief  Thuần C++17: MD5 (RFC 1321) và SHA-256 (FIPS 180-4).
 *         SHA-1 cũng được bổ sung để đầy đủ cho Bonus 2.
 *         Không phụ thuộc thư viện ngoài.
 *
 * CS451 – Homework 1
 */
#pragma once

#include <string>
#include <sstream>
#include <iomanip>
#include <cstdint>
#include <vector>
#include <array>

// ═════════════════════════════════════════════════════════════════════════════
//  MD5   (RFC 1321)
// ═════════════════════════════════════════════════════════════════════════════
namespace detail_md5 {

static const uint32_t S[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};

static const uint32_t K[64] = {
    0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,
    0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
    0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,
    0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
    0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,
    0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
    0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,
    0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
    0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,
    0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
    0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,
    0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
    0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,
    0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
    0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,
    0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
};

inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

} // namespace detail_md5

/**
 * @brief Tính MD5 của chuỗi đầu vào.
 * @return Chuỗi hex 32 ký tự chữ thường.
 */
inline std::string md5(const std::string& input) {
    using namespace detail_md5;

    uint32_t a0=0x67452301u, b0=0xefcdab89u, c0=0x98badcfeu, d0=0x10325476u;

    // --- Padding ---
    std::vector<uint8_t> msg(input.begin(), input.end());
    uint64_t bitLen = static_cast<uint64_t>(input.size()) * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0x00);
    for (int i = 0; i < 8; ++i)
        msg.push_back(static_cast<uint8_t>((bitLen >> (8*i)) & 0xFF));

    // --- Xử lý từng khối 512-bit ---
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t M[16];
        for (int j = 0; j < 16; ++j)
            M[j] = uint32_t(msg[off+j*4]) | (uint32_t(msg[off+j*4+1])<<8)
                 | (uint32_t(msg[off+j*4+2])<<16) | (uint32_t(msg[off+j*4+3])<<24);

        uint32_t A=a0, B=b0, C=c0, D=d0;
        for (int i = 0; i < 64; ++i) {
            uint32_t F, g;
            if      (i < 16) { F=(B&C)|(~B&D);  g=uint32_t(i);        }
            else if (i < 32) { F=(D&B)|(~D&C);  g=uint32_t(5*i+1)%16; }
            else if (i < 48) { F=B^C^D;          g=uint32_t(3*i+5)%16; }
            else              { F=C^(B|~D);       g=uint32_t(7*i)%16;   }
            F=F+A+K[i]+M[g]; A=D; D=C; C=B; B=B+rotl32(F,S[i]);
        }
        a0+=A; b0+=B; c0+=C; d0+=D;
    }

    // --- Output little-endian ---
    std::ostringstream oss;
    auto hexLE=[&](uint32_t v){
        for(int i=0;i<4;++i) oss<<std::hex<<std::setw(2)<<std::setfill('0')<<((v>>(8*i))&0xFF);
    };
    hexLE(a0); hexLE(b0); hexLE(c0); hexLE(d0);
    return oss.str();
}

// ═════════════════════════════════════════════════════════════════════════════
//  SHA-1  (FIPS 180-4)
// ═════════════════════════════════════════════════════════════════════════════
namespace detail_sha1 {
inline uint32_t rotl(uint32_t v,uint32_t n){ return (v<<n)|(v>>(32-n)); }
} // namespace detail_sha1

/**
 * @brief Tính SHA-1 của chuỗi đầu vào.
 * @return Chuỗi hex 40 ký tự chữ thường.
 */
inline std::string sha1(const std::string& input) {
    using namespace detail_sha1;

    uint32_t h0=0x67452301u, h1=0xEFCDAB89u, h2=0x98BADCFEu,
             h3=0x10325476u, h4=0xC3D2E1F0u;

    // --- Padding ---
    std::vector<uint8_t> msg(input.begin(), input.end());
    uint64_t bitLen = static_cast<uint64_t>(input.size()) * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0x00);
    for (int i=7; i>=0; --i)
        msg.push_back(static_cast<uint8_t>((bitLen>>(8*i))&0xFF));

    // --- Xử lý từng khối ---
    for (size_t off=0; off<msg.size(); off+=64) {
        uint32_t w[80];
        for (int i=0;i<16;++i)
            w[i]=(uint32_t(msg[off+i*4])<<24)|(uint32_t(msg[off+i*4+1])<<16)
                |(uint32_t(msg[off+i*4+2])<<8)|uint32_t(msg[off+i*4+3]);
        for (int i=16;i<80;++i) w[i]=rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);

        uint32_t a=h0,b=h1,c=h2,d=h3,e=h4;
        for (int i=0;i<80;++i){
            uint32_t f,k;
            if      (i<20){f=(b&c)|(~b&d);k=0x5A827999u;}
            else if (i<40){f=b^c^d;        k=0x6ED9EBA1u;}
            else if (i<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDCu;}
            else          {f=b^c^d;        k=0xCA62C1D6u;}
            uint32_t tmp=rotl(a,5)+f+e+k+w[i];
            e=d;d=c;c=rotl(b,30);b=a;a=tmp;
        }
        h0+=a;h1+=b;h2+=c;h3+=d;h4+=e;
    }
    std::ostringstream oss;
    for (auto v:{h0,h1,h2,h3,h4})
        oss<<std::hex<<std::setw(8)<<std::setfill('0')<<v;
    return oss.str();
}

// ═════════════════════════════════════════════════════════════════════════════
//  SHA-256  (FIPS 180-4)
// ═════════════════════════════════════════════════════════════════════════════
namespace detail_sha256 {

static const uint32_t K[64]={
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,
    0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
    0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,
    0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,
    0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
    0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,
    0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,
    0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
    0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

inline uint32_t rotr(uint32_t x,uint32_t n){return (x>>n)|(x<<(32-n));}
inline uint32_t ch (uint32_t x,uint32_t y,uint32_t z){return (x&y)^(~x&z);}
inline uint32_t maj(uint32_t x,uint32_t y,uint32_t z){return (x&y)^(x&z)^(y&z);}
inline uint32_t ep0(uint32_t x){return rotr(x,2)^rotr(x,13)^rotr(x,22);}
inline uint32_t ep1(uint32_t x){return rotr(x,6)^rotr(x,11)^rotr(x,25);}
inline uint32_t sig0(uint32_t x){return rotr(x,7)^rotr(x,18)^(x>>3);}
inline uint32_t sig1(uint32_t x){return rotr(x,17)^rotr(x,19)^(x>>10);}

} // namespace detail_sha256

/**
 * @brief Tính SHA-256 của chuỗi đầu vào.
 * @return Chuỗi hex 64 ký tự chữ thường.
 */
inline std::string sha256(const std::string& input) {
    using namespace detail_sha256;

    uint32_t h[8]={
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };

    // --- Padding ---
    std::vector<uint8_t> msg(input.begin(), input.end());
    uint64_t bitLen=static_cast<uint64_t>(input.size())*8;
    msg.push_back(0x80);
    while(msg.size()%64!=56) msg.push_back(0x00);
    for(int i=7;i>=0;--i)
        msg.push_back(static_cast<uint8_t>((bitLen>>(8*i))&0xFF));

    // --- Xử lý từng khối ---
    for(size_t off=0;off<msg.size();off+=64){
        uint32_t w[64];
        for(int i=0;i<16;++i)
            w[i]=(uint32_t(msg[off+i*4])<<24)|(uint32_t(msg[off+i*4+1])<<16)
                |(uint32_t(msg[off+i*4+2])<<8)|uint32_t(msg[off+i*4+3]);
        for(int i=16;i<64;++i)
            w[i]=sig1(w[i-2])+w[i-7]+sig0(w[i-15])+w[i-16];

        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],
                 e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;++i){
            uint32_t t1=hh+ep1(e)+ch(e,f,g)+K[i]+w[i];
            uint32_t t2=ep0(a)+maj(a,b,c);
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;
        h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    std::ostringstream oss;
    for(auto v:h) oss<<std::hex<<std::setw(8)<<std::setfill('0')<<v;
    return oss.str();
}

// ─────────────────────────────────────────────────────────────────────────────
//  Enum & dispatcher
// ─────────────────────────────────────────────────────────────────────────────

/** Các thuật toán băm được hỗ trợ. */
enum class HashAlgo { MD5, SHA1, SHA256 };

/**
 * @brief Băm chuỗi với thuật toán được chọn.
 * @param s     Chuỗi đầu vào.
 * @param algo  Thuật toán (MD5 / SHA1 / SHA256).
 * @return Chuỗi hex kết quả.
 */
inline std::string hashString(const std::string& s, HashAlgo algo) {
    switch (algo) {
        case HashAlgo::MD5:    return md5(s);
        case HashAlgo::SHA1:   return sha1(s);
        case HashAlgo::SHA256: return sha256(s);
    }
    return "";
}

/** Chuyển chuỗi tên thuật toán (nhập từ user) thành enum. */
inline HashAlgo parseHashAlgo(const std::string& name) {
    if (name=="md5"||name=="MD5")         return HashAlgo::MD5;
    if (name=="sha1"||name=="SHA1"||name=="SHA-1") return HashAlgo::SHA1;
    return HashAlgo::SHA256;   // mặc định SHA-256
}

/** Tên hiển thị của thuật toán. */
inline std::string algoName(HashAlgo algo) {
    switch(algo){
        case HashAlgo::MD5:  return "MD5";
        case HashAlgo::SHA1: return "SHA-1";
        default:             return "SHA-256";
    }
}
