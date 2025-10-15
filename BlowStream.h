/*
MIT License

Copyright (c) 2021-2024 Meysam Zare

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#ifndef MZ_CRYPT_BLOW_STREAM_HEADER_FILE
#define MZ_CRYPT_BLOW_STREAM_HEADER_FILE
#pragma once

/**
 * @file BlowStream.h
 * @brief A modified buffer API to allow encryption of streams of characters of arbitrary byte length
 *
 * This header defines specialized classes for handling byte streams with a focus on
 * encryption and decryption operations. It provides mechanisms to process data
 * in 8-bit, 16-bit, and 32-bit chunks with proper endianness handling.
 *
 * @author Meysam Zare
 * @date 2024-10-14
 */

#include <cstdint>
#include <string>
#include <sstream>
#include <algorithm>

 // C++14 compatibility - replace std::format with stringstream
#if __cplusplus >= 202002L
#include <format>
#endif

// Handle C++20 features for C++14 compatibility
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
#define MZ_HAS_CONCEPTS 1
#else
#define MZ_HAS_CONCEPTS 0
#endif

#if defined(__cpp_lib_span) && __cpp_lib_span >= 202002L
#define MZ_HAS_SPAN 1
#include <span>
#else
#define MZ_HAS_SPAN 0

// Minimal span implementation for C++14 compatibility if not already defined
#ifndef MZ_SPAN_DEFINED
#define MZ_SPAN_DEFINED
namespace std {
    template <typename T, size_t Extent = static_cast<size_t>(-1)>
    class span {
    public:
        using element_type = T;
        using value_type = std::remove_cv_t<T>;
        using size_type = size_t;
        using pointer = T*;
        using const_pointer = const T*;
        using reference = T&;
        using const_reference = const T&;

        constexpr span() noexcept : data_(nullptr), size_(0) {}
        constexpr span(pointer ptr, size_type size) noexcept : data_(ptr), size_(size) {}

        template <size_t N>
        constexpr span(T(&arr)[N]) noexcept : data_(arr), size_(N) {}

        template <typename Container>
        constexpr span(Container& c) : data_(c.data()), size_(c.size()) {}

        constexpr pointer data() const noexcept { return data_; }
        constexpr size_type size() const noexcept { return size_; }
        constexpr bool empty() const noexcept { return size_ == 0; }

    private:
        pointer data_;
        size_type size_;
    };
}
#endif
#endif

#include "blow_crypt_config.h"
#include "EndianByteArray.h"

namespace mz {
    namespace crypt {

        /**
         * @class Pair32
         * @brief A structure that holds a pair of 32-bit unsigned integers
         *
         * This class represents a pair of 32-bit values that are commonly used in
         * block cipher algorithms. It provides operations for initializing,
         * accessing, and modifying these pairs.
         */
        struct Pair32 {
            /**
             * @brief The pair of 32-bit unsigned integers
             */
            uint32_t pair[2]{ 0, 0 };

            /**
             * @brief Array subscript operator for accessing individual elements
             * @tparam I Type of index (typically int or size_t)
             * @param i Index to access (0 or 1)
             * @return Reference to the specified element
             *
             * Provides array-like access to the pair elements. This is a template
             * to accommodate different index types without generating warnings.
             */
            template <typename I>
            [[nodiscard]] constexpr uint32_t& operator[](I i) noexcept {
                return pair[i];
            }

            /**
             * @brief Array subscript operator for accessing individual elements (const version)
             * @tparam I Type of index (typically int or size_t)
             * @param i Index to access (0 or 1)
             * @return Const reference to the specified element
             */
            template <typename I>
            [[nodiscard]] constexpr const uint32_t& operator[](I i) const noexcept {
                return pair[i];
            }

            /**
             * @brief Default constructor
             *
             * Initializes both values to zero.
             */
            constexpr Pair32() noexcept = default;

            /**
             * @brief Constructor from two 32-bit values
             * @param p0 First value
             * @param p1 Second value
             *
             * Initializes the pair with the provided values.
             */
            constexpr Pair32(uint32_t p0, uint32_t p1) noexcept : pair{ p0, p1 } {}

            /**
             * @brief Compound XOR assignment operator
             * @param rhs Right-hand side Pair32 to XOR with
             * @return Reference to this Pair32 after the operation
             *
             * Performs bitwise XOR between corresponding elements of the pairs.
             */
            constexpr Pair32& operator^=(Pair32 rhs) noexcept {
                pair[0] ^= rhs.pair[0];
                pair[1] ^= rhs.pair[1];
                return *this;
            }

            /**
             * @brief XOR operator
             * @param rhs Right-hand side Pair32 to XOR with
             * @return A new Pair32 with the result of the XOR operation
             */
            [[nodiscard]] constexpr Pair32 operator^(Pair32 rhs) const noexcept {
                return Pair32(pair[0] ^ rhs.pair[0], pair[1] ^ rhs.pair[1]);
            }

            /**
             * @brief Equality comparison operator
             * @param rhs Right-hand side Pair32 to compare with
             * @return true if the pairs are equal, false otherwise
             */
            [[nodiscard]] constexpr bool operator==(Pair32 rhs) const noexcept {
                return pair[0] == rhs.pair[0] && pair[1] == rhs.pair[1];
            }

            /**
             * @brief Inequality comparison operator
             * @param rhs Right-hand side Pair32 to compare with
             * @return true if the pairs are not equal, false otherwise
             */
            [[nodiscard]] constexpr bool operator!=(Pair32 rhs) const noexcept {
                return !(*this == rhs);
            }
        };

        /**
         * @class ConstCircularSpan
         * @brief A class that provides circular access to a fixed-size byte array
         *
         * This class wraps a constant byte array and provides methods to read
         * consecutive bytes in a circular manner. This is particularly useful
         * for cryptographic operations where the same key material needs to
         * be reused.
         *
         * @tparam N Size of the byte array (must be greater than 0)
         */
        template <size_t N>
#if MZ_HAS_CONCEPTS
            requires (N > 0)
#endif
        class ConstCircularSpan {
        private:
            /** @brief Pointer to the underlying byte array */
            const uint8_t* m_stream{ nullptr };

            /**
             * @brief Gets the next byte as a 32-bit value
             * @tparam I Type of index (typically int, size_t, or uint64_t)
             * @param index Current index, which will be incremented
             * @return The byte value as a uint32_t
             *
             * Retrieves the next byte in the sequence, wrapping around to the
             * beginning if necessary. The index is incremented.
             */
            template <typename I>
            [[nodiscard]] constexpr uint32_t next32(I& index) const noexcept {
                // Fast modulo for power-of-2 sizes
                if constexpr ((N & (N - 1)) == 0) {
                    return static_cast<uint32_t>(m_stream[(index++) & (N - 1)]);
                }
                else {
                    return static_cast<uint32_t>(m_stream[(index++) % N]);
                }
            }

            /**
             * @brief Gets the next byte
             * @tparam I Type of index (typically int, size_t, or uint64_t)
             * @param index Current index, which will be incremented
             * @return The byte value
             *
             * Retrieves the next byte in the sequence, wrapping around to the
             * beginning if necessary. The index is incremented.
             */
            template <typename I>
            [[nodiscard]] constexpr uint8_t next8(I& index) const noexcept {
                // Fast modulo for power-of-2 sizes
                if constexpr ((N & (N - 1)) == 0) {
                    return m_stream[(index++) & (N - 1)];
                }
                else {
                    return m_stream[(index++) % N];
                }
            }

        public:
            /**
             * @brief Constructor from a span of bytes
             * @param span A span of bytes to wrap
             */
            explicit constexpr ConstCircularSpan(std::span<const uint8_t, N> span) noexcept
                : m_stream{ span.data() } {
            }

            /**
             * @brief Constructor from a byte array pointer
             * @param data Pointer to the byte array
             *
             * This constructor is useful when the span API is not available.
             */
            explicit constexpr ConstCircularSpan(const uint8_t* data) noexcept
                : m_stream{ data } {
            }

            /**
             * @brief Gets the next pair of 32-bit values in native endianness
             * @tparam I Type of index (typically int, size_t, or uint64_t)
             * @param index Current index, which will be incremented
             * @return A Pair32 with values in native endianness
             *
             * Reads 8 consecutive bytes from the stream and constructs a pair of
             * 32-bit values in native endianness. The index is incremented by 8.
             */
            template <typename I>
            [[nodiscard]] constexpr Pair32 nextNativePair(I& index) const noexcept {
                // Optimize the code path based on server endianness
                if constexpr (server_endian == std::endian::little) {
                    // Little endian implementation - build values incrementally
                    // P0 construction
                    uint32_t p0 = next32(index);
                    p0 |= next32(index) << 8;
                    p0 |= next32(index) << 16;
                    p0 |= next32(index) << 24;

                    // P1 construction
                    uint32_t p1 = next32(index);
                    p1 |= next32(index) << 8;
                    p1 |= next32(index) << 16;
                    p1 |= next32(index) << 24;

                    return Pair32{ p0, p1 };
                }
                else {
                    // Big endian implementation - shift and OR
                    // P0 construction
                    uint32_t p0 = next8(index);
                    p0 = (p0 << 8) | next8(index);
                    p0 = (p0 << 8) | next8(index);
                    p0 = (p0 << 8) | next8(index);

                    // P1 construction
                    uint32_t p1 = next8(index);
                    p1 = (p1 << 8) | next8(index);
                    p1 = (p1 << 8) | next8(index);
                    p1 = (p1 << 8) | next8(index);

                    return Pair32{ p0, p1 };
                }
            }

            /**
             * @brief Gets the next native pair (alias for backward compatibility)
             */
            template <typename I>
            [[nodiscard]] constexpr Pair32 next_native_pair(I& index) const noexcept {
                return nextNativePair(index);
            }
        };

        /**
         * @class BlowStream
         * @brief A class for processing byte streams for encryption/decryption
         *
         * This class provides methods for reading and writing bytes in various
         * chunk sizes (8, 16, 32 bits) with proper endianness handling. It's
         * designed to support Blowfish and similar encryption algorithms.
         */
        class BlowStream {
        private:
            /** @brief Current remaining size of the stream in bytes */
            uint64_t m_size{ 0 };

            /** @brief Pointer to the current position in the stream */
            uint8_t* m_stream{ nullptr };

            /**
             * @brief Gets the next byte as a 32-bit value
             * @tparam I Type of index (typically int, size_t, or uint64_t)
             * @param index Current index, which will be incremented
             * @return The byte value as a uint32_t
             */
            template <typename I>
            [[nodiscard]] constexpr uint32_t next32(I& index) const noexcept {
                return static_cast<uint32_t>(m_stream[(index++) % m_size]);
            }

            /**
             * @brief Gets the next byte
             * @tparam I Type of index (typically int, size_t, or uint64_t)
             * @param index Current index, which will be incremented
             * @return The byte value
             */
            template <typename I>
            [[nodiscard]] constexpr uint8_t next8(I& index) const noexcept {
                return m_stream[(index++) % m_size];
            }

        public:
            /**
             * @name Constructors
             * @{
             */

             /**
              * @brief Constructor from a pointer and size
              * @param ptr Pointer to the byte stream
              * @param size Size of the stream in bytes
              */
            explicit constexpr BlowStream(void* ptr, size_t size) noexcept
                : m_size{ size }, m_stream{ static_cast<uint8_t*>(ptr) } {
            }

            /**
             * @brief Constructor from a Pair32 reference
             * @param p Reference to a Pair32 to wrap
             *
             * This constructor treats the Pair32 as a sequence of 8 bytes.
             */
            explicit BlowStream(Pair32& p) noexcept
                : m_size{ 8 }, m_stream{ reinterpret_cast<uint8_t*>(p.pair) } {
            }

            /**
             * @brief Constructor from a span of bytes
             * @tparam N Size of the span
             * @param span A span of bytes to wrap
             */
            template <size_t N>
            explicit constexpr BlowStream(std::span<uint8_t, N> span) noexcept
                : m_size{ span.size() }, m_stream{ span.data() } {
            }
            /** @} */

            /**
             * @name Stream Status Checks
             * @{
             */

             /**
              * @brief Checks if the stream has enough bytes for a 32-bit pair
              * @return true if the stream has at least 8 bytes remaining
              *
              * Efficiently checks if there are at least 8 bytes remaining in the stream
              * by using a bit shift instead of division.
              */
            [[nodiscard]] constexpr bool hasPair32() const noexcept {
                return (m_size >= 8);
            }

            /**
             * @brief Checks if the stream has enough bytes for a 16-bit pair
             * @return true if the stream has at least 4 bytes remaining
             */
            [[nodiscard]] constexpr bool hasPair16() const noexcept {
                return (m_size >= 4);
            }

            /**
             * @brief Checks if the stream has enough bytes for an 8-bit pair
             * @return true if the stream has at least 2 bytes remaining
             */
            [[nodiscard]] constexpr bool hasPair8() const noexcept {
                return (m_size >= 2);
            }

            /**
             * @brief Checks if the stream has at least one byte remaining
             * @return true if the stream has at least 1 byte remaining
             */
            [[nodiscard]] constexpr bool hasByte() const noexcept {
                return (m_size > 0);
            }

            /**
             * @brief Gets the remaining size of the stream
             * @return Number of bytes remaining in the stream
             */
            [[nodiscard]] constexpr size_t size() const noexcept {
                return m_size;
            }
            /** @} */

            /**
             * @name Iterators
             * @{
             */

             /**
              * @brief Gets an iterator to the beginning of the stream
              * @return Pointer to the current position in the stream
              */
            [[nodiscard]] constexpr uint8_t* begin() noexcept {
                return m_stream;
            }

            /**
             * @brief Gets an iterator to the end of the stream
             * @return Pointer to one past the end of the stream
             */
            [[nodiscard]] constexpr uint8_t* end() noexcept {
                return m_stream + m_size;
            }
            /** @} */

            /**
             * @name Peek Operations
             * @brief Operations that read data without advancing the stream position
             * @{
             */

             /**
              * @brief Peeks at the next pair of 32-bit values
              * @return A Pair32 with the next pair of 32-bit values in native endianness
              *
              * Reads the next 8 bytes as a pair of 32-bit values and converts them
              * from stream endianness to native endianness.
              */
            [[nodiscard]] Pair32 peekNextPair32() const noexcept {
                auto ptr = reinterpret_cast<const uint32_t*>(m_stream);
                return Pair32{
                    stream_to_native(ptr[0]),
                    stream_to_native(ptr[1])
                };
            }

            /**
             * @brief Peeks at the next pair of 16-bit values
             * @return A Pair32 with the next pair of 16-bit values in native endianness
             *
             * Reads the next 4 bytes as a pair of 16-bit values and converts them
             * from stream endianness to native endianness.
             */
            [[nodiscard]] Pair32 peekNextPair16() const noexcept {
                auto ptr = reinterpret_cast<const uint16_t*>(m_stream);
                return Pair32{
                    stream_to_native(ptr[0]),
                    stream_to_native(ptr[1])
                };
            }

            /**
             * @brief Peeks at the next pair of 8-bit values
             * @return A Pair32 with the next pair of 8-bit values
             *
             * Reads the next 2 bytes as a pair of 8-bit values.
             */
            [[nodiscard]] Pair32 peekNextPair8() const noexcept {
                return Pair32{ m_stream[0], m_stream[1] };
            }

            /**
             * @brief Peeks at the next byte as a pair of 4-bit values
             * @return A Pair32 with the next byte split into two 4-bit values
             *
             * Reads the next byte and splits it into two 4-bit values.
             * The lower 4 bits go to the first element, and the upper 4 bits
             * go to the second element.
             */
            [[nodiscard]] Pair32 peekNextByte() const noexcept {
                return Pair32{
                    uint32_t(m_stream[0] & 0x0F),
                    uint32_t((m_stream[0] >> 4) & 0x0F)
                };
            }
            /** @} */

            /**
             * @name Update Operations
             * @brief Operations that update data and advance the stream position
             * @{
             */

             /**
              * @brief Updates the next pair of 32-bit values and advances the stream
              * @param nativePair A Pair32 with values in native endianness
              *
              * Writes the provided pair of 32-bit values to the stream, converting
              * from native endianness to stream endianness, and advances the stream
              * position by 8 bytes.
              */
            void updateNextPair32(Pair32 nativePair) noexcept {
                auto ptr = reinterpret_cast<uint32_t*>(m_stream);
                ptr[0] = native_to_stream(nativePair[0]);
                ptr[1] = native_to_stream(nativePair[1]);
                m_stream += 8;
                m_size -= 8;
            }

            /**
             * @brief Updates the next pair of 16-bit values and advances the stream
             * @param nativePair A Pair32 with values in native endianness
             *
             * Writes the provided pair of 16-bit values to the stream, converting
             * from native endianness to stream endianness, and advances the stream
             * position by 4 bytes.
             */
            void updateNextPair16(Pair32 nativePair) noexcept {
                auto ptr = reinterpret_cast<uint16_t*>(m_stream);
                ptr[0] = native_to_stream(static_cast<uint16_t>(nativePair[0]));
                ptr[1] = native_to_stream(static_cast<uint16_t>(nativePair[1]));
                m_stream += 4;
                m_size -= 4;
            }

            /**
             * @brief Updates the next pair of 8-bit values and advances the stream
             * @param nativePair A Pair32 with values to write
             *
             * Writes the provided pair of 8-bit values to the stream and advances
             * the stream position by 2 bytes.
             */
            void updateNextPair8(Pair32 nativePair) noexcept {
                m_stream[0] = static_cast<uint8_t>(nativePair[0]);
                m_stream[1] = static_cast<uint8_t>(nativePair[1]);
                m_stream += 2;
                m_size -= 2;
            }

            /**
             * @brief Updates the next byte as a pair of 4-bit values and advances the stream
             * @param nativePair A Pair32 with 4-bit values to write
             *
             * Combines the provided pair of 4-bit values into a single byte,
             * writes it to the stream, and advances the stream position by 1 byte.
             */
            void updateNextByte(Pair32 nativePair) noexcept {
                *m_stream = static_cast<uint8_t>(
                    (nativePair[0] & 0x0F) | ((nativePair[1] & 0x0F) << 4)
                    );
                m_stream += 1;
                m_size -= 1;
            }
            /** @} */

            /**
             * @name String Conversion
             * @{
             */

             /**
              * @brief Converts the stream content to a comma-separated string of byte values
              * @return A string representation of the stream's bytes
              *
              * This is primarily useful for debugging purposes.
              */
            [[nodiscard]] std::string toString() const noexcept {
                // C++20 implementation using std::format
#if __cplusplus >= 202002L && defined(__cpp_lib_format)
                std::string result{ " " };
                for (size_t i = 0; i < m_size; ++i) {
                    result += std::format("{},", static_cast<uint32_t>(m_stream[i]));
                }
                return result;
#else
        // C++14 compatible implementation using stringstream
                std::stringstream ss;
                ss << " ";
                for (size_t i = 0; i < m_size; ++i) {
                    ss << static_cast<uint32_t>(m_stream[i]) << ",";
                }
                return ss.str();
#endif
            }
            /** @} */
        };

    } // namespace crypt
} // namespace mz

// Clean up compatibility macros to avoid namespace pollution
#undef MZ_HAS_CONCEPTS
#undef MZ_HAS_SPAN
#undef MZ_SPAN_DEFINED

#endif // MZ_CRYPT_BLOW_STREAM_HEADER_FILE
