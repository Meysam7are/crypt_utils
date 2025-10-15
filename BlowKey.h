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

#ifndef MZ_CRYPT_BLOW_KEY_HEADER_FILE
#define MZ_CRYPT_BLOW_KEY_HEADER_FILE
#pragma once

/**
 * @file BlowKey.h
 * @brief Structure implementing the Key operations of the Blowfish algorithm
 *
 * This header defines the BlowKey struct which represents a cryptographic key for
 * a modified Blowfish encryption algorithm. It provides functionality for key
 * manipulation, derivation via salt mixing, and serialization.
 *
 * The Blowfish algorithm, designed by Bruce Schneier, is a symmetric-key block cipher
 * that uses a variable-length key. This implementation uses a modified version with
 * 20 keys instead of the standard 18 P-array values.
 *
 * @author Meysam Zare
 * @date 2024-10-14
 */

#include <cstdint>
#include <cstring>
#include <type_traits>
#include <span>

#include "EndianBasicBuffers.h"
#include "EndianReadBuffer.h"
#include "EndianByteArray.h"
#include "BlowStream.h"

namespace mz {
    namespace crypt {

        /**
         * @struct BlowKey
         * @brief Represents a cryptographic key for the modified Blowfish algorithm
         *
         * This structure contains the key data and operations for a modified version
         * of the Blowfish encryption algorithm. It includes a set of 20 uint32_t values
         * initialized from constants derived from digits of π (pi).
         *
         * The key can be modified through XOR operations with salt values and
         * serialized/deserialized to/from buffers.
         */
        struct BlowKey {
            /**
             * @brief Number of 32-bit keys in the Blowfish key array
             *
             * This is a modified version of Blowfish that uses 20 keys instead
             * of the standard 18 P-array values.
             */
            static constexpr size_t NumKeys{ 20 };

            /**
             * @brief Key identifier
             *
             * This can be used to identify different keys or key versions.
             */
            uint32_t id{ 0 };

            /**
             * @brief Iterator index used for salt application
             *
             * This index keeps track of the current position when applying salt
             * to the key in a circular manner.
             */
            uint32_t iterIndex{ 0 };

            /**
             * @brief Array of key values
             *
             * The initial values are derived from hexadecimal digits of π (pi)
             * which provides a seemingly random but deterministic starting point.
             * These values will be XORed with salt during key derivation.
             */
            uint32_t keys[NumKeys]{
                0x3A39CE37, 0xD3FAF5CF, 0xABC27737, 0x5AC52D1B,
                0x5CB0679E, 0x4FA33742, 0xD3822740, 0x99BC9BBE,
                0xD5118E9D, 0xBF0F7315, 0xD62D1C7E, 0xC700C47B,
                0xB78C1B6B, 0x21A19045, 0xB26EB1BE, 0x6A366EB4,
                0x5748AB2F, 0xBC946E79, 0xC6A376D2, 0x6549C2C8
            };

            /**
             * @brief Gets the number of keys in the array
             * @return Number of keys (always NumKeys)
             */
            [[nodiscard]] constexpr size_t size() const noexcept {
                return NumKeys;
            }

            /**
             * @brief Access a key by index (const version)
             * @param index Index of the key to access
             * @return Value of the key at the specified index
             */
            [[nodiscard]] constexpr uint32_t operator[](size_t index) const noexcept {
                return keys[index];
            }

            /**
             * @brief Access a key by index (non-const version)
             * @param index Index of the key to access
             * @return Reference to the key at the specified index
             */
            [[nodiscard]] constexpr uint32_t& operator[](size_t index) noexcept {
                return keys[index];
            }

            /**
             * @brief XOR the key with a salt value for key derivation
             * @tparam N Size of the salt array
             * @param salt ByteArray containing the salt value
             *
             * This method applies the salt to the key using XOR operations.
             * The salt is treated as a circular buffer, and the iterIndex
             * keeps track of the current position in the salt.
             *
             * Each pair of keys is XORed with a pair of 32-bit values derived
             * from the salt with proper endianness handling.
             */
            template <size_t N> requires (N > 0)
                void xorWith(const mz::endian::ByteArray<N>& salt) noexcept {
                // Create a circular span from the salt
                ConstCircularSpan stream{ salt.span() };

                // Process key pairs for better cache utilization
                for (uint32_t i = 0; i < size(); i += 2) {
                    // Get the next pair of values from the salt with proper endianness
                    Pair32 nativePair = stream.nextNativePair(iterIndex);

                    // Apply the salt values to the keys using XOR
                    keys[i] ^= nativePair[0];
                    keys[i + 1] ^= nativePair[1];
                }
            }

            /**
             * @brief Legacy method for backward compatibility
             */
            template <size_t N> requires (N > 0)
                void xor_with(const mz::endian::ByteArray<N>& salt) noexcept {
                xorWith(salt);
            }

            /**
             * @brief Reset the iteration index
             *
             * This method resets the iteration index to 0, which is useful
             * after key derivation to ensure consistent behavior for subsequent
             * operations.
             */
            void resetIterIndex() noexcept {
                iterIndex = 0;
            }

            /**
             * @brief Deserialize key data from a read buffer (from back)
             * @param buffer ReadBuffer to read from
             * @return true if there was an error, false on success
             *
             * Reads the key data from the buffer in reverse order, which is useful
             * for encryption/decryption operations that process data from the end.
             */
            [[nodiscard]] bool popBack(mz::endian::ReadBuffer buffer) noexcept {
                return buffer.popBack(std::span{ keys });
            }

            /**
             * @brief Deserialize key data from a read buffer (from front)
             * @param buffer ReadBuffer to read from
             *
             * Reads the key data from the buffer in forward order.
             */
            void popFront(mz::endian::ReadBuffer buffer) noexcept {
                buffer.popFront(std::span{ keys });
            }

            /**
             * @brief Creates a copy of the key with modified keys
             * @param modifier Function that modifies each key value
             * @return A new BlowKey with modified key values
             *
             * This template method creates a copy of the key and applies the modifier
             * function to each key value.
             */
            template <typename Modifier>
            [[nodiscard]] BlowKey createModified(Modifier modifier) const noexcept {
                BlowKey result = *this;
                for (uint32_t i = 0; i < NumKeys; ++i) {
                    result.keys[i] = modifier(keys[i]);
                }
                return result;
            }

            /**
             * @brief Creates an inverted key suitable for decryption
             * @return A new BlowKey with inverted key order
             *
             * This method creates a copy of the key with the key array reversed,
             * which is useful for decryption operations.
             */
            [[nodiscard]] BlowKey createInverted() const noexcept {
                BlowKey result;
                result.id = id;
                result.iterIndex = iterIndex;

                for (uint32_t i = 0; i < NumKeys; ++i) {
                    result.keys[i] = keys[NumKeys - 1 - i];
                }

                return result;
            }

            /**
             * @brief Equality comparison operator
             * @param lhs Left-hand side BlowKey
             * @param rhs Right-hand side BlowKey
             * @return true if the keys are equal, false otherwise
             *
             * Two BlowKey objects are considered equal if they have the same
             * iteration index and identical key values.
             */
            friend bool operator==(const BlowKey& lhs, const BlowKey& rhs) noexcept {
                return lhs.iterIndex == rhs.iterIndex &&
                    std::memcmp(lhs.keys, rhs.keys, sizeof(lhs.keys)) == 0;
            }

            /**
             * @brief Inequality comparison operator
             * @param lhs Left-hand side BlowKey
             * @param rhs Right-hand side BlowKey
             * @return true if the keys are not equal, false otherwise
             */
            friend bool operator!=(const BlowKey& lhs, const BlowKey& rhs) noexcept {
                return !(lhs == rhs);
            }
        };

    } // namespace crypt
} // namespace mz



#endif // MZ_CRYPT_BLOW_KEY_HEADER_FILE

