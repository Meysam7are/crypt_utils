#ifndef MZ_CRYPT_BLOW_FISH_HEADER_FILE
#define MZ_CRYPT_BLOW_FISH_HEADER_FILE
#pragma once

/*
*   An implementation of a modified Bcrypt algorithm
* 
*   Author: Meysam Zare
*   Last Modified: 6/20/24
*/



#include <cstdint>
#include <memory>
#include <span>

#include "BlowFeistel.h"
#include "BlowStream.h"
#include "BlowKey.h"

namespace mz {
    namespace crypt {


        using BlowPass = mz::endian::ByteArray<16>;
        using BlowSalt = mz::endian::ByteArray<32>;



        class BlowFish {

        public:

            BlowKey UniqueKeys;
            std::shared_ptr<Feistel> sharedFeistel;


            constexpr size_t numKeys() const noexcept { return UniqueKeys.size(); }




            void encrypt(void* Ptr_, size_t Size) const noexcept { encrypt(BlowStream{ Ptr_, Size }); }
            void decrypt(void* Ptr_, size_t Size) const noexcept { decrypt(BlowStream{ Ptr_, Size }); }



            template <typename T>
                requires (std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
            void encrypt(T& t) const noexcept { encrypt(&t, sizeof(t)); }

            template <typename T>
                requires (std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
            void decrypt(T& t) const noexcept { decrypt(&t, sizeof(t)); }


            template <size_t N>
            void encrypt(std::span<uint8_t, N> ARR) const noexcept { encrypt(ARR.data(), ARR.size()); }

            template <size_t N>
            void decrypt(std::span<uint8_t,N> ARR) const noexcept { decrypt(ARR.data(), ARR.size()); }







            struct bcrypt_parameters
            {
                BlowPass Pass{};
                BlowPass Salt{};
                uint32_t Count{ 0 };
            };






            template <size_t N, size_t M>
                requires (N > 0 && M > 0)
            void bcrypt(mz::endian::ByteArray<N> const& Pass, mz::endian::ByteArray<M> const& Salt, size_t Count) noexcept {
                if (Count) {
                    Pair32 Block;
                    UniqueKeys.xor_with(Pass);
                    expandKeys(Block, Salt);
                    expandBoxes(Block, Salt);
                    for (size_t i = 0; i < Count; i++)
                    {
                        UniqueKeys.xor_with(Pass);
                        expandKeys(Block);
                        expandBoxes(Block);

                        UniqueKeys.xor_with(Salt);
                        expandKeys(Block);
                        expandBoxes(Block);
                    }
                }
            }






            template <size_t N, size_t M>
                requires (N > 0 && M > 0)
            void scramble(mz::endian::ByteArray<N>& Pass, mz::endian::ByteArray<M>& Salt, size_t Count) noexcept {
                Pair32 Block{ 0,0 };
                for (size_t i = 0; i < Count; i++)
                {
                    UniqueKeys.xor_with(Salt);
                    expandKeys(Block, Pass);
                    //expandBoxes(Block);
                    encrypt(Salt);

                    UniqueKeys.xor_with(Pass);
                    expandKeys(Block, Salt);
                    //expandBoxes(Block);
                    encrypt(Pass);
                }
            }



            void bcrypt(bcrypt_parameters const& Args) noexcept { bcrypt(Args.Pass, Args.Salt, Args.Count); }
            void scramble(bcrypt_parameters& Args) noexcept { scramble(Args.Pass, Args.Salt, Args.Count); }


            BlowFish() noexcept : sharedFeistel{ std::make_shared<Feistel>() } {}
            BlowFish(std::shared_ptr<Feistel> Ptr_) noexcept : sharedFeistel{ std::move(Ptr_) } {}
            BlowFish(std::shared_ptr<Feistel> Ptr_, BlowKey const& Keys) noexcept
                : sharedFeistel{std::move(Ptr_)}
                , UniqueKeys{ Keys } {}

            BlowFish(Feistel const& feistel, BlowKey const& Keys) noexcept
                : sharedFeistel{ std::make_shared<Feistel>(feistel) }
                , UniqueKeys{ Keys } {}


            void detach() { sharedFeistel = std::make_shared<Feistel>(*sharedFeistel); }

            
            bool has_equal_key(BlowFish const& R) const noexcept { return UniqueKeys == R.UniqueKeys; }
            bool has_equal_box(BlowFish const& R) const noexcept { return *sharedFeistel == *R.sharedFeistel; }
            bool is_equal_to(BlowFish const& R) const noexcept { return has_equal_key(R) && has_equal_box(R); }
            bool shares_box_with(BlowFish const& R) const noexcept { return (sharedFeistel == R.sharedFeistel); }
            
            bool is_same(BlowFish const& R) const noexcept { return shares_box_with(R) && has_equal_key(R); }
            bool is_copy(BlowFish const& R) const noexcept { return !shares_box_with(R) && has_equal_box(R) && has_equal_key(R); }
            bool is_equal(BlowFish const& R) const noexcept { return has_equal_key(R) && (shares_box_with(R) || has_equal_box(R)); }

            bool is_deep_same(BlowFish const& R) const noexcept { return UniqueKeys.iterIndex == R.UniqueKeys.iterIndex && is_same(R); }
            bool is_deep_copy(BlowFish const& R) const noexcept { return UniqueKeys.iterIndex == R.UniqueKeys.iterIndex && is_copy(R); }
            bool is_deep_equal(BlowFish const& R) const noexcept { return UniqueKeys.iterIndex == R.UniqueKeys.iterIndex && is_equal(R); }


            friend bool operator == (BlowFish const& L, BlowFish const& R) noexcept { return L.is_copy(R); }















            private:

                template <size_t NumBits>
                Pair32 encryptN(Pair32 Pair) const noexcept {
                    size_t itr{ 0 };
                    size_t const ub{ numKeys() - 2 };
                    Feistel const& NativeFeistel = *static_cast<Feistel const*>(sharedFeistel.get());
                    do {
                        Pair[0] ^= UniqueKeys[itr];
                        Pair[1] ^= NativeFeistel.apply<NumBits>(Pair[0]);
                        std::swap(Pair[0], Pair[1]);
                    } while (++itr < ub);
                    Pair[0] ^= UniqueKeys[itr];
                    Pair[1] ^= UniqueKeys[++itr];
                    std::swap(Pair[0], Pair[1]);
                    return Pair;
                }

                template <size_t NumBits>
                Pair32 decryptN(Pair32 Pair) const noexcept {
                    size_t itr{ numKeys() };
                    Feistel const& NativeFeistel = *static_cast<Feistel const*>(sharedFeistel.get());
                    do {
                        Pair[0] ^= UniqueKeys[--itr];
                        Pair[1] ^= NativeFeistel.apply<NumBits>(Pair[0]);
                        std::swap(Pair[0], Pair[1]);
                    } while (itr > 2);
                    Pair[0] ^= UniqueKeys[1];
                    Pair[1] ^= UniqueKeys[0];
                    std::swap(Pair[0], Pair[1]);
                    return Pair;
                }


                void encrypt(BlowStream stream) const noexcept {
                    while (stream.hasPair32()) {
                        stream.updateNextPair32(encryptN<32>(stream.peekNextPair32()));
                    }
                    if (stream.hasPair16()) {
                        stream.updateNextPair16(encryptN<16>(stream.peekNextPair16()));
                    }
                    if (stream.hasPair8()) {
                        stream.updateNextPair8(encryptN<8>(stream.peekNextPair8()));
                    }
                    if (stream.hasByte()) {
                        stream.updateNextByte(encryptN<4>(stream.peekNextByte()));
                    }
                }


                void decrypt(BlowStream stream) const noexcept {
                    while (stream.hasPair32()) {
                        stream.updateNextPair32(decryptN<32>(stream.peekNextPair32()));
                    }
                    if (stream.hasPair16()) {
                        stream.updateNextPair16(decryptN<16>(stream.peekNextPair16()));
                    }
                    if (stream.hasPair8()) {
                        stream.updateNextPair8(decryptN<8>(stream.peekNextPair8()));
                    }
                    if (stream.hasByte()) {
                        stream.updateNextByte(decryptN<4>(stream.peekNextByte()));
                    }
                }














                void expandKeys(Pair32& NativePair) noexcept {
                    for (size_t i = 0; i < numKeys(); i += 2) {
                        encrypt(BlowStream(NativePair));
                        UniqueKeys[i] = NativePair[0];
                        UniqueKeys[i + 1] = NativePair[1];
                    }
                }


                void expandBoxes(Pair32& NativePair) noexcept {
                    auto matrix = (uint32_t*)sharedFeistel->Matrix;
                    for (size_t i = 0; i < 1024; i += 2) {
                        encrypt(BlowStream(NativePair));
                        matrix[i] = NativePair[0];
                        matrix[i + 1] = NativePair[1];
                    }
                }


                template <size_t N>
                    requires (N > 0)
                void expandKeys(Pair32& NativePair, mz::endian::ByteArray<N> const& Salt) noexcept {
                    ConstCircularSpan Stream{ Salt.span() };
                    for (size_t i = 0; i < numKeys(); i += 2) {
                        NativePair ^= Stream.next_native_pair(UniqueKeys.iterIndex);
                        encrypt(BlowStream(NativePair));
                        UniqueKeys[i] = NativePair[0];
                        UniqueKeys[i + 1] = NativePair[1];
                    }
                }

                template <size_t N>
                    requires (N > 0)
                void expandBoxes(Pair32& NativePair, mz::endian::ByteArray<N> const& Salt) noexcept {
                    ConstCircularSpan Stream{ Salt.span() };
                    auto matrix = (uint32_t*)sharedFeistel->Matrix;
                    for (size_t i = 0; i < 1024; i += 2) {
                        NativePair ^= Stream.next_native_pair(UniqueKeys.iterIndex);
                        encrypt(BlowStream(NativePair));
                        matrix[i] = NativePair[0];
                        matrix[i + 1] = NativePair[1];
                    }
                }










        };  // class BlowFish







    }
}



#endif
