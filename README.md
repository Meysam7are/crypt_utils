# Crypt Utils Library
A modern C++ cryptographic library providing a modified Blowfish implementation with enhanced features for secure encryption and decryption.
## Overview
Crypt Utils offers a high-performance, cross-platform cryptographic library built around a modified version of the Blowfish algorithm. It provides robust encryption capabilities with features like key derivation, salt mixing, and support for data of any size.
## Key features include:
•	Modified Blowfish Implementation - Enhanced security with 20 P-array values (instead of standard 18)
•	Variable-bit Feistel Network - Supports 4-bit, 8-bit, 16-bit, 32-bit operations
•	Flexible Key Management - Sophisticated key derivation with salt mixing
•	Cross-platform Compatibility - Works on all major platforms with proper endianness handling
•	C++14/C++20 Support - Modern C++ design with fallbacks for older compilers
•	Zero Dependencies - Standalone library with no external requirements
## Requirements
•	C++14 compatible compiler (C++20 recommended for full feature set)
•	CMake 3.16+ (for building)
•	Endian Utils library (included as dependency)
## Installation
### Using CMake
```
git clone https://github.com/meysam-zm/crypt_utils.git
cd crypt_utils
mkdir build && cd build
cmake ..
cmake --build .
cmake --install .
```
### As a Subproject
Add the repository as a git submodule:
```
git submodule add https://github.com/meysam-zm/crypt_utils.git extern/crypt_utils
```
Then in your CMakeLists.txt:
```
add_subdirectory(extern/crypt_utils)
target_link_libraries(your_target_name PRIVATE mz::crypt_utils)
```
## Basic Usage
### Simple Encryption and Decryption
```
#include <mz/crypt/blow_crypt.h>
#include <vector>
#include <iostream>

int main() {
    // Create encryption instance with default initialization
    mz::crypt::BlowFish cipher;
    
    // Create a simple password and salt
    mz::crypt::BlowPass password{};
    mz::crypt::BlowSalt salt{};
    
    // Fill password and salt with data
    password.fillWith(0x42);  // Example: fill with value 0x42
    salt.fillRandom();        // Use secure random data for salt
    
    // Derive a secure key using bcrypt-like algorithm (with iteration count)
    cipher.bcrypt(password, salt, 64);
    
    // Data to encrypt
    std::vector<uint8_t> data = {'S','e','c','r','e','t',' ','D','a','t','a'};
    
    // Encrypt data in-place
    cipher.encrypt(data.data(), data.size());
    
    // Data is now encrypted
    std::cout << "Encrypted data size: " << data.size() << " bytes" << std::endl;
    
    // Decrypt the data (using the same cipher instance)
    cipher.decrypt(data.data(), data.size());
    
    // Print the decrypted data
    std::cout << "Decrypted data: ";
    for (auto byte : data) {
        std::cout << byte;
    }
    std::cout << std::endl;
    
    return 0;
}
```
### Advanced Key Management
```
#include <mz/crypt/blow_crypt.h>

// Create two ciphers that share the Feistel network (for efficiency)
std::shared_ptr<mz::crypt::Feistel> sharedFeistel = std::make_shared<mz::crypt::Feistel>();
mz::crypt::BlowFish encryptCipher(sharedFeistel);
mz::crypt::BlowFish decryptCipher(sharedFeistel);

// Create separate keys for encryption and decryption
mz::crypt::BlowPass password{};
mz::crypt::BlowSalt salt{};
password.fillWith("SecurePassword123");
salt.fillRandom();

// Initialize encryption cipher
encryptCipher.bcrypt(password, salt, 64);

// Create a copy for decryption
decryptCipher.UniqueKeys = encryptCipher.UniqueKeys;

// Use the ciphers separately for encryption and decryption operations
uint32_t data = 0x12345678;
encryptCipher.encrypt(data);  // data is now encrypted
decryptCipher.decrypt(data);  // data is now decrypted back to original
```
### Working with Different Data Types
```
#include <mz/crypt/blow_crypt.h>
#include <array>

mz::crypt::BlowFish cipher;
// Initialize the cipher with a key...

// Encrypt single values
int value = 42;
cipher.encrypt(value);  // Now encrypted
cipher.decrypt(value);  // Now decrypted

// Encrypt arrays
std::array<uint8_t, 16> buffer = {/* ... */};
cipher.encrypt(buffer);  // Now encrypted
cipher.decrypt(buffer);  // Now decrypted

// Encrypt any binary data
struct CustomData {
    uint32_t id;
    float values[4];
    char name[32];
};

CustomData userData = {/* ... */};
cipher.encrypt(userData);  // Now encrypted
cipher.decrypt(userData);  // Now decrypted
```
## Components
### BlowFish
The main encryption class that provides the modified Blowfish algorithm:
```
mz::crypt::BlowFish cipher;

// Initialize with bcrypt
cipher.bcrypt(password, salt, iterationCount);

// Encrypt/decrypt data
cipher.encrypt(data, size);
cipher.decrypt(data, size);

// Encrypt/decrypt basic types
cipher.encrypt(value);
cipher.decrypt(value);

// Working with spans
std::span<uint8_t> dataSpan = /* ... */;
cipher.encrypt(dataSpan);
cipher.decrypt(dataSpan);
```
### Feistel
Implements the core Feistel network function used in the Blowfish algorithm:
```
// Create a shared Feistel network
std::shared_ptr<mz::crypt::Feistel> feistel = std::make_shared<mz::crypt::Feistel>();

// Create multiple ciphers that share the same S-boxes
mz::crypt::BlowFish cipher1(feistel);
mz::crypt::BlowFish cipher2(feistel);

// Apply the Feistel function directly (advanced usage)
uint32_t transformed = feistel->apply<32>(inputValue);
```
### BlowKey
Manages the key schedule for the Blowfish algorithm:
```
mz::crypt::BlowKey key;

// Apply salt to derive a key
mz::crypt::BlowSalt salt{};
salt.fillRandom();
key.xorWith(salt);

// Create modified keys
mz::crypt::BlowKey invertedKey = key.createInverted();
```
### BlowStream
Handles byte stream processing for encryption/decryption:
```
// Create a stream around some data
std::vector<uint8_t> data(64);
mz::crypt::BlowStream stream(data.data(), data.size());

// Process the stream in chunks
while (stream.hasPair32()) {
    auto pair = stream.peekNextPair32();
    // Process pair...
    stream.updateNextPair32(processedPair);
}
```
## Security Features
•	Secure Key Derivation - Uses a bcrypt-inspired key derivation process
•	Multiple Key Schedule Iterations - Configurable number of iterations for enhanced security
•	Endianness Handling - Proper handling of endianness for consistent cross-platform encryption
•	Variable-size Blocks - Can efficiently process data of any size, not just 64-bit blocks
•	Memory Security - Careful management of sensitive data in memory
## Performance Considerations
•	Shared Feistel Networks - Multiple cipher instances can share S-boxes for memory efficiency
•	Optimized Bit Operations - Uses bit shifts and optimized operations for performance
•	Minimal Memory Allocation - In-place encryption/decryption to avoid unnecessary copying
•	Stream Processing - Efficient handling of data streams of any size
## Platform Support
•	Windows (MSVC, MinGW)
•	macOS (Clang)
•	Linux (GCC, Clang)
•	Any platform with a compliant C++14/C++20 compiler
## License
This library is distributed under the MIT License. See the LICENSE file for details.
## Credits
Developed by Meysam Zare (c) 2021-2025








