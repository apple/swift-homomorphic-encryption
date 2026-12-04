// Copyright 2024-2026 Apple Inc. and the Swift Homomorphic Encryption project authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import _CryptoExtras
import Crypto
import Foundation

/// Random number generator.
///
/// Implements the NIST `CTR_DRBG` using AES without derivation function.
/// Description is in NIST SP 800-90A:
/// <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf>.
/// - Warning: This type expands a public seed; do not use it to sample secret key or
/// error material, which must come from the system CSPRNG instead.
///
/// The type is `~Copyable` because its entire working state (`Key`, `V`, `reseedCounter`) is
/// stored inline and `CTR_DRBG` output is a pure function of that state. A value copy would
/// fork the keystream, and both halves would then emit identical bytes forever. Making the
/// type non-copyable turns that fork into a compile-time error instead of a silent replay.
/// Reproducing a stream deliberately is still possible — and is relied upon for seeded
/// ciphertext serialization — but only by re-seeding a new instance with the same entropy.
@usableFromInline
package struct NistCtrDrbg: ~Copyable {
    @usableFromInline static let ReseedInterval: Int64 = 1 << 48

    @usableFromInline static let MaxByteCountPerRequest: Int = 1 << 16

    /// Size of AES block.
    @usableFromInline static let BlockCount: Int = 16

    /// Size of AES key.
    @usableFromInline static let KeyCount: Int = 16

    /// Size of the seed.
    @usableFromInline static let SeedCount: Int = KeyCount + BlockCount

    @usableFromInline var key: SymmetricKey

    /// This is called `V` in the NIST specification.
    @usableFromInline var nonce: UInt128

    @usableFromInline var reseedCounter: Int64

    @usableFromInline var nonceBytes: [UInt8] {
        // Because of a mismatch between pre-increment & post-increment we always implicitly add one to the nonce before
        // we call `AES._CTR.encrypt()`
        (nonce &+ 1).bigEndianBytes
    }

    @inlinable
    init() throws {
        try self.init(entropy: [UInt8](randomByteCount: Self.SeedCount))
    }

    /// Initializes the DRBG from the given entropy input.
    ///
    /// A wrong length is reported as an error rather than trapping, because the entropy input can
    /// arrive from an untrusted peer as a serialized seed.
    /// - Parameter entropy: Entropy input; must have `SeedCount` bytes.
    /// - Throws: ``HeError/invalidSeedByteCount(got:expected:)`` if `entropy` has the wrong byte count.
    @inlinable
    init(entropy: [UInt8]) throws {
        // `self` is initialized before the `guard`, because a noncopyable type must be
        // consistently initialized or uninitialized on every path leaving the initializer.
        self.key = SymmetricKey(data: [UInt8](repeating: 0, count: Self.KeyCount))
        self.nonce = 0
        self.reseedCounter = 1
        guard entropy.count == Self.SeedCount else {
            throw HeError.invalidSeedByteCount(got: entropy.count, expected: Self.SeedCount)
        }
        try ctrDrbgUpdate(providedData: entropy)
    }

    @inlinable
    mutating func ctrDrbgUpdate(providedData: [UInt8]) throws {
        precondition(providedData.count == Self.SeedCount)

        var xor = try AES._CTR.encrypt(providedData, using: key, nonce: .init(nonceBytes:
            nonceBytes))
        // `xor` holds the next Key || V; erase it once the new key/nonce are derived.
        defer { xor.zeroize() }
        key = SymmetricKey(data: xor.prefix(Self.KeyCount))
        nonce = .init(bigEndianBytes: xor.suffix(Self.BlockCount))
    }

    mutating func ctrDrbgGenerate(count: Int) throws -> [UInt8] {
        let requestedByteCount = count
        precondition(reseedCounter <= Self.ReseedInterval)
        precondition(requestedByteCount <= Self.MaxByteCountPerRequest)

        let zeroes = [UInt8](repeating: 0, count: requestedByteCount)
        var output = try AES._CTR.encrypt(zeroes, using: key, nonce: .init(nonceBytes: nonceBytes))
        // `output` is the generated keystream; erase it after it is copied into the result.
        defer { output.zeroize() }
        nonce &+= UInt128(requestedByteCount.dividingCeil(Self.BlockCount, variableTime: true))

        let additionalInput = [UInt8](repeating: 0, count: Self.SeedCount)
        try ctrDrbgUpdate(providedData: additionalInput)

        reseedCounter &+= 1
        return Array(output)
    }
}

extension NistCtrDrbg: NoncopyableRandomNumberGenerator {
    /// Fills a buffer with random values.
    /// - Parameter bufferPointer: Buffer to fill.
    @usableFromInline
    package mutating func fill(_ bufferPointer: UnsafeMutableRawBufferPointer) {
        do {
            let data = try ctrDrbgGenerate(count: bufferPointer.count)
            data.withUnsafeBytes { dataPointer in
                bufferPointer.copyMemory(from: dataPointer)
            }
        } catch {
            preconditionFailure("NistCtrDrbg failed: \(error)")
        }
    }
}

extension [UInt8] {
    @inlinable
    init(randomByteCount: Int) {
        self = .init(repeating: 0, count: randomByteCount)
        var rng = SystemRandomNumberGenerator()
        rng.fill(&self)
    }
}
