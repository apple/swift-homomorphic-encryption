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

/// A serialized ``SecretKey``.
///
/// Because this type holds secret material, its `==` is a constant-time comparison. Avoid storing values of this
/// type in hashed collections: hashing is not constant-time, and the collection's storage holds unzeroized copies of
/// the secret bytes and is reallocated on growth.
///
/// - Warning: This type holds the secret key in plaintext, and its bytes are never zeroized. Unlike ``SecretKey``,
/// which wipes its coefficients on `deinit`, the ``polys`` array is an ordinary copy-on-write buffer: every copy of a
/// ``SerializedSecretKey``, and every copy taken of ``polys``, leaves the secret readable in freed heap memory until
/// that memory is reused. Treat values of this type as short-lived, keep as few copies as possible, and prefer
/// ``SecretKey`` for anything held in memory beyond the serialization boundary. Never log a value of this type or
/// include one in an error message: its default reflection-based description prints the raw secret bytes.
public struct SerializedSecretKey: Hashable, Codable, Sendable {
    /// Serialized polynomials in the secret key.
    ///
    /// - Warning: These bytes are the secret key in plaintext. Reading this property is O(1) and shares the
    /// underlying buffer, so each copy extends the lifetime of the secret in memory.
    public let polys: [UInt8]

    /// Initializes a ``SerializedSecretKey`` from serialized polynomials.
    /// - Parameter polys: Serialized secret key polynomials.
    public init(polys: [UInt8]) {
        self.polys = polys
    }
}

extension SerializedSecretKey {
    /// Constant-time equality comparison.
    ///
    /// Compares all bytes using `constantTimeEquals(_:)`, with no data-dependent branching or early
    /// exit, so the running time depends only on the number of serialized bytes and not on the values being compared.
    /// The compiler-synthesized `==` would instead compare ``polys`` with `Array`'s equality, which returns as soon as
    /// it finds a differing byte, leaking the length of the matching prefix of the secret key through timing.
    /// - Parameters:
    ///   - lhs: Serialized secret key to compare.
    ///   - rhs: Serialized secret key to compare.
    /// - Returns: Whether the two serialized secret keys are equal.
    @inlinable
    public static func == (lhs: Self, rhs: Self) -> Bool {
        // The serialization byte count is determined by the encryption parameters, not the secret key, so it is safe
        // for the comparison to branch on it.
        lhs.polys.constantTimeEquals(rhs.polys)
    }
}

extension SecretKey {
    /// Deserializes a secret key.
    /// - Parameters:
    ///   - serialized: Serialized secret key.
    ///   - context: Context to associate with the secret key.
    /// - Throws: ``HeError`` upon failure to deserialize.
    @inlinable
    public convenience init(deserialize serialized: SerializedSecretKey, context: Context<Scheme>) throws {
        let polys: [PolyRq<Scheme.Scalar, Eval>] = try Serialize.deserializePolys(
            from: serialized.polys,
            context: context.secretKeyContext)
        guard polys.count == 1 else {
            throw HeError.serializedPolyCountMismatch(actual: polys.count, expected: 1)
        }
        self.init(poly: polys[0])
    }

    /// Serializes the secret key.
    /// - Returns: The serialized secret key.
    @inlinable
    public func serialize() -> SerializedSecretKey {
        SerializedSecretKey(polys: Serialize.serializePolys(CollectionOfOne(poly), context: polyContext()))
    }
}

extension Sequence<[UInt8]> {
    /// Validates that no two seeds are equal.
    ///
    /// Seeds are public, so comparing them need not be constant time.
    /// - Throws: ``HeError/duplicateSeed(seed:)`` for the first seed that repeats.
    @inlinable
    func validateUniqueSeeds() throws {
        var seenSeeds = Set<[UInt8]>()
        for seed in self where !seenSeeds.insert(seed).inserted {
            throw HeError.duplicateSeed(seed: seed)
        }
    }
}

extension Sequence {
    /// Validates that no two seeded ciphertexts share a seed.
    ///
    /// Each seed expands to the public polynomial of its ciphertext, so two ciphertexts of key-switching keys under
    /// the same secret key with equal seeds share that polynomial, which lets anyone holding the keys recover the
    /// secret key. Ciphertexts serialized in full carry no seed and are skipped.
    /// - Throws: ``HeError/duplicateSeed(seed:)`` if two seeded ciphertexts share a seed.
    @inlinable
    func validateUniqueSeeds<Scalar: ScalarType>() throws where Element == SerializedCiphertext<Scalar> {
        try lazy.compactMap { ciphertext in
            switch ciphertext {
            case let .seeded(poly0: _, seed: seed): seed
            case .full: nil
            }
        }.validateUniqueSeeds()
    }
}

extension KeySwitchKey {
    @inlinable
    init(deserialize serializedCiphertexts: [SerializedCiphertext<Scalar>], context: Context<Scheme>) throws {
        let ciphers: [Ciphertext<Scheme, Eval>] = try serializedCiphertexts.map { serializedCiphertext in
            try Ciphertext(
                deserialize: serializedCiphertext,
                context: context,
                moduliCount: context.secretKeyContext.moduli.count)
        }
        // Key switching indexes one ciphertext per ciphertext modulus, each an encryption of zero, so reject any
        // other shape, including an empty key, here rather than trapping inside key switching. Only `NoOpScheme`,
        // which has no key switching, serializes an empty key.
        if !(ciphers.isEmpty && Scheme.self == NoOpScheme.self) {
            let expectedCount = context.ciphertextContext.moduli.count
            guard ciphers.count == expectedCount else {
                throw HeError.incompatibleCiphertextCount(ciphers.count, expected: expectedCount)
            }
            for cipher in ciphers {
                guard cipher.polys.count == Scheme.freshCiphertextPolyCount else {
                    throw HeError.serializedPolyCountMismatch(
                        actual: cipher.polys.count,
                        expected: Scheme.freshCiphertextPolyCount)
                }
            }
        }
        // Checked after deserializing, so a seed of the wrong byte count is reported as such.
        try serializedCiphertexts.validateUniqueSeeds()
        self.context = context
        self.ciphers = ciphers
    }

    @inlinable
    func serialize() -> [SerializedCiphertext<Scalar>] {
        ciphers.map { $0.serialize() }
    }
}

/// A serialized `GaloisKey`.
public struct SerializedGaloisKey<Scalar: ScalarType>: Hashable, Codable, Sendable {
    /// Maps the galois element to the ciphertexts of the corresponding serialized galois key.
    public let galoisKey: [Int: [SerializedCiphertext<Scalar>]]

    /// Initializes a `GaloisKey`.
    /// - Parameter galoisKey: Map of galois element to the ciphertexts of the corresponding serialized galois key.
    public init(galoisKey: [Int: [SerializedCiphertext<Scalar>]]) {
        self.galoisKey = galoisKey
    }
}

extension GaloisKey {
    @inlinable
    init(deserialize serialized: SerializedGaloisKey<Scalar>, context: Context<Scheme>) throws {
        self.keys = try Dictionary(uniqueKeysWithValues: serialized.galoisKey.map { element, serializedKeySwitchKey in
            // A serialized key may come from an untrusted request, so reject elements that
            // `applyGalois` would otherwise trap on.
            guard element.isValidGaloisElement(for: context.degree) else {
                throw HeError.invalidGaloisElement(element)
            }
            return try (element, KeySwitchKey(deserialize: serializedKeySwitchKey, context: context))
        })
        // Each key-switching key is checked on its own above; this also covers seeds shared across Galois elements.
        try serialized.galoisKey.values.joined().validateUniqueSeeds()
    }

    @inlinable
    func serialize() -> SerializedGaloisKey<Scalar> {
        SerializedGaloisKey(galoisKey: keys.mapValues { $0.serialize() })
    }
}

/// A serialized `RelinearizationKey`.
public struct SerializedRelinearizationKey<Scalar: ScalarType>: Hashable, Codable, Sendable {
    /// Ciphertexts in the relinearization key.
    public let relinKey: [SerializedCiphertext<Scalar>]

    /// Initializes a ``SerializedRelinearizationKey``.
    /// - Parameter relinKey: Serialized `RelinearizationKey`.
    public init(relinKey: [SerializedCiphertext<Scalar>]) {
        self.relinKey = relinKey
    }
}

extension RelinearizationKey {
    @inlinable
    init(deserialize serialized: SerializedRelinearizationKey<Scalar>, context: Context<Scheme>) throws {
        self.keySwitchKey = try KeySwitchKey(deserialize: serialized.relinKey, context: context)
    }

    @inlinable
    func serialize() -> SerializedRelinearizationKey<Scalar> {
        SerializedRelinearizationKey(relinKey: keySwitchKey.serialize())
    }
}

/// Serialized ``EvaluationKey``.
public struct SerializedEvaluationKey<Scalar: ScalarType>: Hashable, Codable, Sendable {
    /// Serialized `GaloisKey`.
    public let galoisKey: SerializedGaloisKey<Scalar>?
    /// Serialied `RelinearizationKey`.
    public let relinearizationKey: SerializedRelinearizationKey<Scalar>?

    /// Initializes a ``SerializedEvaluationKey``.
    /// - Parameters:
    ///   - galoisKey: An optional serialized `GaloisKey`.
    ///   - relinearizationKey: An optional serialized `RelinearizationKey`.
    public init(galoisKey: SerializedGaloisKey<Scalar>?, relinearizationKey: SerializedRelinearizationKey<Scalar>?) {
        self.galoisKey = galoisKey
        self.relinearizationKey = relinearizationKey
    }
}

extension EvaluationKey {
    /// Initializes an ``EvaluationKey`` from a serialized evaluation key.
    /// - Parameters:
    ///   - serialized: Serialized evaluation key.
    ///   - context: Context to associate with the evaluation key.
    /// - Throws: ``HeError`` upon failure to deserialize.
    @inlinable
    public init(deserialize serialized: SerializedEvaluationKey<Scheme.Scalar>, context: Context<Scheme>) throws {
        // Each key is checked on its own while deserializing; the initializer also covers seeds shared between the
        // Galois and relinearization keys, which are encryptions under the same secret key.
        try self.init(
            galoisKey: serialized.galoisKey.map { serialized in
                try GaloisKey(deserialize: serialized, context: context)
            },
            relinearizationKey: serialized.relinearizationKey.map { serialized in
                try RelinearizationKey(deserialize: serialized, context: context)
            })
    }

    /// Serializes the evaluation key.
    /// - Returns: The serialized evaluation key.
    @inlinable
    public func serialize() -> SerializedEvaluationKey<Scheme.Scalar> {
        SerializedEvaluationKey(galoisKey: galoisKey.map { $0.serialize() },
                                relinearizationKey: relinearizationKey.map { $0.serialize() })
    }

    /// Validates that no two ciphertexts in the Galois and relinearization keys share a seed.
    ///
    /// Equal seeds give two ciphertexts the same public polynomial. All the ciphertexts here are encryptions under the
    /// same secret key, so seeds must be unique across the Galois and relinearization keys together, not only within
    /// each key-switching key. Ciphertexts without a seed are skipped.
    /// - Throws: ``HeError/duplicateSeed(seed:)`` if two ciphertexts share a seed.
    @inlinable
    func validateUniqueSeeds() throws {
        let galoisCiphertexts = galoisKey?.keys.values.flatMap(\.ciphers) ?? []
        let relinearizationCiphertexts = relinearizationKey?.keySwitchKey.ciphers ?? []
        let seeds = (galoisCiphertexts + relinearizationCiphertexts).lazy.map(\.seed).filter { !$0.isEmpty }
        try seeds.validateUniqueSeeds()
    }
}
