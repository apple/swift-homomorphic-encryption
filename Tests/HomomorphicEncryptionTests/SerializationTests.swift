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

import _TestUtilities
@testable import HomomorphicEncryption
import Testing

@Suite
struct SerializationTests {
    @Test(arguments: CiphertextSerializationConfig.allCases)
    func ciphertextSerialization(config: CiphertextSerializationConfig) throws {
        let indices: [Int]? = if config.indices {
            [1, 2, 3]
        } else {
            nil
        }
        if indices != nil, config.polyFormat == .eval {
            return
        }

        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            let plaintext: Scheme.CoeffPlaintext = try context.encode(values: values, format: .coefficient)
            let secretKey = try context.generateSecretKey()
            var ciphertext = try plaintext.encrypt(using: secretKey)

            func checkDeserialization<Format: PolyFormat>(
                serialized: SerializedCiphertext<Scheme.Scalar>,
                _: Format.Type) throws
            {
                let shouldBeSeeded = Scheme.self != NoOpScheme.self && !config.modSwitchDownToSingle
                switch (serialized, shouldBeSeeded) {
                case (.full, true):
                    Issue.record("Must be full serialization")
                case (.seeded, false):
                    Issue.record("Must be seeded serialization")
                default:
                    break
                }

                let deserialized: Ciphertext<Scheme, Format> = try Ciphertext(
                    deserialize: serialized,
                    context: context,
                    moduliCount: ciphertext.moduli.count)
                let decrypted = try deserialized.decrypt(using: secretKey)
                if let indices {
                    let decoded: [Scheme.Scalar] = try decrypted.decode(format: .coefficient)
                    for index in indices {
                        #expect(decoded[index] == values[index])
                    }
                } else {
                    #expect(decrypted == plaintext)
                }
            }

            if config.modSwitchDownToSingle {
                try ciphertext.modSwitchDownToSingle()
            }
            switch config.polyFormat {
            case .coeff:
                let coeffCiphertext = try ciphertext.convertToCoeffFormat()
                let serialized = if let indices {
                    try coeffCiphertext.serialize(indices: indices, forDecryption: config.forDecryption)
                } else {
                    coeffCiphertext.serialize(forDecryption: config.forDecryption)
                }
                try checkDeserialization(serialized: serialized, Coeff.self)

            case .eval:
                let evalCiphertext = try ciphertext.convertToEvalFormat()
                let serialized = if let indices {
                    try evalCiphertext.serialize(indices: indices, forDecryption: config.forDecryption)
                } else {
                    evalCiphertext.serialize(forDecryption: config.forDecryption)
                }
                try checkDeserialization(serialized: serialized, Eval.self)
            }
        }

        // TODO: NoOpScheme is broken: ciphertext.polyContext != context.ciphertextContext
        // try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// Seeded serialization transmits only `polys[0]`, so an operation that rewrites the last
    /// polynomial without clearing the seed would silently replace it with the seed's expansion.
    @Test
    func seedClearedAfterRewritingLastPoly() throws {
        func checkRoundTrip<Scheme: HeScheme, Format: PolyFormat>(
            _ ciphertext: Ciphertext<Scheme, Format>,
            using secretKey: SecretKey<Scheme>) throws
        {
            let serialized = ciphertext.serialize()
            switch serialized {
            case .seeded:
                Issue.record("Must be full serialization")
                return
            case .full:
                break
            }
            let deserialized: Ciphertext<Scheme, Format> = try Ciphertext(
                deserialize: serialized,
                context: ciphertext.context,
                moduliCount: ciphertext.moduli.count)
            #expect(try deserialized.decrypt(using: secretKey) == ciphertext.decrypt(using: secretKey))
        }

        func expectSeeded(_ ciphertext: Ciphertext<some HeScheme, some PolyFormat>) {
            // Confirms the operation under test starts from a ciphertext that serializes as seeded,
            // so that a later `.full` assertion cannot pass vacuously.
            #expect(ciphertext.seed.count == NistAes128Ctr.SeedCount)
            #expect(ciphertext.polyCount == 2)
            switch ciphertext.serialize() {
            case .seeded:
                break
            case .full:
                Issue.record("Must be seeded serialization")
            }
        }

        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            let plaintext: Scheme.CoeffPlaintext = try context.encode(values: values, format: .coefficient)
            let secretKey = try context.generateSecretKey()

            var coeffCiphertext = try plaintext.encrypt(using: secretKey).convertToCoeffFormat()
            expectSeeded(coeffCiphertext)
            try Scheme.multiplyInversePowerOfX(&coeffCiphertext, power: 1)
            try checkRoundTrip(coeffCiphertext, using: secretKey)

            let ciphertexts = try (0..<2).map { _ in
                try plaintext.encrypt(using: secretKey).convertToEvalFormat()
            }
            ciphertexts.forEach(expectSeeded)
            let evalPlaintexts: [Scheme.EvalPlaintext?] = try (0..<2).map { _ in
                try context.encode(values: values, format: .coefficient)
            }
            let innerProduct = try Scheme.innerProduct(ciphertexts: ciphertexts, plaintexts: evalPlaintexts)
            try checkRoundTrip(innerProduct, using: secretKey)
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// The guard that backs the seeded-serialization precondition must reject a stale seed.
    @Test
    func seedGeneratesLastPoly() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            let plaintext: Scheme.CoeffPlaintext = try context.encode(values: values, format: .coefficient)
            let secretKey = try context.generateSecretKey()
            var ciphertext = try plaintext.encrypt(using: secretKey).convertToCoeffFormat()
            let seed = ciphertext.seed
            #expect(ciphertext.seedGeneratesLastPoly(seed: seed))

            // The polynomial the seed no longer generates, mutated the way a missed `clearSeed()`
            // would leave it.
            try ciphertext.polys[1].multiplyInversePowerOfX(1)
            #expect(!ciphertext.seedGeneratesLastPoly(seed: seed))
            #expect(!ciphertext.seedGeneratesLastPoly(seed: []))
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// The seeded form transmits no correction factor, so a ciphertext carrying one must serialize
    /// in full.
    @Test
    func seedUnusedWithCorrectionFactor() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            let plaintext: Scheme.CoeffPlaintext = try context.encode(values: values, format: .coefficient)
            let secretKey = try context.generateSecretKey()
            let ciphertext = try plaintext.encrypt(using: secretKey).convertToCoeffFormat()

            let corrected = Ciphertext<Scheme, Coeff>(
                context: context,
                polys: ciphertext.polys,
                correctionFactor: 2,
                seed: ciphertext.seed)
            switch corrected.serialize() {
            case .full:
                break
            case .seeded:
                Issue.record("Must be full serialization")
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeRejectsInvalidSeedByteCount() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            let plaintext: Scheme.CoeffPlaintext = try context.encode(values: values, format: .coefficient)
            let secretKey = try context.generateSecretKey()
            let ciphertext = try plaintext.encrypt(using: secretKey).convertToCoeffFormat()

            switch ciphertext.serialize() {
            case .full:
                Issue.record("Must be seeded serialization")
            case let .seeded(poly0: poly0, seed: seed):
                let seedCount = NistAes128Ctr.SeedCount
                #expect(seed.count == seedCount)
                // A seed is what the last polynomial is reconstructed from, so on the wire every
                // wrong-length seed, including an empty one, is invalid.
                for badSeed in [Array(seed.dropLast()), seed + [0], []] {
                    #expect(throws: HeError.invalidSeedByteCount(got: badSeed.count, expected: seedCount)) {
                        _ = try Ciphertext<Scheme, Coeff>(
                            deserialize: .seeded(poly0: poly0, seed: badSeed),
                            context: context)
                    }
                }
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func plaintextSerialization() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type, format: EncodeFormat) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            do { // CoeffPlaintext
                let plaintext: Scheme.CoeffPlaintext = try context.encode(values: values, format: format)
                let serialized = plaintext.serialize()
                let deserialized: Scheme.CoeffPlaintext = try Plaintext(deserialize: serialized, context: context)
                #expect(deserialized == plaintext)
            }
            do { // EvalPlaintext
                let plaintext: Scheme.EvalPlaintext = try context.encode(values: values, format: format)
                let serialized = plaintext.serialize()
                let deserialized: Scheme.EvalPlaintext = try Plaintext(deserialize: serialized, context: context)
                #expect(deserialized == plaintext)
            }
        }

        for format in EncodeFormat.allCases {
            // TODO: NoOpScheme is broken again: NoOpScheme.EvalPlaintext.polyContext != context.ciphertextContext
            // try runTest(NoOpScheme.self, format: format)
            try runTest(Bfv<UInt32>.self, format: format)
            try runTest(Bfv<UInt64>.self, format: format)
        }
    }

    @Test
    func evalPlaintextSerializationWithVariableModuliCount() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type, format: EncodeFormat) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let values = TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
            for moduliCount in 1...context.ciphertextContext.moduli.count {
                let plaintext: Scheme.EvalPlaintext = try context.encode(values: values,
                                                                         format: format,
                                                                         moduliCount: moduliCount)
                let serialized = plaintext.serialize()
                let deserialized: Scheme.EvalPlaintext = try Plaintext(
                    deserialize: serialized,
                    context: context,
                    moduliCount: moduliCount)
                #expect(deserialized == plaintext)
            }
        }

        for format in EncodeFormat.allCases {
            // TODO: NoOpScheme is broken again: NoOpScheme.EvalPlaintext.polyContext != context.ciphertextContext
            // try runTest(NoOpScheme.self, format: format)
            try runTest(Bfv<UInt32>.self, format: format)
            try runTest(Bfv<UInt64>.self, format: format)
        }
    }

    @Test
    func secretKey() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let serialized = secretKey.serialize()
            let deserialized = try SecretKey(deserialize: serialized, context: context)
            #expect(deserialized == secretKey)
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func serializedSecretKeyEquality() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let serialized = try context.generateSecretKey().serialize()
            // Equal to a distinct value holding the same bytes, not just to itself.
            #expect(serialized == SerializedSecretKey(polys: serialized.polys))

            // Mismatches must be detected wherever they occur, since the comparison does not exit early.
            for index in try [#require(serialized.polys.indices.first), #require(serialized.polys.indices.last)] {
                var polys = serialized.polys
                polys[index] ^= 1
                #expect(serialized != SerializedSecretKey(polys: polys))
            }

            // A byte count mismatch is not equal, and does not read out of bounds.
            #expect(serialized != SerializedSecretKey(polys: Array(serialized.polys.dropLast())))
            #expect(serialized != SerializedSecretKey(polys: serialized.polys + [0]))
            #expect(serialized != SerializedSecretKey(polys: []))
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func galoisKey() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKeyConfig = EvaluationKeyConfig(galoisElements: [3, 5, 7])
            let evaluationKey = try context.generateEvaluationKey(config: evaluationKeyConfig, using: secretKey)
            let galoisKey = try #require(evaluationKey.galoisKey)
            let serialized = galoisKey.serialize()
            let deserialized = try GaloisKey(deserialize: serialized, context: context)
            #expect(deserialized == galoisKey)
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func relinearizationKey() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKeyConfig = EvaluationKeyConfig(hasRelinearizationKey: true)
            let evaluationKey = try context.generateEvaluationKey(config: evaluationKeyConfig, using: secretKey)
            let relinearizationKey = try #require(evaluationKey.relinearizationKey)
            let serialized = relinearizationKey.serialize()
            let deserialized = try RelinearizationKey(deserialize: serialized, context: context)
            #expect(deserialized == relinearizationKey)
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func evaluationKey() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKeyConfig = EvaluationKeyConfig(
                galoisElements: [3, 5, 7],
                hasRelinearizationKey: true)
            let evaluationKey = try context.generateEvaluationKey(config: evaluationKeyConfig, using: secretKey)
            let serialized = evaluationKey.serialize()
            let deserialized = try EvaluationKey(deserialize: serialized, context: context)
            #expect(deserialized == evaluationKey)

            func checkSeededCiphertext(_ ciphertexts: [SerializedCiphertext<Scheme.Scalar>]) {
                for ciphertext in ciphertexts {
                    if case .full = ciphertext {
                        Issue.record("Must be seeded serialization inside serialized evaluation key")
                    }
                }
            }

            let galoisKey = try #require(serialized.galoisKey)
            for keySwitchKey in galoisKey.galoisKey.values {
                checkSeededCiphertext(keySwitchKey)
            }
            let relinearizationKey = try #require(serialized.relinearizationKey)
            checkSeededCiphertext(relinearizationKey.relinKey)
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// Seeds of ciphertexts serialized in full do not exist, so only seeded ciphertexts can collide.
    @Test
    func validateUniqueSeeds() throws {
        func runTest<Scalar: ScalarType>(_: Scalar.Type) throws {
            typealias Ciphertext = SerializedCiphertext<Scalar>
            func seeded(_ seed: [UInt8]) -> Ciphertext {
                .seeded(poly0: [], seed: seed)
            }
            let full = Ciphertext.full(polys: [], skipLSBs: [], correctionFactor: 1)
            let firstSeed = [UInt8](repeating: 0, count: NistAes128Ctr.SeedCount)
            // Differs from `firstSeed` only in the last bit of the last byte.
            var secondSeed = firstSeed
            secondSeed[secondSeed.count - 1] ^= 1

            let accepted: [[Ciphertext]] = [
                [],
                [seeded(firstSeed)],
                [full, full],
                [seeded(firstSeed), seeded(secondSeed)],
                [seeded(firstSeed), full, seeded(secondSeed)],
            ]
            for ciphertexts in accepted {
                #expect(throws: Never.self) { try ciphertexts.validateUniqueSeeds() }
            }

            let rejected: [[Ciphertext]] = [
                [seeded(firstSeed), seeded(firstSeed)],
                [seeded(firstSeed), seeded(secondSeed), seeded(firstSeed)],
                [seeded(firstSeed), full, seeded(firstSeed)],
            ]
            for ciphertexts in rejected {
                #expect(throws: HeError.duplicateSeed(seed: firstSeed)) { try ciphertexts.validateUniqueSeeds() }
            }
        }

        try runTest(UInt32.self)
        try runTest(UInt64.self)
    }

    /// Equal seeds expand to the same pseudorandom polynomial, which lets anyone holding the key recover the secret
    /// key, so a serialized key with a repeated seed must be rejected while deserializing.
    @Test
    func evaluationKeyThrowsOnDuplicateSeed() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            typealias Ciphertext = SerializedCiphertext<Scheme.Scalar>
            // The two smallest Galois elements other than the identity, so they are valid for every test degree.
            let firstGaloisElement = 3
            let secondGaloisElement = 5
            // A key-switching key has one ciphertext per ciphertext modulus, so a seed can only repeat if it has two.
            let minimumCiphertextCount = 2
            let firstIndex = 0
            let secondIndex = 1
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKey = try context.generateEvaluationKey(
                config: EvaluationKeyConfig(
                    galoisElements: [firstGaloisElement, secondGaloisElement],
                    hasRelinearizationKey: true),
                using: secretKey)
            let serialized = evaluationKey.serialize()
            let relinearizationKey = try #require(serialized.relinearizationKey)
            let firstGaloisKey = try #require(serialized.galoisKey?.galoisKey[firstGaloisElement])
            let secondGaloisKey = try #require(serialized.galoisKey?.galoisKey[secondGaloisElement])
            try #require(relinearizationKey.relinKey.count >= minimumCiphertextCount)
            try #require(firstGaloisKey.count >= minimumCiphertextCount)
            try #require(secondGaloisKey.count >= minimumCiphertextCount)

            func seededParts(_ ciphertext: Ciphertext) throws -> (poly0: [UInt8], seed: [UInt8]) {
                guard case let .seeded(poly0: poly0, seed: seed) = ciphertext else {
                    throw HeError.invalidFormat("Must be seeded serialization")
                }
                return (poly0, seed)
            }
            func replacingSeed(of ciphertext: Ciphertext, with seed: [UInt8]) throws -> Ciphertext {
                try .seeded(poly0: seededParts(ciphertext).poly0, seed: seed)
            }
            func serializedEvaluationKey(
                galoisKeys: [Int: [Ciphertext]],
                relinearizationKey: [Ciphertext]) -> SerializedEvaluationKey<Scheme.Scalar>
            {
                SerializedEvaluationKey(
                    galoisKey: SerializedGaloisKey(galoisKey: galoisKeys),
                    relinearizationKey: SerializedRelinearizationKey(relinKey: relinearizationKey))
            }

            let honest = serializedEvaluationKey(
                galoisKeys: [firstGaloisElement: firstGaloisKey, secondGaloisElement: secondGaloisKey],
                relinearizationKey: relinearizationKey.relinKey)
            #expect(throws: Never.self) { try EvaluationKey<Scheme>(deserialize: honest, context: context) }

            // Within the relinearization key.
            var relinKey = relinearizationKey.relinKey
            let relinSeed = try seededParts(relinKey[firstIndex]).seed
            relinKey[secondIndex] = try replacingSeed(of: relinKey[secondIndex], with: relinSeed)
            let duplicateInRelinearizationKey = serializedEvaluationKey(
                galoisKeys: [firstGaloisElement: firstGaloisKey, secondGaloisElement: secondGaloisKey],
                relinearizationKey: relinKey)
            #expect(throws: HeError.duplicateSeed(seed: relinSeed)) {
                try EvaluationKey<Scheme>(deserialize: duplicateInRelinearizationKey, context: context)
            }

            // Within the key-switching key of a single Galois element.
            var galoisKey = firstGaloisKey
            let galoisSeed = try seededParts(galoisKey[firstIndex]).seed
            galoisKey[secondIndex] = try replacingSeed(of: galoisKey[secondIndex], with: galoisSeed)
            let duplicateInGaloisElement = serializedEvaluationKey(
                galoisKeys: [firstGaloisElement: galoisKey, secondGaloisElement: secondGaloisKey],
                relinearizationKey: relinearizationKey.relinKey)
            #expect(throws: HeError.duplicateSeed(seed: galoisSeed)) {
                try EvaluationKey<Scheme>(deserialize: duplicateInGaloisElement, context: context)
            }

            // Across the key-switching keys of two Galois elements.
            var otherGaloisKey = secondGaloisKey
            otherGaloisKey[firstIndex] = try replacingSeed(of: otherGaloisKey[firstIndex], with: galoisSeed)
            let duplicateAcrossGaloisElements = serializedEvaluationKey(
                galoisKeys: [firstGaloisElement: firstGaloisKey, secondGaloisElement: otherGaloisKey],
                relinearizationKey: relinearizationKey.relinKey)
            #expect(throws: HeError.duplicateSeed(seed: galoisSeed)) {
                try EvaluationKey<Scheme>(deserialize: duplicateAcrossGaloisElements, context: context)
            }

            // Across the Galois and relinearization keys.
            var crossKeyRelinKey = relinearizationKey.relinKey
            crossKeyRelinKey[firstIndex] = try replacingSeed(of: crossKeyRelinKey[firstIndex], with: galoisSeed)
            let duplicateAcrossKeys = serializedEvaluationKey(
                galoisKeys: [firstGaloisElement: firstGaloisKey, secondGaloisElement: secondGaloisKey],
                relinearizationKey: crossKeyRelinKey)
            #expect(throws: HeError.duplicateSeed(seed: galoisSeed)) {
                try EvaluationKey<Scheme>(deserialize: duplicateAcrossKeys, context: context)
            }

            // A seed differing in a single bit is not a duplicate.
            var nearDuplicateSeed = galoisSeed
            nearDuplicateSeed[nearDuplicateSeed.count - 1] ^= 1
            otherGaloisKey[firstIndex] = try replacingSeed(of: otherGaloisKey[firstIndex], with: nearDuplicateSeed)
            let nearDuplicate = serializedEvaluationKey(
                galoisKeys: [firstGaloisElement: firstGaloisKey, secondGaloisElement: otherGaloisKey],
                relinearizationKey: relinearizationKey.relinKey)
            #expect(throws: Never.self) { try EvaluationKey<Scheme>(deserialize: nearDuplicate, context: context) }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// The ``EvaluationKey`` initializer rejects a seed repeated anywhere across the Galois and relinearization keys;
    /// key generation and deserialization both go through it.
    @Test
    func evaluationKeyInitThrowsOnDuplicateSeed() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            typealias Ciphertext = HomomorphicEncryption.Ciphertext<Scheme, Eval>
            // The two smallest Galois elements other than the identity, so they are valid for every test degree.
            let firstGaloisElement = 3
            let secondGaloisElement = 5
            // A key-switching key has one ciphertext per ciphertext modulus, so a seed can only repeat if it has two.
            let minimumCiphertextCount = 2
            let firstIndex = 0
            let secondIndex = 1
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let generated = try context.generateEvaluationKey(
                config: EvaluationKeyConfig(
                    galoisElements: [firstGaloisElement, secondGaloisElement],
                    hasRelinearizationKey: true),
                using: secretKey)
            let firstGaloisKey = try #require(generated.galoisKey?.keys[firstGaloisElement]).ciphers
            let secondGaloisKey = try #require(generated.galoisKey?.keys[secondGaloisElement]).ciphers
            let relinearizationKey = try #require(generated.relinearizationKey).keySwitchKey.ciphers
            try #require(firstGaloisKey.count >= minimumCiphertextCount)
            try #require(secondGaloisKey.count >= minimumCiphertextCount)
            try #require(relinearizationKey.count >= minimumCiphertextCount)
            let galoisSeed = firstGaloisKey[firstIndex].seed
            try #require(!galoisSeed.isEmpty)

            func evaluationKey(
                galoisKeys first: [Ciphertext],
                _ second: [Ciphertext],
                relinearizationKey relinearization: [Ciphertext]) throws -> EvaluationKey<Scheme>
            {
                try EvaluationKey(
                    galoisKey: GaloisKey(keys: [
                        firstGaloisElement: KeySwitchKey(context: context, ciphers: first),
                        secondGaloisElement: KeySwitchKey(context: context, ciphers: second),
                    ]),
                    relinearizationKey: RelinearizationKey(
                        keySwitchKey: KeySwitchKey(context: context, ciphers: relinearization)))
            }

            #expect(throws: Never.self) {
                try evaluationKey(galoisKeys: firstGaloisKey, secondGaloisKey, relinearizationKey: relinearizationKey)
            }

            // Within the relinearization key.
            var relinKey = relinearizationKey
            let relinSeed = relinKey[firstIndex].seed
            relinKey[secondIndex].seed = relinSeed
            #expect(throws: HeError.duplicateSeed(seed: relinSeed)) {
                try evaluationKey(
                    galoisKeys: firstGaloisKey, secondGaloisKey,
                    relinearizationKey: relinKey)
            }

            // Within the key-switching key of a single Galois element.
            var galoisKey = firstGaloisKey
            galoisKey[secondIndex].seed = galoisSeed
            #expect(throws: HeError.duplicateSeed(seed: galoisSeed)) {
                try evaluationKey(
                    galoisKeys: galoisKey, secondGaloisKey,
                    relinearizationKey: relinearizationKey)
            }

            // Across the key-switching keys of two Galois elements.
            var otherGaloisKey = secondGaloisKey
            otherGaloisKey[firstIndex].seed = galoisSeed
            #expect(throws: HeError.duplicateSeed(seed: galoisSeed)) {
                try evaluationKey(
                    galoisKeys: firstGaloisKey, otherGaloisKey,
                    relinearizationKey: relinearizationKey)
            }

            // Across the Galois and relinearization keys.
            var crossKeyRelinKey = relinearizationKey
            crossKeyRelinKey[firstIndex].seed = galoisSeed
            #expect(throws: HeError.duplicateSeed(seed: galoisSeed)) {
                try evaluationKey(
                    galoisKeys: firstGaloisKey, secondGaloisKey,
                    relinearizationKey: crossKeyRelinKey)
            }

            // Ciphertexts without a seed are skipped, so two of them are not a duplicate.
            var unseededGaloisKey = firstGaloisKey
            var otherUnseededGaloisKey = secondGaloisKey
            unseededGaloisKey[firstIndex].seed = []
            otherUnseededGaloisKey[firstIndex].seed = []
            #expect(throws: Never.self) {
                try evaluationKey(
                    galoisKeys: unseededGaloisKey, otherUnseededGaloisKey,
                    relinearizationKey: relinearizationKey)
            }

            // A seed differing in a single bit is not a duplicate.
            var nearDuplicateSeed = galoisSeed
            nearDuplicateSeed[nearDuplicateSeed.count - 1] ^= 1
            otherGaloisKey[firstIndex].seed = nearDuplicateSeed
            #expect(throws: Never.self) {
                try evaluationKey(
                    galoisKeys: firstGaloisKey, otherGaloisKey,
                    relinearizationKey: relinearizationKey)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeCiphertextThrowsOnPolyCountSkipLSBsMismatch() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            // The serialized buffer declares three polynomials, but only two `skipLSBs` entries are present.
            let serialized = SerializedCiphertext<Scheme.Scalar>.full(
                polys: [0x03, 0x00],
                skipLSBs: [64, 64],
                correctionFactor: 1)
            #expect(throws: HeError.serializedPolyCountMismatch(actual: 3, expected: 2)) {
                try Ciphertext<Scheme, Coeff>(deserialize: serialized, context: context)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeCiphertextThrowsOnOutOfRangeSkipLSBs() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let polyContext = context.ciphertextContext
            let skipLSBs = Scheme.Scalar.bitWidth
            let serialized = SerializedCiphertext<Scheme.Scalar>.full(
                polys: [0x02, 0x00],
                skipLSBs: [skipLSBs, skipLSBs],
                correctionFactor: 1)
            #expect(throws: HeError.invalidCoefficientPacking(
                bitsPerCoeff: polyContext.moduli[0].ceilLog2,
                skipLSBs: skipLSBs))
            {
                try Ciphertext<Scheme, Coeff>(deserialize: serialized, context: context)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeCiphertextThrowsOnTruncatedBuffer() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let polyContext = try context.secretKeyContext.getContext(
                moduliCount: context.ciphertextContext.moduli.count)
            let serialized = SerializedCiphertext<Scheme.Scalar>.full(
                polys: [0x02, 0x00],
                skipLSBs: [0, 0],
                correctionFactor: 1)
            let expected = Serialize.serializePolysBufferSize(polyCount: 2, context: polyContext)
            #expect(throws: HeError.serializedBufferSizeMismatch(
                polyContext: polyContext,
                actual: 2,
                expected: expected))
            {
                try Ciphertext<Scheme, Coeff>(deserialize: serialized, context: context)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeSecretKeyThrowsOnWrongPolyCount() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let polyContext = context.secretKeyContext
            do { // no polynomials
                let serialized = SerializedSecretKey(polys: [0x00, 0x00])
                #expect(throws: HeError.serializedPolyCountMismatch(actual: 0, expected: 1)) {
                    try SecretKey<Scheme>(deserialize: serialized, context: context)
                }
            }
            do { // two polynomials
                let polyCount = 2
                var polys = [UInt8](
                    repeating: 0,
                    count: Serialize.serializePolysBufferSize(polyCount: polyCount, context: polyContext))
                let zeroPolys = [PolyRq<Scheme.Scalar, Eval>](
                    repeating: .zero(context: polyContext),
                    count: polyCount)
                try Serialize.serializePolys(zeroPolys, to: &polys, context: polyContext)
                #expect(throws: HeError.serializedPolyCountMismatch(actual: polyCount, expected: 1)) {
                    try SecretKey<Scheme>(deserialize: SerializedSecretKey(polys: polys), context: context)
                }
            }
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeSecretKeyThrowsOnTrailingBytes() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let polys = secretKey.serialize().polys + [0]
            #expect(throws: HeError.serializedBufferSizeMismatch(
                polyContext: context.secretKeyContext,
                actual: polys.count,
                expected: polys.count - 1))
            {
                try SecretKey<Scheme>(deserialize: SerializedSecretKey(polys: polys), context: context)
            }
        }

        try runTest(NoOpScheme.self)
        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeRelinearizationKeyThrowsOnWrongCiphertextCount() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKeyConfig = EvaluationKeyConfig(hasRelinearizationKey: true)
            let evaluationKey = try context.generateEvaluationKey(config: evaluationKeyConfig, using: secretKey)
            let relinearizationKey = try #require(evaluationKey.relinearizationKey)
            let serialized = relinearizationKey.serialize()
            let expectedCount = context.ciphertextContext.moduli.count
            #expect(serialized.relinKey.count == expectedCount)

            let truncated = SerializedRelinearizationKey(relinKey: Array(serialized.relinKey.dropLast()))
            #expect(throws: HeError.incompatibleCiphertextCount(expectedCount - 1, expected: expectedCount)) {
                try RelinearizationKey<Scheme>(deserialize: truncated, context: context)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    @Test
    func deserializeRelinearizationKeyThrowsOnWrongPolyCount() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let polyContext = context.secretKeyContext
            let polyCount = Scheme.freshCiphertextPolyCount + 1
            var polys = [UInt8](
                repeating: 0,
                count: Serialize.serializePolysBufferSize(polyCount: polyCount, context: polyContext))
            let zeroPolys = [PolyRq<Scheme.Scalar, Eval>](
                repeating: .zero(context: polyContext),
                count: polyCount)
            try Serialize.serializePolys(zeroPolys, to: &polys, context: polyContext)
            let ciphertext = SerializedCiphertext<Scheme.Scalar>.full(
                polys: polys,
                skipLSBs: Array(repeating: 0, count: polyCount),
                correctionFactor: 1)
            let serialized = SerializedRelinearizationKey(
                relinKey: Array(repeating: ciphertext, count: context.ciphertextContext.moduli.count))

            #expect(throws: HeError.serializedPolyCountMismatch(
                actual: polyCount,
                expected: Scheme.freshCiphertextPolyCount))
            {
                try RelinearizationKey<Scheme>(deserialize: serialized, context: context)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// A serialized key may come from an untrusted request, so an empty key-switching key must be rejected
    /// while deserializing rather than trapping later inside key switching.
    @Test
    func deserializeEvaluationKeyThrowsOnEmptyKeySwitchKey() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKey = try context.generateEvaluationKey(
                config: EvaluationKeyConfig(galoisElements: [3], hasRelinearizationKey: true),
                using: secretKey)
            let serialized = evaluationKey.serialize()
            let expectedCount = context.ciphertextContext.moduli.count

            let emptyGaloisKey = SerializedEvaluationKey(
                galoisKey: SerializedGaloisKey(galoisKey: [3: []]),
                relinearizationKey: serialized.relinearizationKey)
            #expect(throws: HeError.incompatibleCiphertextCount(0, expected: expectedCount)) {
                try EvaluationKey(deserialize: emptyGaloisKey, context: context)
            }

            let emptyRelinearizationKey = SerializedEvaluationKey(
                galoisKey: serialized.galoisKey,
                relinearizationKey: SerializedRelinearizationKey(relinKey: []))
            #expect(throws: HeError.incompatibleCiphertextCount(0, expected: expectedCount)) {
                try EvaluationKey(deserialize: emptyRelinearizationKey, context: context)
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }

    /// A serialized evaluation key may arrive from an untrusted request, so Galois elements that
    /// `applyGalois` would trap on must be rejected while deserializing.
    @Test
    func evaluationKeyThrowsOnInvalidGaloisElement() throws {
        func runTest<Scheme: HeScheme>(_: Scheme.Type) throws {
            let context: Context<Scheme> = try TestUtils.getTestContext()
            let secretKey = try context.generateSecretKey()
            let evaluationKey = try context.generateEvaluationKey(
                config: EvaluationKeyConfig(galoisElements: [3]),
                using: secretKey)
            let serialized = evaluationKey.serialize()
            let keySwitchKey = try #require(serialized.galoisKey?.galoisKey[3])
            // Negative, zero, too small, not odd, and out of range for the context degree, respectively.
            for invalidElement in [-3, 0, 1, 4, 2 * context.degree + 1] {
                let tampered = SerializedEvaluationKey(
                    galoisKey: SerializedGaloisKey(galoisKey: [invalidElement: keySwitchKey]),
                    relinearizationKey: serialized.relinearizationKey)
                #expect(throws: HeError.invalidGaloisElement(invalidElement)) {
                    try EvaluationKey(deserialize: tampered, context: context)
                }
            }
        }

        try runTest(Bfv<UInt32>.self)
        try runTest(Bfv<UInt64>.self)
    }
}

enum PolyFormatEnum: CaseIterable {
    case coeff
    case eval
}

struct CiphertextSerializationConfig: CaseIterable {
    static var allCases: [Self] {
        [false, true].flatMap { modSwitchDownToSingle in
            [false, true].flatMap { forDecryption in
                [false, true].flatMap { indices in
                    PolyFormatEnum.allCases.map { polyFormat in
                        CiphertextSerializationConfig(
                            modSwitchDownToSingle: modSwitchDownToSingle,
                            forDecryption: forDecryption,
                            indices: indices,
                            polyFormat: polyFormat)
                    }
                }
            }
        }
    }

    let modSwitchDownToSingle: Bool
    let forDecryption: Bool
    let indices: Bool
    let polyFormat: PolyFormatEnum
}
