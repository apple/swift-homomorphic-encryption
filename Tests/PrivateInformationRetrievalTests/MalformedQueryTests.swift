// Copyright 2026 Apple Inc. and the Swift Homomorphic Encryption project authors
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
import HomomorphicEncryption
@testable import PrivateInformationRetrieval
import Testing

/// A query reaching the server may be deserialized from an untrusted request, so every malformed
/// shape must surface as a thrown error rather than a trap that takes the hosting process down.
struct MalformedQueryTests {
    typealias Scheme = Bfv<UInt64>
    typealias Server = MulPirServer<Scheme>
    typealias Client = MulPirClient<Scheme>

    struct Fixture {
        let server: Server
        let client: Client
        let context: Context<Scheme>
        let parameter: IndexPirParameter
        let database: [[UInt8]]
        let secretKey: SecretKey<Scheme>
        let evaluationKey: EvaluationKey<Scheme>
    }

    static func makeFixture() throws -> Fixture {
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let config = try IndexPirConfig(entryCount: 100,
                                        entrySizeInBytes: 8,
                                        dimensionCount: 2,
                                        batchSize: 2,
                                        unevenDimensions: false,
                                        keyCompression: .noCompression)
        let parameter = Server.generateParameter(config: config, with: context)
        let database = PirTestUtils.randomIndexPirDatabase(entryCount: parameter.entryCount,
                                                           entrySizeInBytes: parameter.entrySizeInBytes)
        let processed = try Server.process(database: database, with: context, using: parameter)
        let client = Client(parameter: parameter, context: context)
        let secretKey = try context.generateSecretKey()
        return try Fixture(
            server: Server(parameter: parameter, context: context, database: processed),
            client: client,
            context: context,
            parameter: parameter,
            database: database,
            secretKey: secretKey,
            evaluationKey: client.generateEvaluationKey(using: secretKey))
    }

    /// A request that omits the query deserializes to zero ciphertexts and zero indices.
    @Test
    func emptyQueryThrows() throws {
        let fixture = try Self.makeFixture()
        let query = Query<Scheme>(ciphertexts: [], indicesCount: 0)
        #expect(throws: PirError.self) {
            try fixture.server.computeResponse(to: query, using: fixture.evaluationKey)
        }
    }

    /// A query whose index count does not match its ciphertext count must not expand out of bounds.
    @Test
    func queryCiphertextCountMismatchThrows() throws {
        let fixture = try Self.makeFixture()
        let valid = try fixture.client.generateQuery(at: [0], using: fixture.secretKey)
        let tooFew = Query<Scheme>(ciphertexts: [], indicesCount: valid.indicesCount)
        #expect(throws: PirError.self) {
            try fixture.server.computeResponse(to: tooFew, using: fixture.evaluationKey)
        }
        let tooMany = Query<Scheme>(
            ciphertexts: valid.ciphertexts + valid.ciphertexts,
            indicesCount: valid.indicesCount)
        #expect(throws: PirError.self) {
            try fixture.server.computeResponse(to: tooMany, using: fixture.evaluationKey)
        }
    }

    /// A query with more indices than `batchSize` must be rejected, even when its ciphertexts are well
    /// formed: with a single database, each index costs a full pass over it.
    @Test
    func indicesCountAboveBatchSizeThrows() throws {
        let fixture = try Self.makeFixture()
        let batchSize = fixture.parameter.batchSize
        // The client does not check `batchSize`, so this is a well-formed query for one index too many.
        let query = try fixture.client.generateQuery(at: Array(0...batchSize), using: fixture.secretKey)
        #expect(throws: PirError.validationError(
            "Query has \(batchSize + 1) indices, expected at most batchSize \(batchSize)"))
        {
            try fixture.server.computeResponse(to: query, using: fixture.evaluationKey)
        }
    }

    /// An index count large enough to overflow the expanded-query count must be rejected, even under a
    /// `batchSize` too large to catch it.
    @Test
    func indicesCountOverflowThrows() throws {
        let fixture = try Self.makeFixture()
        let parameter = fixture.parameter
        let unboundedParameter = IndexPirParameter(
            entryCount: parameter.entryCount,
            entrySizeInBytes: parameter.entrySizeInBytes,
            dimensions: parameter.dimensions,
            batchSize: Int.max,
            evaluationKeyConfig: parameter.evaluationKeyConfig)
        let server = try Server(
            parameter: unboundedParameter,
            context: fixture.context,
            databases: fixture.server.databases)
        let valid = try fixture.client.generateQuery(at: [0], using: fixture.secretKey)
        let query = Query<Scheme>(ciphertexts: valid.ciphertexts, indicesCount: Int.max)
        #expect(throws: PirError.validationError("""
            Query with \(Int.max) indices expands past the representable ciphertext \
            count for \(parameter.expandedQueryCount) ciphertexts per index
            """))
        {
            try server.computeResponse(to: query, using: fixture.evaluationKey)
        }
    }

    /// An evaluation key missing a key the server uses must be rejected before the query expansion or the
    /// multiplications reach for it.
    @Test
    func evaluationKeyMissingRequiredKeyThrows() throws {
        let fixture = try Self.makeFixture()
        let query = try fixture.client.generateQuery(at: [0], using: fixture.secretKey)
        let expected = fixture.parameter.evaluationKeyConfig
        try #require(!expected.galoisElements.isEmpty && expected.hasRelinearizationKey)
        let missingOneGaloisElement = Array(expected.galoisElements.dropFirst())
        for config in [
            EvaluationKeyConfig(hasRelinearizationKey: true),
            EvaluationKeyConfig(galoisElements: missingOneGaloisElement, hasRelinearizationKey: true),
            EvaluationKeyConfig(galoisElements: expected.galoisElements),
        ] {
            let evaluationKey = try fixture.context.generateEvaluationKey(config: config, using: fixture.secretKey)
            #expect(throws: PirError.validationError(
                "Evaluation key config \(evaluationKey.config) does not contain \(expected)"))
            {
                try fixture.server.computeResponse(to: query, using: evaluationKey)
            }
        }
    }

    /// An evaluation key may hold more keys than the server uses, e.g. the union of several shards' configurations.
    @Test
    func evaluationKeyWithExtraKeySucceeds() throws {
        let fixture = try Self.makeFixture()
        // `2 * degree - 1` swaps the SIMD rows; it exceeds every element the query expansion uses, so the
        // expansion never selects it.
        let extraElement = 2 * fixture.context.degree - 1
        let config = [fixture.parameter.evaluationKeyConfig, EvaluationKeyConfig(galoisElements: [extraElement])]
            .union()
        let evaluationKey = try fixture.context.generateEvaluationKey(config: config, using: fixture.secretKey)
        let queryIndices = [0, 1]
        let query = try fixture.client.generateQuery(at: queryIndices, using: fixture.secretKey)
        let response = try fixture.server.computeResponse(to: query, using: evaluationKey)
        let entries = try fixture.client.decrypt(response: response, at: queryIndices, using: fixture.secretKey)
        #expect(entries == queryIndices.map { fixture.database[$0] })
    }

    /// `expandCiphertexts` is reachable directly, so it must validate its own inputs too.
    @Test
    func expandRejectsInconsistentCiphertextCount() throws {
        let fixture = try Self.makeFixture()
        #expect(throws: PirError.self) {
            try PirUtil<Scheme>.expandCiphertexts(
                [],
                outputCount: 1,
                using: fixture.evaluationKey)
        }
        let expanded = try PirUtil<Scheme>.expandCiphertexts(
            [],
            outputCount: 0,
            using: fixture.evaluationKey)
        #expect(expanded.isEmpty)
    }

    /// An evaluation key carrying a Galois element that cannot reach the expansion's target element
    /// must throw instead of tripping the automorphism's validity precondition.
    @Test
    func expansionRejectsUnusableGaloisElement() throws {
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let secretKey = try context.generateSecretKey()
        // 3 is a valid Galois element, but applying it the number of times derived from it does not
        // land on the target element that `expandCiphertextForOneStep` needs.
        let evaluationKey = try context.generateEvaluationKey(
            config: EvaluationKeyConfig(galoisElements: [3]),
            using: secretKey)
        let plaintext: Plaintext<Scheme, Coeff> = try context.encode(
            values: [Scheme.Scalar](repeating: 0, count: context.degree),
            format: .coefficient)
        let ciphertext = try plaintext.encrypt(using: secretKey)
        #expect(throws: HeError.self) {
            try PirUtil<Scheme>.expandCiphertextForOneStep(
                ciphertext,
                logStep: 1,
                using: evaluationKey)
        }
    }
}
