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
import _TestUtilities
import ApplicationProtobuf
import Crypto
import Foundation
@testable import HomomorphicEncryption
import HomomorphicEncryptionProtobuf
@testable import PrivateInformationRetrieval
import Testing

@Suite
struct PirConversionTests {
    @Test
    func keywordDatabase() throws {
        let rowCount = 10
        let payloadSize = 5
        let databaseRows = (0..<rowCount).map { index in KeywordValuePair(
            keyword: [UInt8](String(index).utf8),
            value: (0..<payloadSize).map { _ in UInt8.random(in: 0..<UInt8.max) })
        }

        let proto = databaseRows.proto()
        #expect(proto.rows.count == rowCount)
        #expect(proto.rows.map(\.value).allSatisfy { $0.count == payloadSize })
        let native = proto.native()

        #expect(native == databaseRows)
    }

    @Test
    func processedDatabaseWithParameters() throws {
        let rows = (0..<10).map { KeywordValuePair(keyword: Array(String($0).utf8), value: Array(String($0).utf8)) }
        let context: Context<Bfv<UInt32>> = try .init(encryptionParameters: .init(from: .n_4096_logq_27_28_28_logt_13))
        let config = try KeywordPirConfig(
            dimensionCount: 2,
            cuckooTableConfig: .defaultKeywordPir(maxSerializedBucketSize: context.bytesPerPlaintext),
            unevenDimensions: true,
            keyCompression: .noCompression)
        let processedDatabaseWithParameters = try KeywordPirServer<MulPirServer<Bfv<UInt32>>>.process(
            database: rows,
            config: config,
            with: context)

        let processedDatabase = processedDatabaseWithParameters.database

        let pirParameters = try processedDatabaseWithParameters.proto(context: context)
        let loadedProcessedDatabaseWithParameters = try pirParameters.native(database: processedDatabase)
        #expect(loadedProcessedDatabaseWithParameters == processedDatabaseWithParameters)
    }

    @Test(arguments: PirAlgorithm.allCases)
    func pirAlgorithm(_ algorithm: PirAlgorithm) throws {
        #expect(try algorithm.proto().native() == algorithm)
    }

    @Test(arguments: PirKeyCompressionStrategy.allCases)
    func pirKeyCompressionStrategy(_ strategy: PirKeyCompressionStrategy) throws {
        #expect(try strategy.proto().native() == strategy)
    }

    @Test
    func oprfQuery() throws {
        let element =
            "02a36bc90e6db34096346eaf8b7bc40ee1113582155ad3797003ce614c835a874343701d3f2debbd80d97cbe45de6e5f1f"
        let query = try OprfQuery(oprfRepresentation: Data(#require(Array(hexEncoded: element))))
        let roundTrip = try query.proto().native()
        #expect(roundTrip.oprfRepresentation == query.oprfRepresentation)
    }

    @Test
    func oprfResponse() throws {
        let evaluatedElement =
            try Data(
                #require(Array(
                    hexEncoded: """
                        02a7bba589b3e8672aa19e8fd258de2e6aae20101c8d761246de97a6b5ee9cf105febce4327a326\
                        255a3c604f63f600ef6
                        """)))

        let proof =
            try Data(
                #require(Array(
                    hexEncoded: """
                        bfc6cf3859127f5fe25548859856d6b7fa1c7459f0ba5712a806fc091a3000c42d8ba34ff45f32a52\
                        e40533efd2a03bc87f3bf4f9f58028297ccb9ccb18ae7182bcd1ef239df77e3be65ef147f3acf8bc9\
                        cbfc5524b702263414f043e3b7ca2e
                        """)))
        let rawRepresentation = evaluatedElement + proof
        let blindEvaluation = try OprfResponse(rawRepresentation: rawRepresentation)
        #expect(try blindEvaluation.proto().native().rawRepresentation == blindEvaluation.rawRepresentation)
    }

    @Test
    func keywordPirParameter() throws {
        var keywordPirParameter = KeywordPirParameter(hashFunctionCount: 2)
        var roundTrip = keywordPirParameter.proto().native()
        #expect(roundTrip == keywordPirParameter)
        let symmetricPirClientConfig = SymmetricPirClientConfig(serverPublicKey: [],
                                                                configType: .OPRF_P384_AES_GCM_192_NONCE_96_TAG_128)
        keywordPirParameter = KeywordPirParameter(hashFunctionCount: 2,
                                                  symmetricPirClientConfig: symmetricPirClientConfig)
        roundTrip = try keywordPirParameter.proto().nativeWithSymmetricPirClientConfig()
        #expect(roundTrip == keywordPirParameter)
    }

    /// `numPirCalls` arrives from an untrusted request, so a value too large for an `Int` must
    /// throw rather than trap while converting.
    @Test
    func encryptedIndicesRejectsOutOfRangeNumPirCalls() throws {
        let context = try Context<Bfv<UInt32>>(encryptionParameters: .init(from: .n_4096_logq_27_28_28_logt_13))
        var proto = Apple_SwiftHomomorphicEncryption_Pir_V1_EncryptedIndices()
        proto.numPirCalls = UInt64(Int.max) + 1
        #expect(throws: PirError.self) {
            let _: Query<Bfv<UInt32>> = try proto.native(context: context)
        }
    }

    /// Replays a malformed request from protobuf bytes: a `PIRRequest` that omits the query, and an
    /// evaluation key whose only Galois key uses element 0 with a truncated seed. Each must throw
    /// rather than trap on its way to the server.
    @Test
    func malformedRequestFromBytesThrows() throws {
        typealias Scheme = Bfv<UInt32>
        let context: Context<Scheme> = try TestUtils.getTestContext()

        let evaluationKeyBytes = try Apple_SwiftHomomorphicEncryption_V1_SerializedEvaluationKey.with { key in
            key.galoisKey.keySwitchKeys[0] = .with { keySwitchKey in
                keySwitchKey.keySwitchKey.ciphertexts = [.with { ciphertext in
                    ciphertext.seeded = .with { seeded in
                        seeded.poly0 = Data(repeating: 0, count: 28160)
                        seeded.seed = Data(repeating: 0, count: 1)
                    }
                }]
            }
        }.serializedBytes() as [UInt8]
        let evaluationKeyProto = try Apple_SwiftHomomorphicEncryption_V1_SerializedEvaluationKey(
            serializedBytes: evaluationKeyBytes)
        #expect(throws: HeError.invalidGaloisElement(0)) {
            let _: EvaluationKey<Scheme> = try evaluationKeyProto.native(context: context)
        }

        let requestBytes = try Apple_SwiftHomomorphicEncryption_Api_Pir_V1_PIRRequest.with { request in
            request.configurationHash = Data(repeating: 1, count: 32)
        }.serializedBytes() as [UInt8]
        let request = try Apple_SwiftHomomorphicEncryption_Api_Pir_V1_PIRRequest(serializedBytes: requestBytes)
        #expect(!request.hasQuery)
        let query: Query<Scheme> = try request.query.native(context: context)
        #expect(query.ciphertexts.isEmpty)
        #expect(query.indicesCount == 0)

        // Even with a well-formed evaluation key, the empty query must be rejected by the server.
        let config = try IndexPirConfig(entryCount: 100,
                                        entrySizeInBytes: 8,
                                        dimensionCount: 2,
                                        batchSize: 1,
                                        unevenDimensions: false,
                                        keyCompression: .noCompression)
        typealias Server = MulPirServer<Scheme>
        let parameter = Server.generateParameter(config: config, with: context)
        let database = PirTestUtils.randomIndexPirDatabase(entryCount: parameter.entryCount,
                                                           entrySizeInBytes: parameter.entrySizeInBytes)
        let server = try Server(
            parameter: parameter,
            context: context,
            database: Server.process(database: database, with: context, using: parameter))
        let evaluationKey = try MulPirClient<Scheme>(parameter: parameter, context: context)
            .generateEvaluationKey(using: context.generateSecretKey())
        #expect(throws: PirError.self) {
            try server.computeResponse(to: query, using: evaluationKey)
        }
    }
}
