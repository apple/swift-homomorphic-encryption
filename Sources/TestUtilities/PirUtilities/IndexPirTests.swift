// Copyright 2025-2026 Apple Inc. and the Swift Homomorphic Encryption project authors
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

import HomomorphicEncryption
import PrivateInformationRetrieval
import Testing

extension PirTestUtils {
    /// IndexPir tests.
    public enum IndexPirTests {
        @inlinable
        static func indexPirTestForParameter<Server: IndexPirServer, Client: IndexPirClient>(
            server _: Server.Type,
            client _: Client.Type,
            for parameter: IndexPirParameter,
            with context: Context<Server.Scheme>) throws
            where Server.IndexPir == Client.IndexPir
        {
            let database = PirTestUtils.randomIndexPirDatabase(
                entryCount: parameter.entryCount,
                entrySizeInBytes: parameter.entrySizeInBytes)
            let processedDb = try Server.process(database: database, with: context, using: parameter)

            let server = try Server(parameter: parameter, context: context, database: processedDb)
            let client = Client(parameter: parameter, context: context)

            let secretKey = try context.generateSecretKey()
            let evaluationKey = try client.generateEvaluationKey(using: secretKey)

            for _ in 0..<10 {
                var indices = Array(0..<parameter.batchSize)
                indices.shuffle()
                let batchSize = Int.random(in: 1...parameter.batchSize)
                let queryIndices = Array(indices.prefix(batchSize))
                let query = try client.generateQuery(at: queryIndices, using: secretKey)
                let response = try server.computeResponse(to: query, using: evaluationKey)
                if Server.Scheme.self != NoOpScheme.self {
                    #expect(!response.isTransparent())
                }
                let decryptedResponse = try client.decrypt(response: response, at: queryIndices, using: secretKey)
                for index in queryIndices.indices {
                    #expect(decryptedResponse[index] == database[queryIndices[index]])
                }
            }
        }

        @inlinable
        static func indexPirTest<Server: IndexPirServer, Client: IndexPirClient>(server: Server.Type,
                                                                                 client: Client.Type) throws
            where Server.IndexPir == Client.IndexPir
        {
            let configs = try [
                IndexPirConfig(entryCount: 100,
                               entrySizeInBytes: 1,
                               dimensionCount: 2,
                               batchSize: 2,
                               unevenDimensions: false,
                               keyCompression: .noCompression),
                IndexPirConfig(entryCount: 100,
                               entrySizeInBytes: 8,
                               dimensionCount: 2,
                               batchSize: 2,
                               unevenDimensions: false,
                               keyCompression: .noCompression),
                IndexPirConfig(entryCount: 100,
                               entrySizeInBytes: 24,
                               dimensionCount: 2,
                               batchSize: 2,
                               unevenDimensions: true,
                               keyCompression: .noCompression),
                IndexPirConfig(entryCount: 100,
                               entrySizeInBytes: 24,
                               dimensionCount: 1,
                               batchSize: 2,
                               unevenDimensions: true,
                               keyCompression: .noCompression),
                IndexPirConfig(entryCount: 100,
                               entrySizeInBytes: 24,
                               dimensionCount: 1,
                               batchSize: 2,
                               unevenDimensions: true,
                               keyCompression: .hybridCompression),
                IndexPirConfig(entryCount: 100,
                               entrySizeInBytes: 24,
                               dimensionCount: 1,
                               batchSize: 2,
                               unevenDimensions: true,
                               keyCompression: .maxCompression),
            ]

            let context: Context<Server.Scheme> = try TestUtils.getTestContext()
            for config in configs {
                let parameter = Server.generateParameter(config: config, with: context)
                try indexPirTestForParameter(server: server, client: client, for: parameter, with: context)
            }
        }

        /// Testing indexPir.
        @inlinable
        public static func indexPir<Scheme: HeScheme>(scheme _: Scheme.Type) throws {
            try indexPirTest(server: MulPirServer<Scheme>.self, client: MulPirClient<Scheme>.self)
        }
    }
}
