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
@testable import HomomorphicEncryption
@testable import PrivateInformationRetrieval
import Testing

struct MulPirFusionTests {
    /// Fusing columns in blocks gives the same results as one inner product per column, whatever the block size,
    /// including a partial last block and a block larger than the column count.
    private static func checkBlocksMatchColumns<Scalar: ScalarType>(_: Scalar.Type) throws {
        typealias Scheme = Bfv<Scalar>
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let rowCount = 5
        let columnCount = 7
        let query = (0..<rowCount).map { _ in
            Ciphertext<Scheme, Eval>(
                context: context,
                polys: (0..<Scheme.freshCiphertextPolyCount).map { _ in
                    PolyRq.random(context: context.ciphertextContext)
                },
                correctionFactor: 1)
        }
        // A slice not starting at index 0, as database chunks are; every fourth plaintext is `nil`.
        let database: [Plaintext<Scheme, Eval>?] = (0..<(rowCount * columnCount + 3)).map { index in
            index % 4 == 3 ? nil : Plaintext(context: context, poly: PolyRq.random(context: context.ciphertextContext))
        }
        let dataChunk = database[3...]
        let expected = try (0..<columnCount).map { column in
            let start = dataChunk.startIndex + column * rowCount
            return try Scheme.innerProduct(ciphertexts: query, plaintexts: dataChunk[start..<(start + rowCount)])
                .convertToCanonicalFormat()
        }
        for maxFusedColumnCount in [1, 2, 3, columnCount, columnCount + 3] {
            let fused = try MulPirServer<Scheme>.fusedColumnInnerProducts(
                expandedDim0Query: query,
                dataChunk: dataChunk,
                columnCount: columnCount,
                maxFusedColumnCount: maxFusedColumnCount)
            #expect(fused == expected, "block size \(maxFusedColumnCount), \(Scalar.self)")
        }
        #expect(throws: PirError.validationError("Max fused column count 0, expected positive")) {
            try MulPirServer<Scheme>.fusedColumnInnerProducts(
                expandedDim0Query: query,
                dataChunk: dataChunk,
                columnCount: columnCount,
                maxFusedColumnCount: 0)
        }
    }

    /// The block size gives the fused lazy sums a 512 KiB budget at the PIR degree.
    @Test
    func maxFusedColumnCount() {
        #expect(MulPirServer<Bfv<UInt32>>.maxFusedColumnCount(degree: 4096) == 8)
        #expect(MulPirServer<Bfv<UInt64>>.maxFusedColumnCount(degree: 4096) == 4)
        #expect(MulPirServer<Bfv<UInt64>>.maxFusedColumnCount(degree: 1 << 30) == 1)
    }

    @Test
    func blocksMatchColumns() throws {
        try Self.checkBlocksMatchColumns(UInt32.self)
        try Self.checkBlocksMatchColumns(UInt64.self)
    }
}
