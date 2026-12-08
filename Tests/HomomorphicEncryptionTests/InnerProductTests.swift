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
import Testing

struct InnerProductTests {
    /// Random ciphertexts and plaintexts over the test context, every third plaintext `nil`.
    private static func operands<Scalar: ScalarType>(
        _: Scalar.Type,
        context: Context<Bfv<Scalar>>,
        ciphertextCount: Int,
        plaintextCount: Int,
        polyCount: Int = Bfv<Scalar>.freshCiphertextPolyCount)
        -> ([Ciphertext<Bfv<Scalar>, Eval>], [Plaintext<Bfv<Scalar>, Eval>?])
    {
        let ciphertexts = (0..<ciphertextCount).map { _ in
            Ciphertext<Bfv<Scalar>, Eval>(
                context: context,
                polys: (0..<polyCount).map { _ in PolyRq.random(context: context.ciphertextContext) },
                correctionFactor: 1)
        }
        let plaintexts: [Plaintext<Bfv<Scalar>, Eval>?] = (0..<plaintextCount).map { index in
            index % 3 == 2 ? nil : Plaintext(context: context, poly: PolyRq.random(context: context.ciphertextContext))
        }
        return (ciphertexts, plaintexts)
    }

    /// `sum_i ciphertexts[i] * plaintexts[i]`, product by product.
    private static func summedProducts<Scalar: ScalarType>(
        _ ciphertexts: [Ciphertext<Bfv<Scalar>, Eval>],
        _ plaintexts: ArraySlice<Plaintext<Bfv<Scalar>, Eval>?>) throws -> [[Scalar]]
    {
        var sum: Ciphertext<Bfv<Scalar>, Eval>?
        for (ciphertext, plaintext) in zip(ciphertexts, plaintexts) {
            guard let plaintext else { continue }
            let product = try ciphertext * plaintext
            if let current = sum {
                sum = try current + product
            } else {
                sum = product
            }
        }
        return try #require(sum).polys.map(\.data.data)
    }

    private static func checkInnerProductMatchesProducts<Scalar: ScalarType>(_: Scalar.Type) throws {
        let context: Context<Bfv<Scalar>> = try TestUtils.getTestContext()
        let maxProductCount = context.ciphertextContext.maxLazyProductAccumulationCount()
        // Partial passes, whole groups, and enough terms to reach the lazy-reduction bound.
        for count in [1, 3, 4, 5, 8, 9, 17, min(maxProductCount + 3, 300)] {
            let (ciphertexts, plaintexts) = operands(
                Scalar.self, context: context, ciphertextCount: count, plaintextCount: count)
            let product = try Bfv<Scalar>.innerProduct(ciphertexts: ciphertexts, plaintexts: plaintexts)
            #expect(try product.polys.map(\.data.data) == summedProducts(ciphertexts, plaintexts[...]),
                    "count \(count), \(Scalar.self)")
            #expect(product.seed.isEmpty)
        }
    }

    private static func checkInnerProductsMatchColumns<Scalar: ScalarType>(_: Scalar.Type) throws {
        let context: Context<Bfv<Scalar>> = try TestUtils.getTestContext()
        for (rowCount, columnCount) in [(1, 1), (3, 2), (5, 3), (9, 8), (17, 5)] {
            let (ciphertexts, plaintexts) = operands(
                Scalar.self, context: context, ciphertextCount: rowCount, plaintextCount: rowCount * columnCount)
            let fused = try Bfv<Scalar>.innerProducts(
                ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: columnCount)
            let byDefault = try NoOpReferenceInnerProducts.innerProducts(
                ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: columnCount)
            #expect(fused.count == columnCount)
            for column in 0..<columnCount {
                let columnStart = column * rowCount
                let columnPlaintexts = plaintexts[columnStart..<(columnStart + rowCount)]
                #expect(try fused[column].polys.map(\.data.data) == summedProducts(ciphertexts, columnPlaintexts),
                        "rows \(rowCount), column \(column) of \(columnCount), \(Scalar.self)")
                #expect(fused[column] == byDefault[column])
            }
        }
    }

    /// Ciphertexts and plaintexts whose coefficients are all `q - 1`, so every product is the largest possible and lazy
    /// sums overflow unless they are reduced at the bound.
    private static func maximalOperands<Scalar: ScalarType>(
        context: Context<Bfv<Scalar>>,
        ciphertextCount: Int,
        plaintextCount: Int) -> ([Ciphertext<Bfv<Scalar>, Eval>], [Plaintext<Bfv<Scalar>, Eval>?])
    {
        let polyContext = context.ciphertextContext
        let degree = polyContext.degree
        func maximalPoly() -> PolyRq<Scalar, Eval> {
            PolyRq(
                context: polyContext,
                data: Array2d(
                    data: polyContext.moduli.flatMap { modulus in [Scalar](repeating: modulus - 1, count: degree) },
                    rowCount: polyContext.moduli.count,
                    columnCount: degree))
        }
        let ciphertexts = (0..<ciphertextCount).map { _ in
            Ciphertext<Bfv<Scalar>, Eval>(
                context: context,
                polys: (0..<Bfv<Scalar>.freshCiphertextPolyCount).map { _ in maximalPoly() },
                correctionFactor: 1)
        }
        let plaintexts: [Plaintext<Bfv<Scalar>, Eval>?] = (0..<plaintextCount).map { _ in
            Plaintext(context: context, poly: maximalPoly())
        }
        return (ciphertexts, plaintexts)
    }

    /// A context whose moduli are near the largest supported, so lazy sums reach their reduction bound in ~16 terms.
    private static func largeModuliContext<Scalar: ScalarType>(_: Scalar.Type) throws -> Context<Bfv<Scalar>> {
        let degree = TestUtils.testPolyDegree
        let bitCount = Scalar.bitWidth - 2
        return try Context(encryptionParameters: EncryptionParameters(
            polyDegree: degree,
            plaintextModulus: Scalar(TestUtils.testPlaintextModulus),
            coefficientModuli: Scalar.generatePrimes(
                significantBitCounts: [bitCount, bitCount],
                preferringSmall: false,
                nttDegree: degree),
            errorStdDev: .stdDev32,
            securityLevel: .unchecked))
    }

    /// With near-maximal moduli and maximal coefficients, fused columns and single inner products cross the
    /// lazy-reduction bound several times, including within partial passes, and still match the product-by-product
    /// sums. Without the reduction at the bound, the lazy sums would overflow.
    private static func checkCrossesLazyReductionBound<Scalar: ScalarType>(_: Scalar.Type) throws {
        let context = try largeModuliContext(Scalar.self)
        let maxProductCount = context.ciphertextContext.maxLazyProductAccumulationCount()
        try #require(maxProductCount < 32, "moduli large enough to reach the bound, \(Scalar.self)")
        for (rowCount, columnCount) in [(maxProductCount, 1), (maxProductCount + 1, 2), (2 * maxProductCount + 5, 3)] {
            let (ciphertexts, plaintexts) = maximalOperands(
                context: context, ciphertextCount: rowCount, plaintextCount: rowCount * columnCount)
            let fused = try Bfv<Scalar>.innerProducts(
                ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: columnCount)
            for column in 0..<columnCount {
                let columnStart = column * rowCount
                let columnPlaintexts = plaintexts[columnStart..<(columnStart + rowCount)]
                let expected = try summedProducts(ciphertexts, columnPlaintexts)
                #expect(fused[column].polys.map(\.data.data) == expected,
                        "rows \(rowCount), column \(column) of \(columnCount), \(Scalar.self)")
                let single = try Bfv<Scalar>.innerProduct(ciphertexts: ciphertexts, plaintexts: columnPlaintexts)
                #expect(single.polys.map(\.data.data) == expected)
            }
        }
    }

    @Test
    func innerProductsCrossLazyReductionBound() throws {
        try Self.checkCrossesLazyReductionBound(UInt32.self)
        try Self.checkCrossesLazyReductionBound(UInt64.self)
    }

    /// The async column-wise inner products match the synchronous ones.
    @Test
    func innerProductsAsyncMatchesSync() async throws {
        typealias Scheme = Bfv<UInt64>
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let (ciphertexts, plaintexts) = Self.operands(
            UInt64.self, context: context, ciphertextCount: 5, plaintextCount: 15)
        let sync = try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: 3)
        let async = try await Scheme.innerProductsAsync(
            ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: 3)
        #expect(async == sync)
    }

    /// `addLazyProducts` is unrolled for exactly this many terms.
    @Test
    func lazyProductTermsPerPass() {
        #expect(HomomorphicEncryption.lazyProductTermsPerPass == 4)
    }

    @Test
    func innerProductMatchesProducts() throws {
        try Self.checkInnerProductMatchesProducts(UInt32.self)
        try Self.checkInnerProductMatchesProducts(UInt64.self)
    }

    @Test
    func innerProductsMatchColumns() throws {
        try Self.checkInnerProductsMatchColumns(UInt32.self)
        try Self.checkInnerProductsMatchColumns(UInt64.self)
    }

    /// A plaintext from another context, or over other moduli, is rejected on the lazy paths of both `innerProduct` and
    /// `innerProducts`; one from an equal context that is a different instance takes the full checks and is accepted.
    @Test
    func innerProductsCheckForeignPlaintexts() throws {
        typealias Scheme = Bfv<UInt32>
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let (ciphertexts, plaintexts) = Self.operands(
            UInt32.self, context: context, ciphertextCount: 5, plaintextCount: 5)
        // The fourth plaintext, after the first was validated.
        let foreignIndex = 3
        func expectRejected(_ error: HeError, _ foreignPlaintext: Plaintext<Scheme, Eval>) {
            var foreign = plaintexts
            foreign[foreignIndex] = foreignPlaintext
            #expect(throws: error) { try Scheme.innerProduct(ciphertexts: ciphertexts, plaintexts: foreign) }
            #expect(throws: error) {
                try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: foreign, columnCount: 1)
            }
        }

        let otherContext = try Self.largeModuliContext(UInt32.self)
        expectRejected(
            HeError.unequalContexts(got: context, expected: otherContext),
            Plaintext(context: otherContext, poly: PolyRq.random(context: otherContext.ciphertextContext)))

        // The right context, but a poly over other moduli of the same count.
        let polyContext = context.ciphertextContext
        let otherPolyContext = try PolyContext<UInt32>(degree: context.degree, moduli: UInt32.generatePrimes(
            significantBitCounts: polyContext.moduli.map { _ in UInt32.bitWidth - 2 },
            preferringSmall: false,
            nttDegree: context.degree))
        try #require(otherPolyContext.moduli != polyContext.moduli)
        expectRejected(
            HeError.polyContextMismatch(got: otherPolyContext, expected: polyContext),
            Plaintext(context: context, poly: PolyRq.random(context: otherPolyContext)))

        // An equal context, a different instance.
        let equalContext: Context<Scheme> = try TestUtils.getTestContext()
        try #require(equalContext !== context)
        var equal = plaintexts
        let equalPlaintext = try #require(plaintexts[foreignIndex])
        equal[foreignIndex] = Plaintext(context: equalContext, poly: equalPlaintext.poly)
        #expect(try Scheme.innerProduct(ciphertexts: ciphertexts, plaintexts: equal)
            == Scheme.innerProduct(ciphertexts: ciphertexts, plaintexts: plaintexts))
    }

    /// Ciphertexts of three polys, as a product before relinearization, take the non-lazy path of both `innerProduct`
    /// and `innerProducts`, and still match the product-by-product sums.
    @Test
    func innerProductsFallBackForThreePolyCiphertexts() throws {
        typealias Scheme = Bfv<UInt32>
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let (rowCount, columnCount) = (5, 3)
        let polyCount = Scheme.freshCiphertextPolyCount + 1
        let (ciphertexts, plaintexts) = Self.operands(
            UInt32.self, context: context, ciphertextCount: rowCount, plaintextCount: rowCount * columnCount,
            polyCount: polyCount)
        #expect(!bfvCanSumLazyProducts(ciphertexts: ciphertexts, rows: ciphertexts.indices, reference: ciphertexts[0]))
        let fused = try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: columnCount)
        for column in 0..<columnCount {
            let columnStart = column * rowCount
            let columnPlaintexts = plaintexts[columnStart..<(columnStart + rowCount)]
            let expected = try Self.summedProducts(ciphertexts, columnPlaintexts)
            #expect(fused[column].polys.count == polyCount)
            #expect(fused[column].polys.map(\.data.data) == expected, "column \(column)")
            let single = try Scheme.innerProduct(ciphertexts: ciphertexts, plaintexts: columnPlaintexts)
            #expect(single.polys.map(\.data.data) == expected)
        }
    }

    /// The fused path rejects ciphertexts whose poly counts differ, rather than reading a poly one of them lacks.
    @Test
    func innerProductsRejectMismatchedCiphertexts() throws {
        typealias Scheme = Bfv<UInt32>
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let (operandCiphertexts, plaintexts) = Self.operands(
            UInt32.self, context: context, ciphertextCount: 3, plaintextCount: 6)
        var ciphertexts = operandCiphertexts
        ciphertexts[1].polys.append(PolyRq.random(context: context.ciphertextContext))
        #expect(throws: HeError.incompatibleCiphertexts(
            "All ciphertexts must have the same polynomial count and context"))
        {
            try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: 2)
        }
    }

    /// The protocol's default `innerProducts`, which `NoOpScheme` keeps, computes one inner product per column.
    @Test
    func defaultInnerProductsMatchColumns() throws {
        typealias Scheme = NoOpScheme
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let (rowCount, columnCount) = (4, 3)
        func randomValues() -> [UInt64] {
            TestUtils.getRandomPlaintextData(count: context.degree, in: 0..<context.plaintextModulus)
        }
        let secretKey = try context.generateSecretKey()
        let ciphertexts: [Ciphertext<Scheme, Eval>] = try (0..<rowCount).map { _ in
            let plaintext: Plaintext<Scheme, Coeff> = try context.encode(values: randomValues(), format: .coefficient)
            return try plaintext.encrypt(using: secretKey).convertToEvalFormat()
        }
        let plaintexts: [Plaintext<Scheme, Eval>?] = try (0..<rowCount * columnCount).map { index in
            index % 3 == 2 ? nil : try context.encode(values: randomValues(), format: .coefficient)
        }
        let products = try Scheme.innerProducts(
            ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: columnCount)
        #expect(products.count == columnCount)
        for column in 0..<columnCount {
            let columnStart = column * rowCount
            let expected = try Scheme.innerProduct(
                ciphertexts: ciphertexts, plaintexts: plaintexts[columnStart..<(columnStart + rowCount)])
            #expect(products[column] == expected, "column \(column)")
        }
        #expect(throws: HeError.incompatibleCiphertextAndPlaintext("Column count 0, expected positive")) {
            try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: [], columnCount: 0)
        }
        let expectedError = HeError.incompatibleCiphertextAndPlaintext(
            "\(rowCount * columnCount) plaintexts, expected 2 x \(rowCount)")
        #expect(throws: expectedError) {
            try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: 2)
        }
    }

    /// A column-wise product needs ciphertexts, a positive column count, and exactly one plaintext per row per column.
    @Test
    func innerProductsRejectShapes() throws {
        typealias Scheme = Bfv<UInt32>
        let context: Context<Scheme> = try TestUtils.getTestContext()
        let (ciphertexts, plaintexts) = Self.operands(
            UInt32.self, context: context, ciphertextCount: 3, plaintextCount: 6)
        #expect(throws: HeError.invalidCiphertext("Empty ciphertexts in inner product")) {
            try Scheme.innerProducts(ciphertexts: [], plaintexts: plaintexts, columnCount: 2)
        }
        // Zero columns are rejected even with zero plaintexts, and negative ones before the count check.
        for columnCount in [0, -1] {
            #expect(throws: HeError.incompatibleCiphertextAndPlaintext(
                "Column count \(columnCount), expected positive"))
            {
                try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: [], columnCount: columnCount)
            }
            #expect(throws: HeError.incompatibleCiphertextAndPlaintext(
                "Column count \(columnCount), expected positive"))
            {
                try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: columnCount)
            }
        }
        #expect(throws: HeError.incompatibleCiphertextAndPlaintext("5 plaintexts, expected 2 x 3")) {
            try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts.dropLast(), columnCount: 2)
        }
        #expect(throws: HeError.incompatibleCiphertextAndPlaintext("6 plaintexts, expected \(Int.max) x 3")) {
            try Scheme.innerProducts(ciphertexts: ciphertexts, plaintexts: plaintexts, columnCount: .max)
        }
    }
}

/// One `Bfv.innerProduct` per column, as the protocol's default `innerProducts` computes them, for comparison.
private enum NoOpReferenceInnerProducts {
    static func innerProducts<Scalar: ScalarType>(
        ciphertexts: [Ciphertext<Bfv<Scalar>, Eval>],
        plaintexts: [Plaintext<Bfv<Scalar>, Eval>?],
        columnCount: Int) throws -> [Ciphertext<Bfv<Scalar>, Eval>]
    {
        let rowCount = ciphertexts.count
        return try (0..<columnCount).map { column in
            let columnStart = column * rowCount
            return try Bfv<Scalar>.innerProduct(
                ciphertexts: ciphertexts,
                plaintexts: plaintexts[columnStart..<(columnStart + rowCount)])
        }
    }
}
