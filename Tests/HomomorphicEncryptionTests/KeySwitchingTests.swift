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
import ModularArithmetic
import Testing

struct KeySwitchingTests {
    /// `sum * 2^-bitWidth mod q` for each modulus of ``montgomeryReductionMatchesReference()`` and the boundaries
    /// around ``checkMontgomery(_:moduli:expected:)``.
    static let montgomeryExpected32: [[UInt32]] = [
        // modulus 131_071
        [0, 4, 4, 12, 131_067],
        // modulus 268_435_399
        [0, 209_862_324, 209_862_324, 92_716_174, 58_573_075],
        // modulus 1_073_741_789
        [0, 851_323_847, 851_323_847, 406_487_963, 222_417_942],
    ]

    static let montgomeryExpected64: [[UInt64]] = [
        // modulus 131_071
        [0, 16, 16, 48, 131_055],
        // modulus 1_073_741_789
        [0, 1_056_813_921, 1_056_813_921, 1_022_958_185, 16_927_868],
        // modulus 1_125_899_906_842_597
        [0, 1_101_188_892_041_493, 1_101_188_892_041_493, 1_051_766_862_439_285, 24_711_014_801_104],
        // modulus 4_611_686_018_427_387_847
        [0, 3_499_217_899_947_096_919, 3_499_217_899_947_096_919, 1_274_281_662_986_515_063, 1_112_468_118_480_290_928],
    ]

    /// Degree of the product checks: small enough to stay fast, with NTT-friendly primes at every bit count used.
    static let productDegree = 64

    /// A 3-modulus UInt32 context at the test degree and its relinearization key, for malformed-input checks.
    private static func relinearizationKeySwitchKey() throws -> (Context<Bfv<UInt32>>, KeySwitchKey<Bfv<UInt32>>) {
        let degree = TestUtils.testPolyDegree
        let context = try Context<Bfv<UInt32>>(encryptionParameters: EncryptionParameters<Bfv<UInt32>>(
            polyDegree: degree, plaintextModulus: UInt32(TestUtils.testPlaintextModulus),
            coefficientModuli: UInt32.generatePrimes(
                significantBitCounts: [28, 28, 29], preferringSmall: false, nttDegree: degree),
            errorStdDev: .stdDev32, securityLevel: .unchecked))
        let evaluationKey = try context.generateEvaluationKey(
            config: EvaluationKeyConfig(galoisElements: [], hasRelinearizationKey: true),
            using: context.generateSecretKey())
        return try (context, #require(evaluationKey.relinearizationKey).keySwitchKey)
    }

    // Checks the product against the sum over digits of each digit's transform times its key row, every digit count.

    private static func checkKeySwitchingProduct<Scalar: ScalarType>(
        _: Scalar.Type,
        degree: Int,
        moduli: [Scalar]) throws
    {
        let context = try Context<Bfv<Scalar>>(encryptionParameters: EncryptionParameters<Bfv<Scalar>>(
            polyDegree: degree, plaintextModulus: Scalar(TestUtils.testPlaintextModulus), coefficientModuli: moduli,
            errorStdDev: .stdDev32,
            securityLevel: .unchecked))
        let secretKey = try context.generateSecretKey()
        let evaluationKey = try context.generateEvaluationKey(
            config: EvaluationKeyConfig(galoisElements: [], hasRelinearizationKey: true), using: secretKey)
        let keySwitchKey = try #require(evaluationKey.relinearizationKey).keySwitchKey
        let topContext = try #require(context.keySwitchingContexts.last)
        var nextTargetContext: PolyContext<Scalar>? = context.ciphertextContext
        while let targetContext = nextTargetContext {
            let digitCount = targetContext.moduli.count
            var target = PolyRq<Scalar, Coeff>.zero(context: targetContext)
            for (rnsIndex, modulus) in targetContext.moduli.enumerated() {
                for column in 0..<degree {
                    let pattern = UInt64(column &+ rnsIndex) &* TestUtils.spreadingMultiplier32
                    target.data[rnsIndex, column] = column == 1 ? modulus - 1 : Scalar(pattern % UInt64(modulus))
                }
            }
            let product = try Bfv<Scalar>.keySwitchingProduct(
                context: context,
                target: target,
                keySwitchingKey: keySwitchKey)
            let keyContext = context.keySwitchingContexts[digitCount - 1]
            for (rnsIndex, modulus) in keyContext.moduli.enumerated() {
                let keyIndex = rnsIndex == digitCount ? topContext.moduli.count - 1 : rnsIndex
                let q = UInt64(modulus)
                let digits: [[Scalar]] = try (0..<digitCount).map { digit in
                    var row = (0..<degree).map { Scalar(UInt64(target.data[digit, $0]) % q) }
                    try row.withUnsafeMutableBufferPointer { buffer in
                        try topContext.forwardNtt(dataPtr: #require(buffer.baseAddress), modulus: modulus)
                    }
                    return row
                }
                for (polyIndex, poly) in product.enumerated() {
                    // 128-bit products, so 62-bit moduli are exact too.
                    let expected = (0..<degree).map { column in
                        (0..<digitCount).reduce(UInt128(0)) { sum, digit in
                            let key = keySwitchKey.ciphers[digit].polys[polyIndex].data[keyIndex, column]
                            return (sum + UInt128(digits[digit][column]) * UInt128(key) % UInt128(q)) % UInt128(q)
                        }
                    }
                    #expect(
                        (0..<degree).map { UInt128(poly.data[rnsIndex, $0]) } == expected,
                        "digits \(digitCount), limb \(rnsIndex), poly \(polyIndex), \(Scalar.self)")
                }
            }
            nextTargetContext = targetContext.next
        }
    }

    private static func checkMontgomery<Scalar: ScalarType>(_: Scalar.Type, moduli: [Scalar], expected: [[Scalar]]) {
        #expect(moduli.count == expected.count)
        for (modulus, expectedRow) in zip(moduli, expected) {
            #expect(MontgomeryLazySumReduction<Scalar>.supports(
                modulus: modulus,
                termCount: keySwitchingDigitsPerPass))
            let reduction = MontgomeryLazySumReduction(modulus: modulus)
            #expect(reduction.modulusInverse &* modulus == 1)
            let qMinusOne = Scalar.DoubleWidth(modulus - 1)
            // Edge sums: 0, 1, (q - 1)^2, three of them (the largest three-digit sum), and q * 2^bitWidth - 1.
            let largest = Scalar.DoubleWidth((high: modulus - 1, low: Scalar.max.magnitude))
            let sums = [0, 1, qMinusOne &* qMinusOne, 3 &* qMinusOne &* qMinusOne, largest]
            for (sum, value) in zip(sums, expectedRow) {
                let reduced = reduction.reduceLazySum(sum)
                #expect(reduced < modulus)
                #expect(reduced == value)
            }
            // The scaling multiplies by 2^bitWidth mod q, which the reduction divides out again.
            let scaling = MontgomeryLazySumReduction<Scalar>.wordScaling(
                modulus: Modulus(modulus: modulus, variableTime: true))
            for value in [Scalar(0), 1, modulus - 1, modulus >> 1] {
                let scaled = scaling.multiplyMod(value)
                #expect(reduction.reduceLazySum(Scalar.DoubleWidth(scaled)) == value)
            }
        }
    }

    #if arch(arm64)
    /// Runs the NEON digit scaling of `input` into `digits`, returning whether it ran.
    private static func scaleOnKernel(
        _ digits: inout [UInt32],
        _ input: [UInt32],
        by scaling: MultiplyConstantModulus<UInt32>) -> Bool
    {
        var digitSpan = digits.mutableSpan
        var digitBytes = digitSpan.mutableBytes
        return scaleDigitsNeon(&digitBytes, from: input.span.bytes, by: scaling)
    }
    #endif

    @Test
    func montgomeryReductionMatchesReference() throws {
        try Self.checkMontgomery(UInt32.self, moduli: UInt32.generatePrimes(
            significantBitCounts: [17, 28, 30], preferringSmall: false), expected: Self.montgomeryExpected32)
        try Self.checkMontgomery(UInt64.self, moduli: UInt64.generatePrimes(
            significantBitCounts: [17, 30, 50, 62], preferringSmall: false), expected: Self.montgomeryExpected64)
    }

    @Test
    func montgomeryRejectsUnsupportedOperands() {
        // Even modulus, no terms, and d * q above 2^bitWidth.
        #expect(!MontgomeryLazySumReduction<UInt32>.supports(modulus: 65536, termCount: 1))
        #expect(!MontgomeryLazySumReduction<UInt32>.supports(modulus: 12289, termCount: 0))
        #expect(!MontgomeryLazySumReduction<UInt32>.supports(modulus: (1 << 30) - 35, termCount: 5))
        #expect(MontgomeryLazySumReduction<UInt32>.supports(modulus: (1 << 30) - 35, termCount: 4))
        #expect(MontgomeryLazySumReduction<UInt32>.supports(modulus: (1 << 30) - 35, termCount: 3))
        // Odd moduli above `Modulus.max`, where the final correction would overflow, even for one term.
        #expect(!MontgomeryLazySumReduction<UInt32>.supports(modulus: UInt32.max - 4, termCount: 1))
        #expect(!MontgomeryLazySumReduction<UInt64>.supports(modulus: UInt64.max - 58, termCount: 1))
        // The largest valid modulus: four products fit, five do not.
        #expect(MontgomeryLazySumReduction<UInt32>.supports(modulus: Modulus<UInt32>.max, termCount: 4))
        #expect(!MontgomeryLazySumReduction<UInt32>.supports(modulus: Modulus<UInt32>.max, termCount: 5))
        #expect(MontgomeryLazySumReduction<UInt64>.supports(modulus: Modulus<UInt64>.max, termCount: 4))
        #expect(!MontgomeryLazySumReduction<UInt64>.supports(modulus: Modulus<UInt64>.max, termCount: 5))
    }

    /// `keySwitchingPass` and the NEON `keySwitchingPassNeon` unroll passes of 1, 2 and 3 digits; a longer pass would
    /// silently drop digits.
    @Test
    func digitsPerPassFitUnrolledPasses() {
        #expect((1...3).contains(keySwitchingDigitsPerPass))
        #if arch(arm64)
        #expect(keySwitchingDigitsPerPass <= keySwitchingKernelMaximumDigitCount)
        #endif
    }

    /// Key switching has no fallback, so every valid coefficient modulus must support its sums.
    @Test
    func montgomerySupportsLargestModulus() {
        #expect(MontgomeryLazySumReduction<UInt32>.supports(
            modulus: EncryptionParameters<Bfv<UInt32>>.maxSingleModulus,
            termCount: keySwitchingDigitsPerPass))
        #expect(MontgomeryLazySumReduction<UInt64>.supports(
            modulus: EncryptionParameters<Bfv<UInt64>>.maxSingleModulus,
            termCount: keySwitchingDigitsPerPass))
    }

    /// The product rejects key-switching keys whose shape does not match the context, naming the mismatch.
    @Test
    func keySwitchingProductRejectsMalformedKeys() throws {
        let degree = TestUtils.testPolyDegree
        let (context, keySwitchKey) = try Self.relinearizationKeySwitchKey()
        let ciphertexts = keySwitchKey.ciphers
        let topContext = try #require(context.keySwitchingContexts.last)
        let target = PolyRq<UInt32, Coeff>.zero(context: context.ciphertextContext)
        let digitCount = context.ciphertextContext.moduli.count
        func product(_ ciphertexts: [Ciphertext<Bfv<UInt32>, Eval>]) throws -> [PolyRq<UInt32, Eval>] {
            try Bfv<UInt32>.keySwitchingProduct(
                context: context,
                target: target,
                keySwitchingKey: KeySwitchKey(context: context, ciphers: ciphertexts))
        }
        #expect(throws: HeError.incompatibleCiphertextCount(digitCount - 1, expected: digitCount)) {
            try product(Array(ciphertexts.prefix(digitCount - 1)))
        }
        var narrow = ciphertexts
        let narrowPoly = PolyRq<UInt32, Eval>.zero(context: context.ciphertextContext)
        narrow[1].polys[0] = narrowPoly
        #expect(throws: HeError.polyContextMismatch(got: narrowPoly.context, expected: topContext)) {
            try product(narrow)
        }
        // Same shape as the top context, other moduli: only the context check rejects it.
        var foreign = ciphertexts
        let foreignContext = try PolyContext(degree: degree, moduli: UInt32.generatePrimes(
            significantBitCounts: [27, 27, 27], preferringSmall: false, nttDegree: degree))
        foreign[1].polys[0] = PolyRq<UInt32, Eval>.zero(context: foreignContext)
        #expect(throws: HeError.polyContextMismatch(got: foreignContext, expected: topContext)) {
            try product(foreign)
        }
        var threePolys = ciphertexts
        threePolys[1].polys.append(PolyRq.zero(context: topContext))
        #expect(throws: HeError.invalidCiphertext("Key-switching key with 3 polys, expected 2")) {
            try product(threePolys)
        }
        // Over the top context, one row short: a shape mismatch, not a context mismatch.
        var short = ciphertexts
        let rowCount = topContext.moduli.count
        short[1].polys[0].data = Array2d(
            data: [UInt32](repeating: 0, count: (rowCount - 1) * degree), rowCount: rowCount - 1, columnCount: degree)
        #expect(throws: HeError.invalidCiphertext(
            "Key-switching key poly of \(rowCount - 1) x \(degree), expected \(rowCount) x \(degree)"))
        {
            try product(short)
        }
    }

    /// A target over other moduli of the right count, or whose data does not have its context's shape, throws.
    @Test
    func productRejectsMalformedTargets() throws {
        let degree = TestUtils.testPolyDegree
        let (context, keySwitchKey) = try Self.relinearizationKeySwitchKey()
        let digitCount = context.ciphertextContext.moduli.count
        // Same moduli count as the ciphertexts, other moduli.
        let foreignContext = try PolyContext(degree: degree, moduli: UInt32.generatePrimes(
            significantBitCounts: Array(repeating: 27, count: digitCount), preferringSmall: false, nttDegree: degree))
        let foreign = PolyRq<UInt32, Coeff>.zero(context: foreignContext)
        #expect(throws: HeError.invalidPolyContext(foreignContext)) {
            try Bfv<UInt32>.computeKeySwitchingUpdate(
                context: context, target: foreign, keySwitchingKey: keySwitchKey)
        }
        var fewRows = PolyRq<UInt32, Coeff>.zero(context: context.ciphertextContext)
        fewRows.data = Array2d(data: [UInt32](repeating: 0, count: degree), rowCount: 1, columnCount: degree)
        #expect(throws: HeError.polyContextMismatch("Target has 1 rows, expected \(digitCount)")) {
            try Bfv<UInt32>.computeKeySwitchingUpdate(
                context: context, target: fewRows, keySwitchingKey: keySwitchKey)
        }
        var narrow = PolyRq<UInt32, Coeff>.zero(context: context.ciphertextContext)
        narrow.data = Array2d(
            data: [UInt32](repeating: 0, count: digitCount * degree / 2), rowCount: digitCount, columnCount: degree / 2)
        #expect(throws: HeError.invalidDegree(degree / 2)) {
            try Bfv<UInt32>.computeKeySwitchingUpdate(
                context: context, target: narrow, keySwitchingKey: keySwitchKey)
        }
    }

    /// A target with more moduli than the context's ciphertexts, a key without ciphertexts: both throw instead of
    /// indexing past the key-switching contexts.
    @Test
    func rejectsTargetOutsideContextChain() throws {
        let degree = TestUtils.testPolyDegree
        func context(moduliCount: Int) throws -> Context<Bfv<UInt32>> {
            try Context<Bfv<UInt32>>(encryptionParameters: EncryptionParameters<Bfv<UInt32>>(
                polyDegree: degree, plaintextModulus: UInt32(TestUtils.testPlaintextModulus),
                coefficientModuli: UInt32.generatePrimes(
                    significantBitCounts: Array(repeating: 28, count: moduliCount), preferringSmall: false,
                    nttDegree: degree),
                errorStdDev: .stdDev32, securityLevel: .unchecked))
        }
        let small = try context(moduliCount: 3)
        let large = try context(moduliCount: 5)
        let evaluationKey = try small.generateEvaluationKey(
            config: EvaluationKeyConfig(galoisElements: [], hasRelinearizationKey: true),
            using: small.generateSecretKey())
        let keySwitchKey = try #require(evaluationKey.relinearizationKey).keySwitchKey
        let tooLarge = PolyRq<UInt32, Coeff>.zero(context: large.ciphertextContext)
        #expect(throws: HeError.invalidPolyContext(large.ciphertextContext)) {
            try Bfv<UInt32>.computeKeySwitchingUpdate(
                context: small, target: tooLarge, keySwitchingKey: keySwitchKey)
        }
        #expect(throws: HeError.invalidPolyContext(large.ciphertextContext)) {
            try Bfv<UInt32>.keySwitchingProduct(context: small, target: tooLarge, keySwitchingKey: keySwitchKey)
        }
        let target = PolyRq<UInt32, Coeff>.zero(context: small.ciphertextContext)
        let emptyKey = KeySwitchKey(context: small, ciphers: [])
        #expect(throws: HeError.incompatibleCiphertextCount(0, expected: target.moduli.count)) {
            try Bfv<UInt32>.computeKeySwitchingUpdate(
                context: small, target: target, keySwitchingKey: emptyKey)
        }
    }

    /// A key with 3-poly ciphertexts, which only a hand-built key can have (not deserialized), throws instead of being
    /// switched.
    @Test
    func keySwitchingUpdateRejectsThreePolyKey() throws {
        let (context, keySwitchKey) = try Self.relinearizationKeySwitchKey()
        let topContext = try #require(context.keySwitchingContexts.last)
        let threePolys = keySwitchKey.ciphers.map { ciphertext in
            var ciphertext = ciphertext
            ciphertext.polys.append(PolyRq.zero(context: topContext))
            return ciphertext
        }
        let key = KeySwitchKey(context: context, ciphers: threePolys)
        #expect(throws: HeError.invalidCiphertext("Key-switching key with 3 polys, expected 2")) {
            try Bfv<UInt32>.computeKeySwitchingUpdate(
                context: context,
                target: PolyRq<UInt32, Coeff>.zero(context: context.ciphertextContext),
                keySwitchingKey: key)
        }
    }

    #if arch(arm64)
    /// The NEON digit scaling matches the Swift path's `multiplyMod`, in `[0, q)`: the transforms after it take only
    /// canonical inputs. Digits of other moduli reach it, so inputs go up to the kernel's bound, `2^31 - 1`.
    @Test
    func kernelScalesDigits() throws {
        let count = Self.productDegree
        // One generator across all moduli, so each modulus draws fresh values. Fixed so failures reproduce; the value
        // is arbitrary.
        let seed: UInt64 = 4
        var rng = SeededTestRng(seed: seed)
        for modulus in try UInt32.generatePrimes(
            significantBitCounts: [17, 28, 30], preferringSmall: false, nttDegree: count)
        {
            let scaling = MontgomeryLazySumReduction.wordScaling(modulus: Modulus(modulus: modulus, variableTime: true))
            let largestInput = UInt32(Int32.max)
            let boundaries: [UInt32] = [0, modulus - 1, modulus, largestInput]
            let input = (0..<count).map { index -> UInt32 in
                let pseudoRandom = UInt32.random(in: 0...largestInput, using: &rng)
                // The boundaries first, then pseudo-random inputs up to the largest.
                return boundaries.dropFirst(index).first ?? pseudoRandom
            }
            var digits = [UInt32](repeating: 0, count: count)
            #expect(Self.scaleOnKernel(&digits, input, by: scaling))
            #expect(digits == input.map { scaling.multiplyMod($0) }, "modulus \(modulus)")
        }
    }

    /// The NEON key-switching kernels refuse operands that do not fit them before writing anything: the digit scaling
    /// returns `false`, and the inner product throws, naming the operand.
    @Test
    func kernelRejectsShapes() throws {
        let lanes = keySwitchingKernelLaneCount
        let (context, keySwitchKey) = try Self.relinearizationKeySwitchKey()
        let topContext = try #require(context.keySwitchingContexts.last)
        let modulus = topContext.moduli[0]
        // Never applied: every case is refused first.
        let scaling = MultiplyConstantModulus(multiplicand: 0, modulus: modulus, factor: 0)
        // Any values: the kernels must leave them.
        let sentinel: UInt32 = 7
        // An input count other than the digits', and a count that is not a lane multiple.
        for (digitCount, inputCount) in [(lanes, 2 * lanes), (lanes - 1, lanes - 1)] {
            var digits = [UInt32](repeating: sentinel, count: digitCount)
            let input = [UInt32](repeating: 0, count: inputCount)
            #expect(!Self.scaleOnKernel(&digits, input, by: scaling))
            #expect(digits == [UInt32](repeating: sentinel, count: digitCount))
        }

        let keys = keySwitchKey.ciphers
        try #require(keys.count >= 2)
        let degree = context.degree
        let keyPolyCount = topContext.moduli.count * degree
        let reduction = MontgomeryLazySumReduction(modulus: modulus)
        func expectRejected(
            _ message: String,
            digitCount: Int,
            keyCount: Int,
            keyOffset: Int = 0,
            outputCounts: (Int, Int)? = nil,
            outputOffset: Int = 0,
            keys rejectedKeys: ArraySlice<Ciphertext<Bfv<UInt32>, Eval>>? = nil)
        {
            var output0 = [UInt32](repeating: sentinel, count: outputCounts?.0 ?? degree)
            var output1 = [UInt32](repeating: sentinel, count: outputCounts?.1 ?? degree)
            let (original0, original1) = (output0, output1)
            #expect(throws: HeError.unsupportedHeOperation(description: message)) {
                try Bfv<UInt32>.keySwitchingInnerProductOnKernel(
                    digits: [UInt32](repeating: 0, count: digitCount),
                    keys: rejectedKeys ?? keys.prefix(keyCount),
                    keyOffset: keyOffset,
                    reduction: reduction,
                    output0: &output0,
                    output1: &output1,
                    outputOffset: outputOffset)
            }
            #expect(output0 == original0)
            #expect(output1 == original1)
        }
        expectRejected("key-switching kernel needs keys", digitCount: degree, keyCount: 0)
        expectRejected(
            "key-switching kernel: \(2 * degree + 1) digit coefficients for 2 keys",
            digitCount: 2 * degree + 1,
            keyCount: 2)
        expectRejected(
            "key-switching kernel rejects degree \(lanes + 1)", digitCount: lanes + 1, keyCount: 1)
        expectRejected(
            "negative key-switching kernel key offset -1", digitCount: degree, keyCount: 1, keyOffset: -1)
        expectRejected(
            "negative key-switching kernel output offset -1", digitCount: degree, keyCount: 1, outputOffset: -1)
        expectRejected(
            "key-switching kernel output0 holds \(degree - lanes), needs \(degree)",
            digitCount: degree,
            keyCount: 1,
            outputCounts: (degree - lanes, degree))
        expectRejected(
            "key-switching kernel output1 holds \(degree - lanes), needs \(degree)",
            digitCount: degree,
            keyCount: 1,
            outputCounts: (degree, degree - lanes))
        // A key offset whose row would end one coefficient past each key poly.
        let pastLastRow = keyPolyCount - degree + 1
        expectRejected(
            "key-switching kernel key poly shorter than \(keyPolyCount + 1)",
            digitCount: degree,
            keyCount: 1,
            keyOffset: pastLastRow)
        // A key with one poly: the passes read both.
        var onePolyKey = keys[keys.startIndex]
        onePolyKey.polys.removeLast()
        expectRejected(
            "key-switching kernel key without 2 polys",
            digitCount: degree,
            keyCount: 1,
            keys: [onePolyKey][...])
    }

    /// A key-switching pass throws, before writing either sum, on spans that do not match its shape.
    @Test
    func kernelPassRejectsShapes() {
        let lanes = keySwitchingKernelLaneCount
        let reduction = MontgomeryLazySumReduction<UInt32>(modulus: 268_435_361)
        let sentinel: UInt32 = 7
        func expectRejected(
            _ reason: String,
            degree: Int,
            digitCount: Int,
            sumsCount: Int,
            digitsCount: Int,
            keyCount: Int? = nil)
        {
            var sums0 = [UInt32](repeating: sentinel, count: sumsCount)
            var sums1 = sums0
            let digits = [UInt32](repeating: 0, count: digitsCount)
            let key = [UInt32](repeating: 0, count: keyCount ?? degree)
            let shape = KeySwitchingPassShape(
                degree: degree, digitCount: digitCount, accumulates: false, reduction: reduction)
            #expect(throws: HeError.unsupportedHeOperation(description: "key-switching pass: \(reason)")) {
                try sums0.withUnsafeMutableBytes { buffer0 in
                    try sums1.withUnsafeMutableBytes { buffer1 in
                        var bytes0 = buffer0.mutableBytes
                        var bytes1 = buffer1.mutableBytes
                        let row = (poly0: key.span.bytes, poly1: key.span.bytes)
                        try keySwitchingPassNeon(
                            &bytes0, &bytes1, digits: digits.span.bytes, keys: row, row, row, shape: shape)
                    }
                }
            }
            #expect(sums0 == [UInt32](repeating: sentinel, count: sumsCount))
            #expect(sums1 == sums0)
        }
        expectRejected("degree \(lanes + 1) not a positive multiple of \(lanes)",
                       degree: lanes + 1, digitCount: 1, sumsCount: lanes + 1, digitsCount: lanes + 1)
        expectRejected("digit count 0 out of range", degree: lanes, digitCount: 0, sumsCount: lanes, digitsCount: 0)
        expectRejected("sums not one row", degree: lanes, digitCount: 1, sumsCount: 2 * lanes, digitsCount: lanes)
        expectRejected("digits not one row each", degree: lanes, digitCount: 2, sumsCount: lanes, digitsCount: lanes)
        expectRejected("key rows not one row each",
                       degree: lanes, digitCount: 1, sumsCount: lanes, digitsCount: lanes, keyCount: 2 * lanes)
    }

    #endif

    /// Both kernel entry points throw, before they reinterpret or write anything, on what they cannot run: UInt64 on
    /// arm64, and every type on other architectures.
    @Test
    func kernelRefusesUnsupported() throws {
        let degree = TestUtils.testPolyDegree
        let moduli = try UInt64.generatePrimes(
            significantBitCounts: [28, 28], preferringSmall: false, nttDegree: degree)
        let context = try Context<Bfv<UInt64>>(encryptionParameters: EncryptionParameters<Bfv<UInt64>>(
            polyDegree: degree, plaintextModulus: UInt64(TestUtils.testPlaintextModulus), coefficientModuli: moduli,
            errorStdDev: .stdDev32, securityLevel: .unchecked))
        #if arch(arm64)
        let description = "key-switching kernel needs UInt32"
        #else
        let description = "key-switching kernel needs arm64"
        #endif
        let target = [UInt64](repeating: 0, count: degree)
        var digits = target
        // Never applied: both entry points refuse first.
        let scaling = MultiplyConstantModulus<UInt64>(multiplicand: 0, modulus: moduli[0], factor: 0)
        #expect(throws: HeError.unsupportedHeOperation(description: description)) {
            try Bfv<UInt64>.scaleDigitsOnKernel(&digits, from: target, by: scaling)
        }
        var output0: [UInt64] = [], output1: [UInt64] = []
        #expect(throws: HeError.unsupportedHeOperation(description: description)) {
            try Bfv<UInt64>.keySwitchingInnerProductOnKernel(
                digits: digits,
                keys: ArraySlice<Ciphertext<Bfv<UInt64>, Eval>>(),
                keyOffset: 0,
                reduction: MontgomeryLazySumReduction(modulus: moduli[0]),
                output0: &output0,
                output1: &output1,
                outputOffset: 0)
        }
    }

    /// The kernels take UInt32 on arm64 at multiples of their lane count; UInt64 keeps the Swift loops.
    @Test
    func kernelApplies() {
        #if arch(arm64)
        #expect(Bfv<UInt32>.keySwitchingKernelApplies(degree: Self.productDegree))
        #expect(keySwitchingKernelLaneCount == KeySwitchingLanes.scalarCount)
        #else
        #expect(!Bfv<UInt32>.keySwitchingKernelApplies(degree: Self.productDegree))
        #endif
        #expect(!Bfv<UInt32>.keySwitchingKernelApplies(degree: keySwitchingKernelLaneCount / 2))
        #expect(!Bfv<UInt64>.keySwitchingKernelApplies(degree: Self.productDegree))
    }

    @Test
    func keySwitchingProductMatchesDirectSum() throws {
        // Four moduli: targets with three, two and one decomposition digits.
        try Self.checkKeySwitchingProduct(UInt32.self, degree: Self.productDegree, moduli: UInt32.generatePrimes(
            significantBitCounts: [29, 29, 29, 30], preferringSmall: false, nttDegree: Self.productDegree))
        try Self.checkKeySwitchingProduct(UInt32.self, degree: Self.productDegree, moduli: UInt32.generatePrimes(
            significantBitCounts: [30, 17, 18, 20], preferringSmall: false, nttDegree: Self.productDegree))
        try Self.checkKeySwitchingProduct(UInt64.self, degree: Self.productDegree, moduli: UInt64.generatePrimes(
            significantBitCounts: [30, 29, 28, 31], preferringSmall: false, nttDegree: Self.productDegree))
        // Seven and six moduli: six and five digits down to one, with partial last passes.
        try Self.checkKeySwitchingProduct(UInt32.self, degree: Self.productDegree, moduli: UInt32.generatePrimes(
            significantBitCounts: [30, 29, 28, 27, 26, 25, 30], preferringSmall: false, nttDegree: Self.productDegree))
        try Self.checkKeySwitchingProduct(UInt64.self, degree: Self.productDegree, moduli: UInt64.generatePrimes(
            significantBitCounts: [60, 50, 40, 30, 20, 61], preferringSmall: false, nttDegree: Self.productDegree))
        // 62-bit moduli, the largest allowed.
        try Self.checkKeySwitchingProduct(UInt64.self, degree: Self.productDegree, moduli: UInt64.generatePrimes(
            significantBitCounts: [62, 62, 62, 62], preferringSmall: false, nttDegree: Self.productDegree))
    }
}
