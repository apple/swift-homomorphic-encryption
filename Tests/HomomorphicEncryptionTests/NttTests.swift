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
import ModularArithmetic
import Testing
#if SimdNtt && arch(x86_64)
import NttAvx2
#endif

/// Smallest degree this build's SIMD NTT kernel takes.
private let simdNttMinimumDegree = SelectedSimdNttKernel.minimumDegree
/// Bound on the moduli this build's SIMD NTT kernel takes, itself excluded.
private let simdNttModulusLimit = SelectedSimdNttKernel.modulusLimit

#if arch(arm64) || (SimdNtt && arch(x86_64))
/// Degrees for the SIMD kernel tests: half its minimum (Swift fallback), then each power of two up to 2^14 = 16384.
private let simdKernelTestDegrees = [simdNttMinimumDegree / 2] + (simdNttMinimumDegree.log2...14)
    .map { 1 << $0 }

/// Moduli sizes for the SIMD kernel tests: from 17 bits, the smallest with NTT primes at degree 16384, to the kernel's
/// 30-bit limit, including the benchmarks' 27 and 28 bits.
private let simdKernelTestModulusBits = [17, 20, 27, 28, 29, 30]

/// Forward NTT of `values` through `context`'s pointer entry point.
private func forwardNtt<Scalar: ScalarType>(_ context: NttContext<Scalar>, _ values: [Scalar]) throws -> [Scalar] {
    var data = values
    let reduceModulus = Modulus(modulus: context.modulus, variableTime: true)
    try data.withUnsafeMutableBufferPointer { data in
        // swiftlint:disable:next force_unwrapping
        try context.forwardNtt(dataPtr: data.baseAddress!, modulus: context.modulus,
                               modulusReduceFactor: reduceModulus, degree: context.degree)
    }
    return data
}

/// Inverse NTT of `values` through `context`'s pointer entry point.
private func inverseNtt<Scalar: ScalarType>(_ context: NttContext<Scalar>, _ values: [Scalar]) throws -> [Scalar] {
    var data = values
    let reduceModulus = Modulus(modulus: context.modulus, variableTime: true)
    try data.withUnsafeMutableBufferPointer { data in
        // swiftlint:disable:next force_unwrapping
        try context.inverseNtt(dataPtr: data.baseAddress!, modulus: context.modulus,
                               reduceModulus: reduceModulus, degree: context.degree, rowOffset: 0)
    }
    return data
}

/// Whether this CPU runs the SIMD kernel: always on arm64, with AVX2 on x86_64.
private var cpuRunsSimdKernel: Bool {
    #if arch(x86_64)
    Avx2NttKernel.cpuSupportsKernel
    #elseif arch(arm64)
    true
    #else
    false
    #endif
}

/// Checks the SIMD kernel against the Swift NTT, which UInt64 contexts of the same modulus run, on mixed, pseudo-random
/// and extreme inputs, forward and inverse, for every test degree and modulus size.
private func checkSimdKernelMatchesSwift() throws {
    // One generator across all cases, so each case draws fresh values. Fixed so failures reproduce; the value is
    // arbitrary.
    let seed: UInt64 = 3
    var rng = SeededTestRng(seed: seed)
    for degree in simdKernelTestDegrees {
        for bitCount in simdKernelTestModulusBits {
            for preferringSmall in [true, false] {
                let modulus = try UInt32.generatePrimes(
                    significantBitCounts: [bitCount],
                    preferringSmall: preferringSmall,
                    nttDegree: degree)[0]
                let kernel = try NttContext(degree: degree, modulus: modulus)
                let swift = try NttContext(degree: degree, modulus: UInt64(modulus))
                #expect(kernel.usesSimdKernel == (degree >= simdNttMinimumDegree && cpuRunsSimdKernel))
                #expect(!swift.usesSimdKernel)
                var mixed = (0..<degree)
                    .map { UInt32(truncatingIfNeeded: UInt64($0) &* TestUtils.spreadingMultiplier32) % modulus }
                mixed[0] = modulus - 1
                mixed[degree - 1] = 0
                let pseudoRandom = (0..<degree).map { _ in UInt32.random(in: 0..<modulus, using: &rng) }
                // All coefficients at `modulus - 1` grow the lazy bounds fast (though not to the tracked worst case);
                // alternating 0 and `modulus - 1` makes every first-stage inverse difference negative.
                let maximal = [UInt32](repeating: modulus - 1, count: degree)
                let alternating = (0..<degree).map { $0.isMultiple(of: 2) ? 0 : modulus - 1 }
                for input in [mixed, pseudoRandom, maximal, alternating] {
                    let eval = try forwardNtt(kernel, input)
                    #expect(try eval.map(UInt64.init) == forwardNtt(swift, input.map(UInt64.init)))
                    #expect(try inverseNtt(kernel, eval).map(UInt64.init) ==
                        inverseNtt(swift, eval.map(UInt64.init)))
                    #expect(try inverseNtt(kernel, input).map(UInt64.init) ==
                        inverseNtt(swift, input.map(UInt64.init)))
                    #expect(try inverseNtt(kernel, eval) == input)
                }
            }
        }
    }
}

#endif

/// Checks that transforms whose degree or modulus differ from the context's throw on every path: before the SIMD
/// kernel where it runs, and before the Swift NTT's loops index its tables.
private func checkRejectsMismatchedArguments<Scalar: ScalarType>(_: Scalar.Type) throws {
    let degree = simdNttMinimumDegree
    let modulus = try Scalar.generatePrimes(significantBitCounts: [28], preferringSmall: true, nttDegree: degree)[0]
    let context = try NttContext(degree: degree, modulus: modulus)
    let reduceModulus = Modulus(modulus: modulus, variableTime: true)
    let otherModulus = modulus - 2
    var data = [Scalar](repeating: 0, count: 2 * degree)
    data.withUnsafeMutableBufferPointer { data in
        // swiftlint:disable:next force_unwrapping
        let dataPtr = data.baseAddress!
        #expect(throws: HeError.invalidDegree(2 * degree)) {
            try context.forwardNtt(
                dataPtr: dataPtr, modulus: modulus, modulusReduceFactor: reduceModulus, degree: 2 * degree)
        }
        #expect(throws: HeError.invalidDegree(2 * degree)) {
            try context.inverseNtt(
                dataPtr: dataPtr, modulus: modulus, reduceModulus: reduceModulus, degree: 2 * degree, rowOffset: 0)
        }
        #expect(throws: HeError.invalidModulus(Int64(otherModulus))) {
            try context.forwardNtt(
                dataPtr: dataPtr, modulus: otherModulus, modulusReduceFactor: reduceModulus, degree: degree)
        }
        #expect(throws: HeError.invalidModulus(Int64(otherModulus))) {
            try context.inverseNtt(
                dataPtr: dataPtr, modulus: otherModulus, reduceModulus: reduceModulus, degree: degree, rowOffset: 0)
        }
    }
}

struct NttTests {
    @Test
    func isPrimitiveRootOfUnity() {
        #expect(UInt32(12).isPrimitiveRootOfUnity(degree: 2, modulus: 13))
        #expect(!UInt32(11).isPrimitiveRootOfUnity(degree: 2, modulus: 13))
        #expect(!UInt32(12).isPrimitiveRootOfUnity(degree: 4, modulus: 13))

        #expect(UInt64(28).isPrimitiveRootOfUnity(degree: 2, modulus: 29))
        #expect(UInt64(12).isPrimitiveRootOfUnity(degree: 4, modulus: 29))
        #expect(!UInt64(12).isPrimitiveRootOfUnity(degree: 2, modulus: 29))
        #expect(!UInt64(12).isPrimitiveRootOfUnity(degree: 8, modulus: 29))

        #expect(UInt64(1_234_565_440).isPrimitiveRootOfUnity(degree: 2, modulus: 1_234_565_441))
        #expect(UInt64(960_907_033).isPrimitiveRootOfUnity(degree: 8, modulus: 1_234_565_441))
        #expect(UInt64(1_180_581_915).isPrimitiveRootOfUnity(degree: 16, modulus: 1_234_565_441))
        #expect(!UInt64(1_180_581_915).isPrimitiveRootOfUnity(degree: 32, modulus: 1_234_565_441))
        #expect(!UInt64(1_180_581_915).isPrimitiveRootOfUnity(degree: 8, modulus: 1_234_565_441))
        #expect(!UInt64(1_180_581_915).isPrimitiveRootOfUnity(degree: 2, modulus: 1_234_565_441))
    }

    @Test
    func minPrimitiveRootOfUnity() {
        #expect(UInt32(11).minPrimitiveRootOfUnity(degree: 2) == 10)
        #expect(UInt32(29).minPrimitiveRootOfUnity(degree: 2) == 28)
        #expect(UInt32(29).minPrimitiveRootOfUnity(degree: 4) == 12)
        #expect(UInt64(1_234_565_441).minPrimitiveRootOfUnity(degree: 2) == 1_234_565_440)
        #expect(UInt64(1_234_565_441).minPrimitiveRootOfUnity(degree: 8) == 249_725_733)
    }

    private func runNttTest<T: ScalarType>(
        moduli: [T],
        coeffData: [[T]],
        evalData: [[T]]) throws
    {
        let rowCount = coeffData.count
        let columnCount = coeffData[0].count
        precondition(evalData.count == rowCount)
        precondition(evalData[0].count == columnCount)

        let coeffData = Array2d(data: coeffData)
        let evalData = Array2d(data: evalData)

        let context = try PolyContext(degree: columnCount, moduli: moduli)
        let polyCoeff = PolyRq<T, Coeff>(context: context, data: coeffData)
        let polyEval = PolyRq<T, Eval>(context: context, data: evalData)

        #expect(try polyCoeff.forwardNtt() == polyEval)
        #expect(try polyEval.inverseNtt() == polyCoeff)
        #expect(try polyEval.convertToCoeffFormat() == polyCoeff)
        #expect(try polyCoeff.convertToCoeffFormat() == polyCoeff)
        #expect(try polyEval.convertToEvalFormat() == polyEval)
        #expect(try polyCoeff.convertToEvalFormat() == polyEval)
    }

    @Test
    func ntt2() throws {
        try runNttTest(moduli: [UInt32(97)], coeffData: [[0, 0]], evalData: [[0, 0]])
        try runNttTest(moduli: [UInt32(97)], coeffData: [[1, 0]], evalData: [[1, 1]])

        try runNttTest(moduli: [UInt32(97)], coeffData: [[1, 2]], evalData: [[45, 54]])
        try runNttTest(moduli: [UInt32(113)], coeffData: [[3, 4]], evalData: [[63, 56]])
        try runNttTest(moduli: [UInt32(97), UInt32(113)], coeffData: [[1, 2], [3, 4]], evalData: [[45, 54], [63, 56]])
    }

    @Test
    func ntt4() throws {
        try runNttTest(moduli: [UInt32(97)], coeffData: [[0, 0, 0, 0]], evalData: [[0, 0, 0, 0]])
        try runNttTest(moduli: [UInt32(97)], coeffData: [[1, 0, 0, 0]], evalData: [[1, 1, 1, 1]])
        try runNttTest(moduli: [UInt32(97)], coeffData: [[1, 2, 3, 4]], evalData: [[30, 7, 64, 0]])
        try runNttTest(moduli: [UInt32(97), UInt32(113)],
                       coeffData: [[1, 2, 3, 4], [5, 6, 7, 8]], evalData: [[30, 7, 64, 0], [108, 31, 103, 4]])
    }

    @Test
    func ntt8() throws {
        try runNttTest(
            moduli: [UInt32(4_194_353)],
            coeffData: [[0, 0, 0, 0, 0, 0, 0, 0]],
            evalData: [[0, 0, 0, 0, 0, 0, 0, 0]])
        try runNttTest(
            moduli: [UInt32(4_194_353)],
            coeffData: [[1, 0, 0, 0, 0, 0, 0, 0]],
            evalData: [[1, 1, 1, 1, 1, 1, 1, 1]])
        try runNttTest(
            moduli: [UInt32(4_194_353)],
            coeffData: [[1, 2, 3, 4, 5, 6, 7, 8]],
            evalData: [[3_372_683, 765_982, 387_853, 2_657_954, 2_013_665, 1_280_882, 2_457_874, 3_840_527]])
        try runNttTest(
            moduli: [UInt32(4_194_353), UInt32(113)],
            coeffData: [[1, 2, 3, 4, 5, 6, 7, 8], [1, 0, 0, 0, 0, 0, 0, 0]],
            evalData: [
                [3_372_683, 765_982, 387_853, 2_657_954, 2_013_665, 1_280_882, 2_457_874, 3_840_527],
                [1, 1, 1, 1, 1, 1, 1, 1],
            ])
    }

    @Test
    func ntt16() throws {
        // modulus near top of range
        try runNttTest(
            moduli: [UInt32(536_870_849)],
            coeffData: [[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
            evalData: [[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]])
        try runNttTest(
            moduli: [UInt32(536_870_849)],
            coeffData: [[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
            evalData: [[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]])
        try runNttTest(
            moduli: [UInt32(536_870_849)],
            coeffData: [[
                477_051_601,
                421_524_611,
                456_257_859,
                247_136_825,
                128_775_020,
                76_785_070,
                49_764_016,
                525_812_772,
                325_605_371,
                88_935_943,
                255_470_762,
                39_507_048,
                404_978_219,
                379_383_003,
                244_420_585,
                346_826_612,
            ]], evalData: [[
                230_846_094,
                480_599_401,
                157_364_576,
                360_442_736,
                531_052_463,
                294_311_347,
                432_899_854,
                219_721_533,
                286_807_067,
                260_650_843,
                362_842_688,
                315_862_017,
                493_042_020,
                520_739_674,
                167_758_416,
                370_401_491,
            ]])
    }

    @Test
    func ntt32() throws {
        let modulus = UInt32(769)

        let zeros = [UInt32](repeating: 0, count: 32)
        var oneHot = zeros
        oneHot[0] = 1
        try runNttTest(moduli: [modulus], coeffData: [zeros], evalData: [zeros])
        try runNttTest(moduli: [modulus], coeffData: [oneHot], evalData: [Array(repeating: UInt32(1), count: 32)])

        let coeffData: [UInt32] = [401, 203, 221, 352, 487, 151, 405, 356, 343, 424, 635, 757, 457, 280, 624, 353,
                                   496, 353, 624, 280, 457, 757, 635, 424, 343, 356, 405, 151, 487, 352, 221, 203]
        let evalData: [UInt32] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                                  24, 25, 26, 27, 28, 29, 30, 31, 32]
        try runNttTest(moduli: [modulus], coeffData: [coeffData], evalData: [evalData])
        try runNttTest(moduli: [modulus], coeffData: [coeffData], evalData: [evalData])
    }

    /// Each stage's twiddles sit where `NttTableLayout` says, in both tables. Taking the stages in the order each
    /// transform runs them, their twiddles tile each table from 1 up to the degree, and each inverse twiddle is the
    /// inverse of the forward twiddle of the same stage and butterfly group.
    @Test
    func tableLayoutMatchesTables() throws {
        func checkTables<Scalar: ScalarType>(_: Scalar.Type, degree: Int) throws {
            // The end stages: one twiddle at the largest distance, `degree / 2` of them at distance 1.
            let largestDistance = degree >> 1
            #expect(NttTableLayout.forwardOffset(degree: degree, distance: largestDistance) == 1)
            #expect(NttTableLayout.inverseOffset(degree: degree, distance: largestDistance) == degree - 1)
            #expect(NttTableLayout.forwardOffset(degree: degree, distance: 1) == degree >> 1)
            #expect(NttTableLayout.inverseOffset(degree: degree, distance: 1) == 1)
            // One twiddle per butterfly group.
            func twiddles(distance: Int, start: Int) -> Range<Int> {
                start..<start + degree / (2 * distance)
            }
            let distances = (0..<degree.log2).map { 1 << $0 }
            // The forward transform runs the largest distance first, the inverse transform distance 1 first.
            let forward = distances.reversed().map { distance in
                twiddles(distance: distance, start: NttTableLayout.forwardOffset(degree: degree, distance: distance))
            }
            let inverse = distances.map { distance in
                twiddles(distance: distance, start: NttTableLayout.inverseOffset(degree: degree, distance: distance))
            }
            for stages in [forward, inverse] {
                #expect(stages.map(\.lowerBound) == [1] + stages.dropLast().map(\.upperBound), "degree \(degree)")
                #expect(stages.last?.upperBound == degree, "degree \(degree)")
            }
            let modulus = try Scalar.generatePrimes(
                significantBitCounts: [28],
                preferringSmall: false,
                nttDegree: degree)[0]
            let context = try NttContext(degree: degree, modulus: modulus)
            let roots = context.rootOfUnityPowers.multiplicands
            let inverseRoots = context.inverseRootOfUnityPowers.multiplicands
            for (distance, (forwardTwiddles, inverseTwiddles)) in zip(distances, zip(forward.reversed(), inverse)) {
                for (forwardIndex, inverseIndex) in zip(forwardTwiddles, inverseTwiddles) {
                    let product = roots[forwardIndex].multiplyMod(
                        inverseRoots[inverseIndex],
                        modulus: modulus,
                        variableTime: true)
                    #expect(product == 1, "\(Scalar.self), degree \(degree), distance \(distance)")
                }
            }
        }
        // The smallest degree, a small one and a benchmark size; not tuned.
        for degree in [2, 16, 4096] {
            try checkTables(UInt32.self, degree: degree)
            try checkTables(UInt64.self, degree: degree)
        }
    }

    /// The SIMD kernel takes UInt32 moduli below 2^30 only, from its smallest degree: always on arm64, and on x86_64
    /// only with the `SimdNtt` trait on CPUs with AVX2; never UInt64.
    @Test
    func simdKernelBounds() {
        // A degree every kernel takes, and a modulus well inside the limit.
        let degree = 4096
        let smallModulus: UInt32 = 12289
        let largest = UInt32(simdNttModulusLimit) - 1
        #if arch(arm64)
        #expect(NttContext<UInt32>.simdKernelApplies(degree: degree, modulus: largest))
        #elseif SimdNtt && arch(x86_64)
        let applies = NttContext<UInt32>.simdKernelApplies(degree: degree, modulus: largest)
        #expect(applies == Avx2NttKernel.cpuSupportsKernel)
        #else
        // Without the trait x86_64, and every other target, runs the Swift NTT.
        #expect(!NttContext<UInt32>.simdKernelApplies(degree: degree, modulus: largest))
        #endif
        #expect(!NttContext<UInt32>.simdKernelApplies(degree: simdNttMinimumDegree / 2, modulus: smallModulus))
        // The limit itself is refused, so `<` and `<=` are told apart.
        #expect(!NttContext<UInt32>.simdKernelApplies(degree: degree, modulus: UInt32(simdNttModulusLimit)))
        #expect(!NttContext<UInt64>.simdKernelApplies(degree: degree, modulus: UInt64(smallModulus)))
    }

    /// The SIMD helpers refuse a context the kernel does not take: UInt64 never, and on x86_64 without the trait none.
    @Test
    func simdHelpersRefuseInapplicableContext() throws {
        let degree = simdNttMinimumDegree
        let modulus = try UInt64.generatePrimes(significantBitCounts: [28], preferringSmall: true, nttDegree: degree)[0]
        let context = try NttContext(degree: degree, modulus: modulus)
        #expect(!context.usesSimdKernel)
        #expect(!context.runsOnSimdKernel)
        #if arch(arm64) || (SimdNtt && arch(x86_64))
        let description = "SIMD NTT kernel does not apply to UInt64 degree \(degree), q \(modulus)"
        #else
        let description = "SIMD NTT kernel not built (arm64, or x86_64 with the SimdNtt trait)"
        #endif
        var data = [UInt64](repeating: 0, count: degree)
        try data.withUnsafeMutableBufferPointer { data in
            let dataPtr = try #require(data.baseAddress)
            #expect(throws: HeError.unsupportedHeOperation(description: description)) {
                try context.forwardNttOnSimdKernel(dataPtr: dataPtr, modulus: modulus, degree: degree)
            }
            #expect(throws: HeError.unsupportedHeOperation(description: description)) {
                try context.inverseNttOnSimdKernel(dataPtr: dataPtr, modulus: modulus, degree: degree)
            }
        }
        #expect(data == [UInt64](repeating: 0, count: degree))
    }

    /// The polynomial transforms throw on a polynomial from another context rather than transforming it with this
    /// context's tables.
    @Test
    func polyTransformsRejectOtherContext() throws {
        let degree = 16
        // Both primes are 1 mod 2 * degree, so both contexts have NTT tables.
        let context = try PolyContext<UInt32>(degree: degree, moduli: [97])
        let otherContext = try PolyContext<UInt32>(degree: degree, moduli: [193])
        let error = HeError.polyContextMismatch(got: otherContext, expected: context)
        #expect(throws: error) { try context.forwardNtt(poly: PolyRq<UInt32, Coeff>.zero(context: otherContext)) }
        #expect(throws: error) { try context.inverseNtt(poly: PolyRq<UInt32, Eval>.zero(context: otherContext)) }
        // An equal context that is a different instance passes.
        let equalContext = try PolyContext<UInt32>(degree: degree, moduli: [97])
        let transformed = try context.forwardNtt(poly: PolyRq<UInt32, Coeff>.zero(context: equalContext))
        #expect(transformed.isZero(variableTime: true))
    }

    /// The row transforms reject a context without NTT tables instead of leaving the data untouched.
    @Test
    func rowTransformsRejectMissingNttTables() throws {
        let degree = 16
        // Prime, but not 1 mod 2 * degree (context has no NTT tables).
        let modulus: UInt32 = 13
        let context = try PolyContext(degree: degree, moduli: [modulus])
        #expect(context.nttContext == nil)
        var data = Array2d(data: [UInt32](repeating: 1, count: degree), rowCount: 1, columnCount: degree)
        let error = HeError.invalidPolyContext(context)
        #expect(throws: error) {
            try data.data.withUnsafeMutableBufferPointer { buffer in
                try context.forwardNtt(dataPtr: #require(buffer.baseAddress), modulus: modulus)
            }
        }
        #expect(throws: error) { try context.inverseNtt(data: &data) }
        #expect(data.data == [UInt32](repeating: 1, count: degree))
    }

    @Test
    func ntt4096() throws {
        let modulus = UInt64(557_057)
        let degree = 4096
        let zeros = [UInt64](repeating: 0, count: degree)
        var oneHot = zeros
        oneHot[0] = 1
        try runNttTest(moduli: [modulus], coeffData: [zeros], evalData: [zeros])
        try runNttTest(moduli: [modulus], coeffData: [oneHot], evalData: [Array(repeating: 1, count: degree)])
    }

    #if arch(arm64) || (SimdNtt && arch(x86_64))
    /// The SIMD kernel refuses degrees and moduli outside its own bounds, and tables of another size, and leaves the
    /// data untouched, so a Swift gate that drifts from them throws instead of writing past the row. On x86_64 it needs
    /// an AVX2 CPU to run at all.
    @Test(.enabled(if: cpuRunsSimdKernel))
    func simdKernelRejectsOutOfRange() throws {
        // A degree and modulus for the kernel with its tables' entry count; the coefficients the kernel gets, the
        // factor table's and AVX2 tail's counts, and the inverse scalings' moduli, where they differ from the right
        // ones.
        struct KernelArguments {
            let degree: Int
            let modulus: UInt32
            let tableCount: Int
            let coefficientCount: Int?
            let factorCount: Int?
            let tailCount: Int?
            let inverseDegreeModulus: UInt32?
            let inverseDegreeRootModulus: UInt32?

            init(degree: Int, modulus: UInt32, tableCount: Int, coefficientCount: Int? = nil, factorCount: Int? = nil,
                 tailCount: Int? = nil, inverseDegreeModulus: UInt32? = nil, inverseDegreeRootModulus: UInt32? = nil)
            {
                self.degree = degree
                self.modulus = modulus
                self.tableCount = tableCount
                self.coefficientCount = coefficientCount
                self.factorCount = factorCount
                self.tailCount = tailCount
                self.inverseDegreeModulus = inverseDegreeModulus
                self.inverseDegreeRootModulus = inverseDegreeRootModulus
            }
        }

        // Runs this architecture's forward or inverse kernel entry point with zero tables on the first `degree`
        // coefficients of `data`, returning whether it ran. Unless `arguments` says otherwise, the factor table has as
        // many entries as the roots, the AVX2 tail the size the degree needs, and both inverse scalings the tables'
        // modulus. `data` must hold at least as many coefficients as the kernel gets.
        func runKernel(on data: inout [UInt32], _ arguments: KernelArguments, inverse: Bool) throws -> Bool {
            let degree = arguments.degree, modulus = arguments.modulus
            let roots = [UInt32](repeating: 0, count: arguments.tableCount)
            let factors = [UInt32](repeating: 0, count: arguments.factorCount ?? arguments.tableCount)
            let tables = MultiplyConstantArrayModulus(multiplicands: roots, factors: factors, modulus: modulus)
            let scale = MultiplyConstantModulus(
                multiplicand: 0, modulus: arguments.inverseDegreeModulus ?? modulus, factor: 0)
            let rootScale = MultiplyConstantModulus(
                multiplicand: 0, modulus: arguments.inverseDegreeRootModulus ?? modulus, factor: 0)
            let byteCount = (arguments.coefficientCount ?? degree) * MemoryLayout<UInt32>.stride
            try #require(byteCount <= data.count * MemoryLayout<UInt32>.stride)
            // Sliced as a buffer before the span view: Swift 6.5 deprecates `MutableRawSpan`'s mutating `extracting`,
            // and 6.3 has no other.
            return data.withUnsafeMutableBytes { buffer in
                var kernelBytes = UnsafeMutableRawBufferPointer(rebasing: buffer[..<byteCount]).mutableBytes
                #if arch(arm64)
                let kernelTables = NeonNttKernel.Tables()
                #else
                let tail = [UInt32](repeating: 0, count: arguments.tailCount ?? avx2NttTailCount(degree: degree))
                let kernelTables = Avx2NttKernel.Tables(forward: tail, inverse: tail)
                #endif
                return inverse
                    ? SelectedSimdNttKernel.inverse(
                        &kernelBytes,
                        degree: degree,
                        inverseRoots: tables,
                        tables: kernelTables,
                        inverseDegree: scale,
                        inverseDegreeRoot: rootScale)
                    : SelectedSimdNttKernel.forward(&kernelBytes, degree: degree, roots: tables, tables: kernelTables)
            }
        }

        let degree = simdNttMinimumDegree
        // Below the limit; the kernel refuses before reading any table, so no NTT tables are needed for it.
        let smallModulus: UInt32 = 12289
        var rejected = [
            KernelArguments(degree: degree / 2, modulus: smallModulus, tableCount: degree / 2),
            KernelArguments(degree: degree + degree / 2, modulus: smallModulus, tableCount: degree + degree / 2),
            KernelArguments(degree: degree, modulus: UInt32(simdNttModulusLimit), tableCount: degree),
            // Odd and above 2n, so only the modulus limit refuses it.
            KernelArguments(degree: degree, modulus: UInt32(simdNttModulusLimit) + 1, tableCount: degree),
            // 0 and even moduli fail the oddness check; 1 and 2n - 1 are odd and fail only `q > 2n`.
            KernelArguments(degree: degree, modulus: 0, tableCount: degree),
            KernelArguments(degree: degree, modulus: 1, tableCount: degree),
            KernelArguments(degree: degree, modulus: UInt32(2 * degree - 1), tableCount: degree),
            KernelArguments(degree: degree, modulus: smallModulus + 1, tableCount: degree),
            // Tables that do not hold one entry per coefficient.
            KernelArguments(degree: degree, modulus: smallModulus, tableCount: degree - 1),
            KernelArguments(degree: degree, modulus: smallModulus, tableCount: 2 * degree),
            KernelArguments(degree: degree, modulus: smallModulus, tableCount: degree, factorCount: degree - 1),
            // Fewer coefficients than the degree.
            KernelArguments(degree: degree, modulus: smallModulus, tableCount: degree, coefficientCount: degree - 1),
        ]
        #if arch(x86_64)
        rejected.append(KernelArguments(
            degree: degree, modulus: smallModulus, tableCount: degree, tailCount: avx2NttTailCount(degree: degree) - 1))
        #endif
        for arguments in rejected {
            // Twice the degree, to see writes past the row too; any values, as the kernel reads none of them.
            let original = (0..<2 * arguments.degree).map { UInt32($0) }
            var data = original
            #expect(try !runKernel(on: &data, arguments, inverse: false))
            #expect(try !runKernel(on: &data, arguments, inverse: true))
            #expect(data == original)
        }
        // The positive control: an NTT prime with tables of the right size runs.
        let modulus = try UInt32.generatePrimes(significantBitCounts: [28], preferringSmall: true, nttDegree: degree)[0]
        var data = [UInt32](repeating: 0, count: degree)
        let accepted = KernelArguments(degree: degree, modulus: modulus, tableCount: degree)
        #expect(try runKernel(on: &data, accepted, inverse: false))
        #expect(try runKernel(on: &data, accepted, inverse: true))
        // The inverse also refuses either scaling mod another modulus; the forward transform reads neither.
        // Odd, as every modulus the kernel takes, and not the tables' modulus.
        let otherModulus = modulus + 2
        let inverseOnlyRejected = [
            KernelArguments(degree: degree, modulus: modulus, tableCount: degree, inverseDegreeModulus: otherModulus),
            KernelArguments(
                degree: degree, modulus: modulus, tableCount: degree, inverseDegreeRootModulus: otherModulus),
        ]
        for arguments in inverseOnlyRejected {
            let original = (0..<2 * degree).map { UInt32($0) }
            var data = original
            #expect(try !runKernel(on: &data, arguments, inverse: true))
            #expect(data == original)
        }
    }
    #endif

    /// A context holds the kernel's tables exactly when the kernel runs it. x86_64 builds with the trait keep the AVX2
    /// tail tables; other builds' tables are empty.
    @Test
    func simdKernelTables() throws {
        let degree = simdNttMinimumDegree
        let modulus = try UInt32.generatePrimes(significantBitCounts: [28], preferringSmall: true, nttDegree: degree)[0]
        let context = try NttContext(degree: degree, modulus: modulus)
        #expect((context.simdTables != nil) == context.usesSimdKernel)
        let wide = try NttContext(degree: degree, modulus: UInt64(modulus))
        #expect(wide.simdTables == nil)
        #if SimdNtt && arch(x86_64)
        let entryCount = context.usesSimdKernel ? avx2NttTailCount(degree: degree) : 0
        #expect(!context.usesSimdKernel || entryCount > 0)
        #expect(context.simdTables?.forward.count ?? 0 == entryCount)
        #expect(context.simdTables?.inverse.count ?? 0 == entryCount)
        #else
        #expect(MemoryLayout<SelectedSimdNttKernel.Tables>.size == 0)
        #endif
    }

    #if arch(arm64) || (SimdNtt && arch(x86_64))
    /// Building the kernel's tables throws for twiddles other than UInt32 ones of the kernel's degrees, instead of
    /// leaving the kernel without them.
    @Test
    func simdKernelTablesRejectUnsupported() throws {
        func error(_ type: Any.Type, _ degree: Int) -> HeError {
            .unsupportedHeOperation(
                description: "SIMD NTT tables need UInt32, n >= \(simdNttMinimumDegree): \(type), \(degree)")
        }
        let degree = simdNttMinimumDegree
        let modulus = try UInt64.generatePrimes(significantBitCounts: [28], preferringSmall: true, nttDegree: degree)[0]
        let wide = try NttContext(degree: degree, modulus: modulus)
        #expect(throws: error(UInt64.self, degree)) {
            try SelectedSimdNttKernel.makeTables(
                roots: wide.rootOfUnityPowers,
                inverseRoots: wide.inverseRootOfUnityPowers)
        }
        let smallDegree = degree / 2
        let smallModulus = try UInt32.generatePrimes(
            significantBitCounts: [28], preferringSmall: true, nttDegree: smallDegree)[0]
        let small = try NttContext(degree: smallDegree, modulus: smallModulus)
        #expect(throws: error(UInt32.self, smallDegree)) {
            try SelectedSimdNttKernel.makeTables(
                roots: small.rootOfUnityPowers,
                inverseRoots: small.inverseRootOfUnityPowers)
        }
    }
    #endif

    /// The kernel that builds without a SIMD kernel use refuses every call: it builds no tables and runs no transform,
    /// leaving the data untouched.
    @Test
    func unavailableNttKernelRefusesEveryUse() throws {
        #expect(!UnavailableNttKernel.isBuilt)
        #expect(!UnavailableNttKernel.cpuSupportsKernel)
        let degree = UnavailableNttKernel.minimumDegree
        let modulus = try UInt32.generatePrimes(significantBitCounts: [28], preferringSmall: true, nttDegree: degree)[0]
        let context = try NttContext(degree: degree, modulus: modulus)
        #expect(throws: UnavailableNttKernel.notBuiltError) {
            try UnavailableNttKernel.makeTables(
                roots: context.rootOfUnityPowers,
                inverseRoots: context.inverseRootOfUnityPowers)
        }
        let original = (0..<degree).map { UInt32($0) % modulus }
        var data = original
        data.withUnsafeMutableBytes { buffer in
            var bytes = buffer.mutableBytes
            #expect(!UnavailableNttKernel.forward(
                &bytes,
                degree: degree,
                roots: context.rootOfUnityPowers,
                tables: UnavailableNttKernel.Tables()))
            #expect(!UnavailableNttKernel.inverse(
                &bytes,
                degree: degree,
                inverseRoots: context.inverseRootOfUnityPowers,
                tables: UnavailableNttKernel.Tables(),
                inverseDegree: context.inverseDegree,
                inverseDegreeRoot: context.inverseDegreeRootOfUnity))
        }
        #expect(data == original)
    }

    // Separate names per kernel, so a run's results show which kernel was checked. `avx2NttMatchesSwift()` only runs
    // with the `SimdNtt` trait on an x86_64 CPU with AVX2; elsewhere it is skipped, and the AVX2 kernel is untested.
    #if SimdNtt && arch(x86_64)
    @Test(.enabled(if: Avx2NttKernel.cpuSupportsKernel))
    func avx2NttMatchesSwift() throws {
        try checkSimdKernelMatchesSwift()
    }
    #endif

    #if arch(arm64)
    @Test
    func neonNttMatchesSwift() throws {
        try checkSimdKernelMatchesSwift()
    }
    #endif

    /// Mismatched degrees and moduli throw on every path: UInt32 runs the SIMD kernel on arm64, and on x86_64 where the
    /// trait and CPU allow it; UInt64 always runs the Swift NTT.
    @Test
    func transformsRejectMismatchedArguments() throws {
        try checkRejectsMismatchedArguments(UInt32.self)
        try checkRejectsMismatchedArguments(UInt64.self)
    }

    @Test
    func nttRoundtrip() throws {
        let degree = 256
        // Test large modulus
        let moduli = try UInt64.generatePrimes(
            significantBitCounts: [60, 62],
            preferringSmall: false,
            nttDegree: degree)
        let context = try PolyContext(degree: degree, moduli: moduli)
        let polyCoeff = PolyRq<_, Coeff>.random(context: context)
        let polyEval = try polyCoeff.forwardNtt()
        let polyRoundtrip = try polyEval.inverseNtt()
        #expect(polyRoundtrip == polyCoeff)
    }

    @Test
    func nttMatchesNaive() throws {
        func naiveMultiplication<T: ScalarType>(_ x: [T], _ y: [T], modulus: T) -> [T] {
            precondition(x.count == y.count)
            let n = x.count
            var result = Array(repeating: T(0), count: n)
            for i in 0..<n {
                for j in 0...i {
                    let prod = x[j].multiplyMod(y[i - j], modulus: modulus, variableTime: true)
                    result[i] = result[i].addMod(prod, modulus: modulus)
                }
                // Reduce using X^N = -1
                for j in (i + 1)..<n {
                    let prod = x[j].multiplyMod(y[n + i - j], modulus: modulus, variableTime: true)
                    result[i] = result[i].subtractMod(prod, modulus: modulus)
                }
            }
            return result
        }

        func nttMultiplication<T: ScalarType>(_ x: PolyRq<T, Coeff>,
                                              _ y: PolyRq<T, Coeff>) throws -> PolyRq<T, Coeff>
        {
            var xEval = try x.forwardNtt()
            let yEval = try y.forwardNtt()
            xEval *= yEval
            return try xEval.inverseNtt()
        }

        let degree = 128
        let moduli = try UInt32.generatePrimes(
            significantBitCounts: [30],
            preferringSmall: false,
            nttDegree: degree)
        let context = try PolyContext(degree: degree, moduli: moduli)
        let x = PolyRq<_, Coeff>.random(context: context)
        let y = PolyRq<_, Coeff>.random(context: context)

        let prodNtt = try nttMultiplication(x, y)
        let prodNaive = naiveMultiplication(x.data.data, y.data.data, modulus: moduli[0])

        #expect(prodNtt.data.data == prodNaive)
    }
}
