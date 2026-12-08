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

struct DivideRoundTests {
    static let moduliSets: [[UInt32]] = [
        [134_176_769, 268_369_921, 268_361_729],
        [268_369_921, 134_176_769, 40961],
        [12289, 40961, 536_870_909],
        [536_870_909, 536_870_879, 268_361_729],
        [12289, 40961, 65537, 268_361_729],
        [1_073_741_789, 268_361_729],
        [268_361_729, 1_073_741_789],
        // 2 * q < q_last <= 3 * q: rounded last coeff would exceed.
        [40961, 114_689],
        // q_last = 4 * q - 3, largest prime taking the lazy branch.
        [40961, 163_841],
        // q_last = 5 * q - 2, Barrett branch.
        [40961, 204_803],
    ]

    /// Pseudo-random coefficients per row, with boundary values `0`, `1`, `q / 2` and `q - 1` up front.
    static func data(moduli: [UInt32], degree: Int) -> [UInt32] {
        moduli.enumerated().flatMap { rnsIndex, modulus in
            (0..<degree).map { index in
                switch index {
                case 0: 0
                case 1: 1
                case 2: modulus / 2
                case 3: modulus - 1
                default: UInt32(truncatingIfNeeded: UInt64(index &+ rnsIndex) &* TestUtils.spreadingMultiplier32) %
                    modulus
                }
            }
        }
    }

    /// A polynomial over `moduli` holding ``data(moduli:degree:)`` as `Scalar`.
    static func poly<Scalar: ScalarType>(_: Scalar.Type, moduli: [UInt32], degree: Int) throws
        -> PolyRq<Scalar, Coeff>
    {
        let context = try PolyContext<Scalar>(degree: degree, moduli: moduli.map { Scalar($0) })
        let values: [Scalar] = data(moduli: moduli, degree: degree).map { Scalar($0) }
        return PolyRq(context: context, data: Array2d(data: values, rowCount: moduli.count, columnCount: degree))
    }

    @Test(arguments: [2, 4, 64, 4096])
    func uint32MatchesUInt64(degree: Int) throws {
        for moduli in Self.moduliSets {
            var x = try Self.poly(UInt32.self, moduli: moduli, degree: degree)
            var reference = try Self.poly(UInt64.self, moduli: moduli, degree: degree)
            try x.divideAndRoundQLast()
            try reference.divideAndRoundQLast()
            #expect(x.data.data.map(UInt64.init) == reference.data.data)
            #expect(x.moduli.map(UInt64.init) == reference.moduli)
        }
    }

    /// UInt32 matches UInt64 on rows of independent pseudo-random coefficients, which reach lazy bounds that the
    /// patterned rows of ``data(moduli:degree:)`` do not: every set in `moduliSets`, and two Barrett-branch sets with a
    /// large remaining modulus, one with `q_last` just above `4 q` and one just below `8 q`.
    @Test
    func randomRowsMatchUInt64() throws {
        let degree = 4096
        // The largest 27-bit NTT prime of the degree, 134_176_769: `4 q` is just below the smallest 30-bit prime.
        let remaining = try UInt32.generatePrimes(
            significantBitCounts: [27], preferringSmall: false, nttDegree: degree)[0]
        let lastAboveLazyBound = try UInt32.generatePrimes(significantBitCounts: [30], preferringSmall: true)[0]
        // The smallest 28-bit prime is just above 2^27 and the largest 30-bit one just below 2^30: a ratio below 8.
        let smallest28Bit = try UInt32.generatePrimes(significantBitCounts: [28], preferringSmall: true)[0]
        let largest30Bit = try UInt32.generatePrimes(significantBitCounts: [30], preferringSmall: false)[0]
        #expect(UInt64(lastAboveLazyBound) > 4 * UInt64(remaining))
        #expect(UInt64(largest30Bit) > 4 * UInt64(smallest28Bit))
        #expect(UInt64(largest30Bit) < 8 * UInt64(smallest28Bit))
        // One generator across all sets, so each set draws fresh values. Fixed so failures reproduce; the value is
        // arbitrary.
        let seed: UInt64 = 2
        var rng = SeededTestRng(seed: seed)
        for moduli in Self.moduliSets + [[remaining, lastAboveLazyBound], [smallest28Bit, largest30Bit]] {
            let values = moduli.flatMap { modulus in
                (0..<degree).map { _ in UInt32.random(in: 0..<modulus, using: &rng) }
            }
            var x32 = try PolyRq<UInt32, Coeff>(
                context: PolyContext(degree: degree, moduli: moduli),
                data: Array2d(data: values, rowCount: moduli.count, columnCount: degree))
            var x64 = try PolyRq<UInt64, Coeff>(
                context: PolyContext(degree: degree, moduli: moduli.map(UInt64.init)),
                data: Array2d(data: values.map(UInt64.init), rowCount: moduli.count, columnCount: degree))
            try x32.divideAndRoundQLast()
            try x64.divideAndRoundQLast()
            #expect(x32.data.data.map(UInt64.init) == x64.data.data, "moduli \(moduli)")
        }
    }

    /// The kernel takes UInt32 on arm64 for degrees that are multiples of its lane count and remaining moduli below its
    /// limit; everything else keeps the Swift loop. `moduliSets` reaches both, so `uint32MatchesUInt64` checks both.
    @Test
    func kernelApplies() {
        typealias Poly32 = PolyRq<UInt32, Coeff>
        let largest = UInt32(divideRoundKernelModulusLimit - 1)
        let lanes = divideRoundKernelLaneCount
        #if arch(arm64)
        #expect(Poly32.divideRoundKernelApplies(degree: lanes, remainingModuli: [largest]))
        #expect(divideRoundKernelLaneCount == SIMD4<UInt32>.scalarCount)
        #expect(Self.moduliSets.contains { moduli in
            Poly32.divideRoundKernelApplies(degree: lanes, remainingModuli: Array(moduli.dropLast()))
        })
        #else
        #expect(!Poly32.divideRoundKernelApplies(degree: lanes, remainingModuli: [largest]))
        #endif
        #expect(Self.moduliSets.contains { moduli in
            !Poly32.divideRoundKernelApplies(degree: lanes, remainingModuli: Array(moduli.dropLast()))
        })
        // One remaining modulus at the limit sends the whole polynomial to the Swift loop, whatever the others are.
        let belowLimit: UInt32 = 12289
        #expect(!Poly32.divideRoundKernelApplies(degree: lanes, remainingModuli: [belowLimit, largest + 1]))
        #expect(!Poly32.divideRoundKernelApplies(degree: lanes / 2, remainingModuli: [largest]))
        #expect(!PolyRq<UInt64, Coeff>.divideRoundKernelApplies(degree: lanes, remainingModuli: [UInt64(largest)]))
    }

    #if arch(arm64)
    /// The NEON divide-and-round kernel refuses a degree, a row count or a modulus outside its bounds, and leaves the
    /// data untouched.
    @Test
    func divideRoundKernelRejectsShapes() {
        let lanes = divideRoundKernelLaneCount
        // Any modulus below the limit; never applied, as every case is refused first.
        let modulus: UInt32 = 12289
        let inverse = MultiplyConstantModulus<UInt32>(multiplicand: 0, modulus: modulus, factor: 0)
        // Odd, and one past the limit.
        let tooLarge = MultiplyConstantModulus<UInt32>(
            multiplicand: 0, modulus: UInt32(divideRoundKernelModulusLimit) + 1, factor: 0)
        // A degree, the coefficients of every row and each remaining row's inverse of the last modulus.
        struct KernelArguments {
            let degree: Int
            let count: Int
            let inverses: [MultiplyConstantModulus<UInt32>]
        }
        let rejected = [
            KernelArguments(degree: 0, count: 0, inverses: [inverse]),
            KernelArguments(degree: lanes + 1, count: 2 * (lanes + 1), inverses: [inverse]),
            KernelArguments(degree: lanes, count: 2 * lanes + 1, inverses: [inverse]),
            KernelArguments(degree: lanes, count: 2 * lanes, inverses: [tooLarge]),
        ]
        for arguments in rejected {
            var data = (0..<arguments.count).map { UInt32($0) }
            let original = data
            var dataSpan = data.mutableSpan
            var dataBytes = dataSpan.mutableBytes
            let ran = divideAndRoundQLastNeon(
                &dataBytes, degree: arguments.degree, qLast: modulus, inverseQLast: arguments.inverses)
            #expect(!ran)
            #expect(data == original, "degree \(arguments.degree), count \(arguments.count)")
        }
    }

    #endif

    /// The kernel's entry point throws, before it reinterprets or changes anything, on what it cannot run: UInt64 on
    /// arm64, and every type on other architectures.
    @Test
    func divideRoundKernelRefusesUnsupported() throws {
        let degree = divideRoundKernelLaneCount
        let moduli = try UInt64.generatePrimes(
            significantBitCounts: [28, 28], preferringSmall: false, nttDegree: degree)
        var poly = try PolyRq<UInt64, Coeff>.zero(context: PolyContext(degree: degree, moduli: moduli))
        #if arch(arm64)
        let description = "divideAndRoundQLast kernel needs UInt32"
        #else
        let description = "divideAndRoundQLast kernel needs arm64"
        #endif
        #expect(throws: HeError.unsupportedHeOperation(description: description)) {
            try poly.divideAndRoundQLastOnKernel(qLast: moduli[1])
        }
    }

    @Test
    func matchesPrecomputedRounding() throws {
        // Degree of the literal expectations: the four boundary values and twelve pseudo-random ones per row.
        let literalDegree = 16

        // `round((x_i - x_last) / q_last) mod q_i` for `data(moduli:degree:)` at `literalDegree`, one array
        // per entry of `moduliSets`, rows `0..<moduli.count - 1` in order. Computed with
        // `(x_i + q_last / 2 - l) * q_last^-1 mod q_i`, `l = (x_last + q_last / 2) mod q_last`.
        let expectedRounding: [[UInt64]] = [
            // moduli 134_176_769, 268_369_921, 268_361_729
            [
                0, 0, 67_088_384, 0, 86_023_906, 86_023_900,
                86_023_910, 86_023_904, 87_072_442, 86_023_908, 86_023_902, 87_072_440,
                86_023_905, 86_023_899, 86_023_909, 86_023_903,
                0, 0, 134_184_960, 0, 53_231_439, 52_707_145,
                53_231_443, 52_707_149, 52_707_143, 53_231_441, 52_707_147, 52_707_141,
                53_231_438, 52_707_144, 53_231_442, 52_707_148,
            ],
            // moduli 268_369_921, 134_176_769, 40961
            [
                0, 0, 134_184_960, 0, 159_206_805, 159_166_754,
                159_231_558, 159_191_507, 213_702_102, 159_216_260, 159_176_208, 213_686_803,
                159_200_961, 159_160_910, 159_225_714, 159_185_663,
                0, 0, 67_088_384, 0, 47_644_976, 99_312_198,
                47_669_729, 99_336_951, 99_296_900, 47_654_431, 99_321_652, 99_281_601,
                47_639_132, 99_306_354, 47_663_885, 99_331_107,
            ],
            // moduli 12289, 40961, 536_870_909
            [
                0, 0, 6144, 0, 1958, 1955,
                1960, 1956, 4462, 1958, 1955, 4461,
                1957, 1954, 1959, 1956,
                0, 0, 20480, 0, 27799, 2118,
                27801, 2119, 2116, 27799, 2118, 2115,
                27798, 2117, 27800, 2119,
            ],
            // moduli 536_870_909, 536_870_879, 268_361_729
            [
                0, 0, 268_435_454, 0, 434_583_149, 434_583_143,
                434_583_153, 434_583_147, 356_621_785, 434_583_151, 434_583_145, 356_621_783,
                434_583_148, 434_583_142, 434_583_152, 434_583_146,
                0, 0, 268_435_439, 0, 37_564_288, 388_359_788,
                37_564_292, 388_359_792, 388_359_786, 37_564_290, 388_359_790, 388_359_784,
                37_564_287, 388_359_787, 37_564_291, 388_359_791,
            ],
            // moduli 12289, 40961, 65537, 268_361_729
            [
                0, 0, 6144, 0, 7192, 9221,
                7196, 7190, 7200, 7194, 7188, 7197,
                7191, 9220, 7195, 7189,
                0, 0, 20480, 0, 31600, 31610,
                31604, 13886, 31608, 31602, 13884, 31605,
                31599, 31609, 31603, 13885,
                0, 0, 32768, 0, 36112, 41739,
                36116, 36110, 41737, 36114, 36108, 41734,
                36111, 41738, 36115, 36109,
            ],
            // moduli 1_073_741_789, 268_361_729
            [
                0, 0, 536_870_894, 0, 230_290_778, 897_215_044,
                230_290_782, 897_215_048, 230_290_786, 230_290_780, 897_215_046, 230_290_784,
                230_290_778, 897_215_043, 230_290_781, 897_215_047,
            ],
            // moduli 268_361_729, 1_073_741_789
            [
                0, 0, 134_180_864, 0, 210_804_847, 44_119_570,
                210_804_848, 44_119_571, 210_804_849, 210_804_848, 44_119_570, 210_804_849,
                210_804_847, 44_119_570, 210_804_848, 44_119_571,
            ],
            // moduli 40961, 114_689
            [
                0, 0, 20480, 0, 6526, 16928,
                15366, 25769, 24207, 9903, 20305, 18743,
                4439, 14841, 13279, 23682,
            ],
            // moduli 40961, 163_841
            [
                0, 0, 20480, 0, 28830, 4617,
                35018, 10805, 245, 31193, 6981, 37382,
                27369, 3156, 33557, 9345,
            ],
            // moduli 40961, 204_803
            [
                0, 0, 20480, 0, 629, 34891,
                5580, 39842, 10530, 2520, 36782, 7471,
                40421, 33722, 4411, 38673,
            ],
        ]
        #expect(expectedRounding.count == Self.moduliSets.count)
        for (moduli, expected) in zip(Self.moduliSets, expectedRounding) {
            var x32 = try Self.poly(UInt32.self, moduli: moduli, degree: literalDegree)
            var x64 = try Self.poly(UInt64.self, moduli: moduli, degree: literalDegree)
            try x32.divideAndRoundQLast()
            try x64.divideAndRoundQLast()
            #expect(x32.data.data.map(UInt64.init) == expected)
            #expect(x64.data.data == expected)
            #expect(x32.moduli == Array(moduli.dropLast()))
        }
    }

    /// Moduli of 62 bits, the largest allowed, so the lazy bounds `4 * q_i` and `3 * q_i` sit next to 2^64.
    @Test
    func uint64MatchesDirectRoundingNearLargestModuli() throws {
        let degree = 16
        // The four largest primes `UInt64.generatePrimes` gives for 62, 61, 62 and 62 bits.
        let moduli: [UInt64] = [
            4_611_686_018_427_387_847,
            2_305_843_009_213_693_951,
            4_611_686_018_427_387_817,
            4_611_686_018_427_387_787,
        ]
        let context = try PolyContext<UInt64>(degree: degree, moduli: moduli)
        // Pseudo-random coeffs w/ boundary values 0 and q - 1 upfront.
        let values = moduli.enumerated().flatMap { rnsIndex, modulus in
            (0..<degree).map { index -> UInt64 in
                switch index {
                case 0: 0
                case 1: modulus - 1
                default: (UInt64(index &+ rnsIndex) &* TestUtils.spreadingMultiplier64) % modulus
                }
            }
        }
        var x = PolyRq<UInt64, Coeff>(
            context: context,
            data: Array2d(data: values, rowCount: moduli.count, columnCount: degree))
        try x.divideAndRoundQLast()
        // `round((x_i - x_last) / q_last) mod q_i` per coefficient, computed once with
        // `(x_i + q_last / 2 - l) * q_last^-1 mod q_i`, `l = (x_last + q_last / 2) mod q_last`, in 128-bit
        // arithmetic.
        let expected: [UInt64] = [
            0, 0, 800_620_041_887_529_309, 800_620_041_887_529_312,
            800_620_041_887_529_310, 3_567_631_652_943_962_025, 800_620_041_887_529_311, 800_620_041_887_529_310,
            800_620_041_887_529_312, 800_620_041_887_529_311, 800_620_041_887_529_309, 800_620_041_887_529_312,
            800_620_041_887_529_310, 3_567_631_652_943_962_025, 800_620_041_887_529_311, 800_620_041_887_529_309,
            0, 0, 920_102_417_133_385_906, 1_561_728_297_958_065_965,
            1_561_728_297_958_065_963, 1_561_728_297_958_065_966, 1_561_728_297_958_065_964, 920_102_417_133_385_907,
            1_561_728_297_958_065_965, 1_561_728_297_958_065_964, 920_102_417_133_385_906, 1_561_728_297_958_065_965,
            1_561_728_297_958_065_963, 1_561_728_297_958_065_966, 1_561_728_297_958_065_964, 920_102_417_133_385_906,
            0, 0, 226_300_960_029_860_344, 1_148_638_163_715_337_922,
            226_300_960_029_860_345, 1_148_638_163_715_337_923, 226_300_960_029_860_346, 226_300_960_029_860_345,
            1_148_638_163_715_337_922, 226_300_960_029_860_346, 226_300_960_029_860_344, 1_148_638_163_715_337_922,
            226_300_960_029_860_345, 1_148_638_163_715_337_923, 226_300_960_029_860_346, 226_300_960_029_860_344,
        ]
        #expect(x.data.data == expected)
    }
}
