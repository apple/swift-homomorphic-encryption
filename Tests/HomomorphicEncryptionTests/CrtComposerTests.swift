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

struct CrtComposerTests {
    /// Primes whose product is `2^63 + 243`, i.e. just above `UInt64.max / 2`, and whose product rounds to exactly
    /// `2^63` as a `Double`.
    static let tooLargeForUInt64Moduli: [UInt64] = [2_615_800_777, 3_526_022_363]

    /// Returns the smallest bit width `n` such that `q < 2^(n - 1) - 1`, i.e. `q < V.max / 2` for an `n`-bit type `V`,
    /// found by exhaustive search over the candidate bit widths.
    static func referenceMinIntermediateBitWidth<T: ScalarType>(moduli: [T]) -> Int {
        let q: Width32<T> = moduli.product()
        for bitWidth in 1...Width32<T>.bitWidth {
            let halfMax = (Width32<T>(1) << (bitWidth - 1)) - 1
            if q < halfMax {
                return bitWidth
            }
        }
        preconditionFailure("product too large")
    }

    /// Returns the minimum composed value type bit width for a composer over `moduli`.
    ///
    /// The bit width does not depend on `degree`, which is required only to build the context.
    static func minIntermediateBitWidth<T: ScalarType>(moduli: [T], degree: Int) throws -> Int {
        let context = try PolyContext<T>(degree: degree, moduli: moduli)
        return try CrtComposer(polyContext: context).composeMinIntermediateBitWidth()
    }

    /// Composes a random polynomial with the given moduli into `V` and checks the composition round-trips.
    static func composeRoundTrip<T: ScalarType, V: FixedWidthInteger & UnsignedInteger>(
        _: T.Type,
        _: V.Type,
        degree: Int,
        moduli: [T]) throws
    {
        let context = try PolyContext<T>(degree: degree, moduli: moduli)
        let poly: PolyRq<T, Coeff> = PolyRq.random(context: context)
        let crtComposer = try CrtComposer(polyContext: context)
        let composed: [V] = try crtComposer.compose(poly: poly)

        let q: V = moduli.product()
        for (coeffIndex, composed) in composed.enumerated() {
            #expect(composed < q)
            #expect(TestUtils.crtDecompose(value: composed, moduli: moduli) == poly.coefficient(coeffIndex: coeffIndex))
        }
    }

    @Test
    func minIntermediateBitWidth() throws {
        let degree = 4
        func runTest<T: ScalarType>(_: T.Type, significantBitCounts: [Int], preferringSmall: Bool) throws {
            let moduli = try T.generatePrimes(
                significantBitCounts: significantBitCounts,
                preferringSmall: preferringSmall)
            let minBitWidth = try Self.minIntermediateBitWidth(moduli: moduli, degree: degree)
            #expect(minBitWidth == Self.referenceMinIntermediateBitWidth(moduli: moduli))
        }

        for preferringSmall in [true, false] {
            for moduliCount in 1...5 {
                try runTest(
                    UInt32.self,
                    significantBitCounts: Array(repeating: 30, count: moduliCount),
                    preferringSmall: preferringSmall)
            }
            // Uneven moduli, with a modulus small enough that the product's leading bits are not saturated.
            try runTest(UInt32.self, significantBitCounts: [30, 4, 17], preferringSmall: preferringSmall)
        }
        for moduliCount in 1...3 {
            // Moduli just below a power of two, so that the product is close to a power of two.
            try runTest(
                UInt64.self,
                significantBitCounts: Array(repeating: 62, count: moduliCount),
                preferringSmall: false)
        }

        // For an all-ones product, one bit more than the product's significant bit count is not enough, since a type of
        // that width has `max / 2 == q`, whereas the composition requires `q < max / 2`.
        #expect(try Self.minIntermediateBitWidth(moduli: [UInt32(5)], degree: degree) == 4)
        #expect(try Self.minIntermediateBitWidth(moduli: [UInt32(7)], degree: degree) == 5)
        #expect(try Self.minIntermediateBitWidth(moduli: [UInt32(3), 5], degree: degree) == 6)
    }

    /// Checks the bound is not computed with `Double` arithmetic, which saturates to infinity for wide products.
    @Test
    func minIntermediateBitWidthWithWideProduct() throws {
        // 16 primes just below `2^61`, and one just below `2^48`, whose product is just below `2^1024`.
        let moduli = try UInt64.generatePrimes(
            significantBitCounts: Array(repeating: 61, count: 16) + [48],
            preferringSmall: false)
        // The product is more than `Width16<UInt64>.max / 2`, but at most `Width16<UInt64>.max`. A `Double` bound
        // cannot distinguish the two, since `Double(Width16<UInt64>.max)` and the rounded product are both infinite.
        let q: Width32<UInt64> = moduli.product()
        #expect(q > Width32<UInt64>(1) << (Width16<UInt64>.bitWidth - 1))
        #expect(q <= Width32<UInt64>(Width16<UInt64>.max))
        #expect(Double(Width16<UInt64>.max) == .infinity)

        let minBitWidth = try Self.minIntermediateBitWidth(moduli: moduli, degree: 4)
        #expect(minBitWidth > Width16<UInt64>.bitWidth)
        #expect(minBitWidth <= Width32<UInt64>.bitWidth)
        #expect(minBitWidth == Self.referenceMinIntermediateBitWidth(moduli: moduli))
    }

    /// Checks composition is correct for a product just small enough for the composed value type.
    @Test
    func composeAtMaxProduct() throws {
        let degree = 8
        let primes = try UInt64.generatePrimes(significantBitCounts: [61, 61], preferringSmall: false)
        let primesProduct: Width32<UInt64> = primes.product()
        // Scaling by a power of two shifts the product to exactly `V.bitWidth - 1` significant bits, the largest
        // product a `V`-bit composed value type supports.
        let targetSignificantBitCount = UInt64.DoubleWidth.bitWidth - 1
        let shift = targetSignificantBitCount - primesProduct.significantBitCount
        let moduli = primes + [UInt64(1) << shift]
        let q: Width32<UInt64> = moduli.product()
        #expect(q.significantBitCount == targetSignificantBitCount)
        #expect(try Self.minIntermediateBitWidth(moduli: moduli, degree: degree) == UInt64.DoubleWidth.bitWidth)

        try Self.composeRoundTrip(UInt64.self, UInt64.DoubleWidth.self, degree: degree, moduli: moduli)

        // One more bit in the product does not fit, since the composition's intermediate values reach `2 * q - 2`.
        let tooLargeModuli = primes + [UInt64(1) << (shift + 1)]
        #expect(try Self.minIntermediateBitWidth(moduli: tooLargeModuli, degree: degree) > UInt64.DoubleWidth.bitWidth)
    }

    /// Checks composition traps, rather than silently miscomputing, when the composed value type is too narrow.
    @Test
    func composeTrapsForTooNarrowType() async {
        // The product `2^63 + 243` is more than `UInt64.max / 2`, so the composition's intermediate values, which
        // reach `2 * q - 2`, do not fit in `UInt64`. Rounded to a `Double`, the product is exactly `2^63`, so a
        // `Double` bound on `2 * q` equals `Double(UInt64.max)`, and admits the moduli.
        let moduli = Self.tooLargeForUInt64Moduli
        let q: UInt64.DoubleWidth = moduli.product()
        #expect(q > UInt64.DoubleWidth(UInt64.max / 2))
        let doubleBound = 2 * moduli.map { Double($0) }.reduce(1.0, *)
        #expect(doubleBound <= Double(UInt64.max))

        await #expect(processExitsWith: .failure) {
            let moduli = Self.tooLargeForUInt64Moduli
            let context = try PolyContext<UInt64>(degree: 4, moduli: moduli)
            let poly: PolyRq<UInt64, Coeff> = PolyRq.random(context: context)
            let crtComposer = try CrtComposer(polyContext: context)
            _ = try crtComposer.compose(poly: poly) as [UInt64]
        }
    }
}
