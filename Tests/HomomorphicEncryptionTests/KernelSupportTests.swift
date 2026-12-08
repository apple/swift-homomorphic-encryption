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

/// Tests of the helpers the SIMD kernels share.
struct KernelSupportTests {
    #if arch(arm64)
    /// The NEON lane products match scalar arithmetic: `multiplyHigh(_:)` gives the high words of the 64-bit
    /// products, and `NeonMultiplyConstantModulus.multiplyMod` the product mod `q` in `[0, q)`, for values up to the
    /// largest it takes, `2^31 - 1`.
    @Test
    func neonLaneProducts() throws {
        let modulus = try UInt32.generatePrimes(significantBitCounts: [30], preferringSmall: false)[0]
        // Fixed so failures reproduce; the value is arbitrary.
        let seed: UInt64 = 5
        var rng = SeededTestRng(seed: seed)
        func randomValue() -> UInt32 {
            UInt32.random(in: 0...UInt32(Int32.max), using: &rng)
        }
        // The boundaries, then pseudo-random values below 2^31: a few vectors' worth, not tuned.
        let randomVectorCount = 2
        let boundaryVectors = [
            SIMD4<UInt32>(0, 1, modulus - 1, modulus),
            SIMD4<UInt32>(UInt32(Int32.max), randomValue(), randomValue(), randomValue()),
        ]
        let vectors = boundaryVectors + (0..<randomVectorCount).map { _ in
            SIMD4<UInt32>(randomValue(), randomValue(), randomValue(), randomValue())
        }
        for multiplicand in [1, modulus - 1, randomValue() % modulus] {
            let constant = MultiplyConstantModulus(multiplicand: multiplicand, modulus: modulus, variableTime: true)
            let laneConstant = NeonMultiplyConstantModulus(constant)
            for values in vectors {
                // Each lane matches the scalar operation of the same name.
                let expectedHigh = SIMD4<UInt32>(values.indices.map { values[$0].multiplyHigh(multiplicand) })
                let expectedProduct = SIMD4<UInt32>(values.indices.map { constant.multiplyMod(values[$0]) })
                #expect(values.multiplyHigh(laneConstant.multiplicand) == expectedHigh)
                #expect(laneConstant.multiplyMod(values) == expectedProduct)
            }
        }
    }
    #endif
}
