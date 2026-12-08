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

// Helpers the NEON divide-and-round and key-switching kernels share: `NeonMultiplyConstantModulus`, and the
// `SIMD4<UInt32>.multiplyHigh(_:)` of their Barrett and Montgomery reductions.

#if arch(arm64)
import _Builtin_intrinsics.arm.neon
import ModularArithmetic

extension SIMD4 where Scalar == UInt32 {
    /// Returns the high half of each lane's 32 x 32-bit product with `other`.
    ///
    /// - Parameter other: The other factors.
    /// - Returns: Each lane's 64-bit product shifted right by 32 bits.
    @inline(always)
    func multiplyHigh(_ other: SIMD4<UInt32>) -> SIMD4<UInt32> {
        vuzp2q_u32(vreinterpretq_u32_u64(vmull_u32(vget_low_u32(self), vget_low_u32(other))),
                   vreinterpretq_u32_u64(vmull_high_u32(self, other)))
    }
}

/// A 4-lane counterpart of `MultiplyConstantModulus<UInt32>`: Shoup's multiplication by a constant, for values below
/// `2^31`.
///
/// The doubling high multiply reads each value as a signed lane, with half the Shoup factor, and yields a quotient at
/// most one below the exact one; one conditional subtraction corrects it.
struct NeonMultiplyConstantModulus {
    /// The constant, mod `modulus`, in every lane.
    let multiplicand: SIMD4<UInt32>
    /// Half the constant's Shoup factor, `MultiplyConstantModulus.factor >> 1`, as the doubling high multiply takes it.
    let halfFactor: SIMD4<UInt32>
    /// The modulus, in every lane.
    let modulus: SIMD4<UInt32>

    /// Creates the multiplication by `constant` in every lane.
    ///
    /// - Parameter constant: The constant, its Shoup factor and its modulus.
    @inline(always)
    init(_ constant: MultiplyConstantModulus<UInt32>) {
        self.multiplicand = SIMD4(repeating: constant.multiplicand)
        self.halfFactor = SIMD4(repeating: constant.factor >> 1)
        self.modulus = SIMD4(repeating: constant.modulus)
    }

    /// Returns each lane's product with the constant.
    ///
    /// - Parameter value: The values to multiply, each below `2^31`.
    /// - Returns: Each lane's product mod `modulus`, in `[0, modulus)`.
    @inline(always)
    func multiplyMod(_ value: SIMD4<UInt32>) -> SIMD4<UInt32> {
        let quotient = vreinterpretq_u32_s32(vqdmulhq_s32(vreinterpretq_s32_u32(value),
                                                          vreinterpretq_s32_u32(halfFactor)))
        let product = vmlsq_u32(value &* multiplicand, quotient, modulus)
        return vminq_u32(product, product &- modulus)
    }
}
#endif
