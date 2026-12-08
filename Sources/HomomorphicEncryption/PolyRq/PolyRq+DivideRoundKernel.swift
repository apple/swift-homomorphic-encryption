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

// The NEON kernel for `divideAndRoundQLast` on UInt32 polynomials, in Swift over arm_neon.h intrinsics. Every
// architecture condition for it is in this file; `PolyRq.divideAndRoundQLast()` calls
// `PolyRq.divideAndRoundQLastOnKernel(qLast:)` when `PolyRq.divideRoundKernelApplies(degree:remainingModuli:)` holds.

#if arch(arm64)
import _Builtin_intrinsics.arm.neon
import ModularArithmetic
#endif

/// Coefficients the kernel rounds per step: one 4-lane vector of 32-bit coefficients.
@usableFromInline let divideRoundKernelLaneCount = 4

/// Bound on the remaining moduli. The Shoup product's input is below `4 q` and its doubling high multiply reads it as
/// a signed 32-bit lane, so `4 q <= 2^31`.
@usableFromInline let divideRoundKernelModulusLimit = (UInt64(Int32.max) + 1) / 4 // 2^29 = 536_870_912

extension PolyRq where F == Coeff {
    /// Returns whether `divideAndRoundQLastOnKernel(qLast:)` takes a polynomial of `degree` whose moduli but the last
    /// are `remainingModuli`.
    ///
    /// - Parameters:
    ///   - degree: The polynomial degree.
    ///   - remainingModuli: The moduli left after dropping the last.
    /// - Returns: Whether this is an arm64 build, `T` is `UInt32`, `degree` is a multiple of
    ///   `divideRoundKernelLaneCount` and every remaining modulus is below `divideRoundKernelModulusLimit`.
    @inlinable
    static func divideRoundKernelApplies(degree: Int, remainingModuli: [T]) -> Bool {
        #if arch(arm64)
        T.self == UInt32.self && degree.isMultiple(of: divideRoundKernelLaneCount)
            && remainingModuli.allSatisfy { UInt64($0) < divideRoundKernelModulusLimit }
        #else
        false
        #endif
    }

    /// Divides and rounds every row but the last by `qLast` on the NEON kernel, in place, leaving the last row.
    ///
    /// Requires `divideRoundKernelApplies(degree:remainingModuli:)` and `divideAndRoundQLast()`'s checks of the rows
    /// and columns.
    /// - Parameter qLast: The last modulus, of the last row.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` if this is not an arm64 build or `T` is not `UInt32`,
    ///   or if the kernel rejects the degree, the row count or a modulus, before it changes any coefficient.
    @inlinable
    mutating func divideAndRoundQLastOnKernel(qLast: T) throws {
        #if arch(arm64)
        guard T.self == UInt32.self else {
            throw HeError.unsupportedHeOperation(description: "divideAndRoundQLast kernel needs UInt32")
        }
        let degree = degree
        // The guard above ensures `T == UInt32`, so these reinterpretations are exact.
        let inverseQLast = unsafeBitCast(context.inverseQLast, to: [MultiplyConstantModulus<UInt32>].self)
        // The bytes through a buffer, as `T` is not known to be BitwiseCopyable, which `MutableSpan.mutableBytes`
        // needs; the kernel reads and writes them through the raw span.
        let ran = data.data.withUnsafeMutableBytes { buffer in
            var bytes = buffer.mutableBytes
            return divideAndRoundQLastNeon(
                &bytes, degree: degree, qLast: UInt32(truncatingIfNeeded: qLast), inverseQLast: inverseQLast)
        }
        guard ran else {
            throw HeError.unsupportedHeOperation(
                description: "divideAndRoundQLast kernel rejects degree \(degree), \(inverseQLast.count) rows")
        }
        #else
        throw HeError.unsupportedHeOperation(description: "divideAndRoundQLast kernel needs arm64")
        #endif
    }
}

#if arch(arm64)
/// Divides and rounds every row of `data` but the last by `qLast`, in place, leaving the last row.
///
/// Per coefficient, the last row's value plus half of `qLast` (rounded down), reduced mod `qLast`, is the rounded last
/// value. Each row's value plus that half reduced mod the row's modulus `q`, plus `2 q`, minus the rounded last value,
/// is multiplied by the inverse of `qLast` mod `q`. The rounded last value is first reduced lazily to `[0, 2 q)`: by
/// one conditional subtraction when `qLast <= 4 q`, otherwise by a Barrett reduction without its final correction.
/// The only branch is on the public moduli.
/// - Parameters:
///   - data: The bytes of `inverseQLast.count + 1` rows of `degree` UInt32 coefficients, each row reduced mod its
///     modulus; the last row is mod `qLast`.
///   - degree: The polynomial degree, a positive multiple of `divideRoundKernelLaneCount`.
///   - qLast: The last modulus.
///   - inverseQLast: Multiplication by the inverse of `qLast` mod each remaining modulus, each modulus below
///     `divideRoundKernelModulusLimit`.
/// - Returns: `false`, leaving `data` untouched, unless the degree, the row count and every modulus are as above.
@usableFromInline
func divideAndRoundQLastNeon(
    _ data: inout MutableRawSpan,
    degree: Int,
    qLast: UInt32,
    inverseQLast: [MultiplyConstantModulus<UInt32>]) -> Bool
{
    // The vector loop below reads and writes 4 lanes at a time up to `degree` in each row without bounds checks, and
    // its Shoup product needs the moduli bound, so these keep it in bounds and exact.
    let rowByteCount = degree * MemoryLayout<UInt32>.stride
    guard degree > 0,
          degree.isMultiple(of: divideRoundKernelLaneCount),
          data.byteCount == (inverseQLast.count + 1) * rowByteCount,
          inverseQLast.allSatisfy({ UInt64($0.modulus) < divideRoundKernelModulusLimit })
    else {
        return false
    }
    let lastRowStart = inverseQLast.count * rowByteCount
    for (rowIndex, inverse) in inverseQLast.enumerated() {
        let rowStart = rowIndex * rowByteCount
        divideAndRoundRowNeon(&data, rowStart: rowStart, lastRowStart: lastRowStart, qLast: qLast, inverse: inverse)
    }
    return true
}

/// Divides and rounds one row of `data` by `qLast` in place, as `divideAndRoundQLastNeon(_:degree:qLast:inverseQLast:)`
/// does each row, after that function's bounds checks.
///
/// - Parameters:
///   - data: The polynomial's bytes.
///   - rowStart: Where the row's bytes start; its coefficients are mod `inverse.modulus`.
///   - lastRowStart: Where the last row's bytes start: the final row, whose coefficients are mod `qLast`. Every row
///     has as many bytes as it, a multiple of a vector's.
///   - qLast: The last modulus.
///   - inverse: Multiplication by the inverse of `qLast` mod the row's modulus.
@inline(always)
private func divideAndRoundRowNeon(
    _ data: inout MutableRawSpan,
    rowStart: Int,
    lastRowStart: Int,
    qLast: UInt32,
    inverse: MultiplyConstantModulus<UInt32>)
{
    typealias Lanes = SIMD4<UInt32>
    let modulus = inverse.modulus
    let halfQLast = qLast &>> 1
    let lastModulus = Lanes(repeating: qLast), halfLanes = Lanes(repeating: halfQLast)
    let modulusLanes = Lanes(repeating: modulus), twiceModulus = Lanes(repeating: modulus &<< 1)
    // floor((2^32 - 1) / q), the single-word Barrett factor.
    let barrettFactor = Lanes(repeating: UInt32.max / modulus)
    // The row's value plus `offset` minus the rounded last value is in [0, 4q) for a rounded last value below 2q: the
    // `+ 2q` keeps it from wrapping.
    let offset = Lanes(repeating: halfQLast % modulus &+ (modulus &<< 1))
    let inverseLanes = NeonMultiplyConstantModulus(inverse)
    let vectorByteCount = MemoryLayout<Lanes>.size
    let byteCount = data.byteCount &- lastRowStart

    // value - bound if value >= bound, for value < 2 bound; the intrinsic maps one to one to umin.
    @inline(always)
    func subtractIfExceeds(_ value: Lanes, _ bound: Lanes) -> Lanes {
        vminq_u32(value, value &- bound)
    }
    @inline(always)
    func roundRow(reducingLast reduce: (Lanes) -> Lanes) {
        for byteOffset in stride(from: 0, to: byteCount, by: vectorByteCount) {
            let lastOffset = lastRowStart &+ byteOffset, rowOffset = rowStart &+ byteOffset
            // Adding half of `qLast` turns flooring into rounding.
            let lastLanes = data.unsafeLoadUnaligned(fromUncheckedByteOffset: lastOffset, as: Lanes.self)
            let lastRounded = subtractIfExceeds(lastLanes &+ halfLanes, lastModulus)
            let rowLanes = data.unsafeLoadUnaligned(fromUncheckedByteOffset: rowOffset, as: Lanes.self)
            let shifted = (rowLanes &+ offset) &- reduce(lastRounded)
            let product = inverseLanes.multiplyMod(shifted)
            data.storeBytes(of: product, toUncheckedByteOffset: rowOffset, as: Lanes.self)
        }
    }
    // Decided once, on the public moduli, as the Swift loop decides it.
    if UInt64(qLast) <= 4 * UInt64(modulus) {
        roundRow { lastRounded in subtractIfExceeds(lastRounded, twiceModulus) }
    } else {
        roundRow { lastRounded in lastRounded &- lastRounded.multiplyHigh(barrettFactor) &* modulusLanes }
    }
}
#endif
