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

// The SIMD kernel for the coefficient-form Galois automorphism of UInt32 polynomials, in portable Swift over
// `SIMD4<UInt32>`. `PolyRq.applyGalois(element:)` calls `PolyRq.applyGaloisOnKernel(inverseElement:)` when
// `PolyRq.galoisKernelApplies(degree:)` holds.

import ModularArithmetic

/// Outputs the Galois kernel computes per step: one 4-lane vector of 32-bit coefficients, so degrees below it keep
/// the Swift loop.
@usableFromInline let galoisKernelLaneCount = 4

extension PolyRq where F == Coeff {
    /// Returns whether `applyGaloisOnKernel(inverseElement:)` takes polynomials of `degree`.
    ///
    /// - Parameter degree: The polynomial degree.
    /// - Returns: Whether `T` is `UInt32` and `degree` is at least `galoisKernelLaneCount`.
    @inlinable
    static func galoisKernelApplies(degree: Int) -> Bool {
        T.self == UInt32.self && degree >= galoisKernelLaneCount
    }

    /// Applies the Galois transformation whose element has inverse `inverseElement` mod `2 * degree` on the SIMD
    /// kernel.
    ///
    /// - Parameter inverseElement: The Galois element's inverse mod `2 * degree`.
    /// - Returns: The polynomial after applying the Galois transformation, or `nil` if `galoisKernelApplies(degree:)`
    /// does not hold or the polynomial's shape does not fit the kernel, for the caller to fall back to the Swift loop.
    /// `applyGalois(element:)` does not throw, so this returns `nil` rather than throwing; specialized, the type check
    /// folds away.
    @inlinable
    func applyGaloisOnKernel(inverseElement: Int) -> Self? {
        guard Self.galoisKernelApplies(degree: degree) else {
            return nil
        }
        // The guard above ensures `T == UInt32`, so these reinterpretations are exact.
        guard let output = applyGaloisCoeffSimd(
            unsafeBitCast(data.data, to: [UInt32].self),
            degree: degree,
            inverseElement: inverseElement,
            moduli: unsafeBitCast(moduli, to: [UInt32].self))
        else {
            return nil
        }
        let outputData = unsafeBitCast(output, to: [T].self)
        return Self(
            context: context,
            data: Array2d(data: outputData, rowCount: data.rowCount, columnCount: data.columnCount))
    }
}

/// Returns the Galois transformation of each row of `input`: its polynomial with the variable raised to the Galois
/// element's power, mod `x^degree + 1` and the row's modulus.
///
/// Four outputs per step: their source indices and negation mask depend only on the public Galois element, so they
/// are computed once and shared by every row, the lanes are gathered, and the negation is a vector select. No branch
/// or memory access depends on a coefficient. Each step visits every row, which is fastest while the polynomial fits
/// in cache; larger polynomials would gain from one row at a time instead.
/// - Parameters:
///   - input: The coefficients, `moduli.count` rows of `degree`.
///   - degree: The polynomial degree, a power of two from `galoisKernelLaneCount`.
///   - inverseElement: The Galois element's inverse mod `2 * degree`.
///   - moduli: Each row's modulus.
/// - Returns: The transformed coefficients, in the layout of `input`, or `nil` if the shape does not fit the kernel.
@usableFromInline
func applyGaloisCoeffSimd(_ input: [UInt32], degree: Int, inverseElement: Int, moduli: [UInt32]) -> [UInt32]? {
    // The loop below writes 4 lanes at a time up to `degree` in each of `moduli.count` rows, and reads up to index
    // `degree - 1` of each, so these keep it in bounds. `nil` rather than a throw, as `applyGalois(element:)` does not
    // throw; `galoisKernelApplies(degree:)` and the polynomial's context make these hold.
    let (expectedCount, overflow) = moduli.count.multipliedReportingOverflow(by: degree)
    guard degree >= galoisKernelLaneCount, degree.isPowerOfTwo, !overflow, input.count == expectedCount else {
        return nil
    }
    return [UInt32](capacity: input.count) { output in
        // A buffer pointer for the output, not its span: each step writes the same column of every row into
        // uninitialized memory, which an OutputSpan's appends cannot express.
        output.withUnsafeMutableBufferPointer { out, initializedCount in
            galoisKernelLoop(
                out: UnsafeMutableRawBufferPointer(out), input: input.span, moduli: moduli.span, degree: degree,
                inverseElement: inverseElement)
            initializedCount = input.count
        }
    }
}

/// Writes the Galois transformation of `input` into `out`, as `applyGaloisCoeffSimd(_:degree:inverseElement:moduli:)`
/// returns it, after that function's bounds checks.
///
/// - Parameters:
///   - out: Room for `input.count` coefficients.
///   - input: The coefficients, `moduli.count` rows of `degree`.
///   - moduli: Each row's modulus.
///   - degree: The polynomial degree, a power of two from `galoisKernelLaneCount`.
///   - inverseElement: The Galois element's inverse mod `2 * degree`.
@inline(always)
private func galoisKernelLoop(
    out: UnsafeMutableRawBufferPointer, input: Span<UInt32>, moduli: Span<UInt32>, degree: Int, inverseElement: Int)
{
    typealias Lanes = SIMD4<UInt32>
    let degreeMask = degree &- 1, twiceDegreeMask = (degree &<< 1) &- 1
    let laneStride = MemoryLayout<UInt32>.stride
    var nextSource = 0
    for column in stride(from: 0, to: degree, by: galoisKernelLaneCount) {
        let source0 = nextSource, source1 = (source0 &+ inverseElement) & twiceDegreeMask
        let source2 = (source1 &+ inverseElement) & twiceDegreeMask
        let source3 = (source2 &+ inverseElement) & twiceDegreeMask
        nextSource = (source3 &+ inverseElement) & twiceDegreeMask
        let index0 = source0 & degreeMask, index1 = source1 & degreeMask
        let index2 = source2 & degreeMask, index3 = source3 & degreeMask
        // x^degree == -1, so sources at or past the degree are negated.
        let negationMask = Lanes(source0 >= degree ? .max : 0, source1 >= degree ? .max : 0,
                                 source2 >= degree ? .max : 0, source3 >= degree ? .max : 0)
        for rnsIndex in moduli.indices {
            let modulus = moduli[unchecked: rnsIndex]
            let rowBase = rnsIndex &* degree
            let position0 = rowBase &+ index0, position1 = rowBase &+ index1
            let position2 = rowBase &+ index2, position3 = rowBase &+ index3
            // Unchecked: every position is in the row, below `input.count`, which the caller checked.
            let value = Lanes(input[unchecked: position0], input[unchecked: position1], input[unchecked: position2],
                              input[unchecked: position3])
            // q - value is in [1, q]; the minimum with its wrapped difference maps q, from value 0, back to 0. The
            // select is bitwise on a UInt32 mask, not a `SIMDMask` built lane by lane, which compiles to branches.
            let modulusLanes = Lanes(repeating: modulus)
            let difference = modulusLanes &- value
            let negated = pointwiseMin(difference, difference &- modulusLanes)
            let result = (negated & negationMask) | (value & ~negationMask)
            let outputIndex = rowBase &+ column
            out.storeBytes(of: result, toByteOffset: outputIndex &* laneStride, as: Lanes.self)
        }
    }
}
