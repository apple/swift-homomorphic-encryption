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

// The NTT core for b-bit coefficients (UInt32 or UInt64) mod moduli below 2^(b-2): a generic stage plan, with lazy
// bounds, 3-stage passes, single stages and the inverse's scaled last stage. It's written once in plain Swift
// that auto-vectorizes.
//
// A target lives in the module that further specializes it: HomomorphicEncryption for every build (portable, UInt64
// and NEON), and `NttAvx2` (with the `SimdNtt` trait). Hence inlinable package code in a module both import, which
// sits below `NttAvx2` in the dependency graph so it can be specialized.
//
// The core arithmetic uses: signed coefficients in (-q, q), Barrett multiplication by a rounded factor
// `round(w * 2^(b-1) / q)` through rounding doubling high multiplies, and lazy Barrett reductions with bounds tracked
// from the modulus. See Algorithms 3 and 10 of <https://eprint.iacr.org/2021/986> (and bounds in Corollary 2 and
// Fact 2). Note: A target may multiply twiddles into [-q, q) instead (`NttColumns.multiplyTwiddle`): the bound tracking
// allows magnitudes up to its limit (inclusive), and `signedToRemainder` takes [-q, q) and [-2q, 2q).
//
// Constant time: in the source, branches, loop bounds and memory accesses depend only on the degree and the modulus,
// public parameters, never on the coefficients: the reductions are chosen by bound tracking from the modulus, and every
// conditional subtraction is an unsigned minimum (`NttColumns.unsignedMinimum`). On the NEON and AVX2 columns that is
// one instruction (`umin`, `vpminud`); on scalar columns it is `min`, which the compiler could lower to a branch. A
// disassembly scan of common architecture targets found selects only.
//
// The stages read and write without bounds checks (`unsafeLoad(fromUncheckedByteOffset:)`,
// `unsafeLoadUnaligned(fromUncheckedByteOffset:)` and `storeBytes(of:toUncheckedByteOffset:)`). `forward` and
// `inverse` are the only entry points. They take a target's tables (`NttTransformTables`), which exist only for a
// target the core takes (so a column holds `laneCount` coefficients) and hold `degree` entries each, and check that
// the data holds `degree` entries too. Every offset the stages compute stays below `degree`, so the wrapping offset
// arithmetic never wraps: byte offsets stay below `degree * entryByteCount`, the size of the data and of each table.
//
// The stages are internal. The column accessors (`NttColumns.load` and `store`, and the group loads and stores) are
// package-visible: the stages call them, and so do the targets' group loads and stores.
//
// Code-gen notes:
// - Every loop the vectorizer should take reads and writes the coefficients through one span at offsets computed with
//   wrapping arithmetic: overflow-checked index arithmetic (`p[k * t + j]`) would keep the loops scalar.
// - The single stages' distance reaches the loop as a run-time value: with a literal distance below 16 LLVM unrolls
//   the inner loop fully, and the SLP vectorizer then leaves the 64-bit high multiplies scalar. The fused smallest
//   distances have their own loops, which vectorize across groups with interleaved loads.
// - The stages are chosen by constant flags, one specialized loop per choice: flags read inside a loop would lead LLVM
//   to compute every reduction and select the results.

public import ModularArithmetic

/// The NTT core's entry points and stages, generic over the module that specializes them.
@usableFromInline
package enum NttCore {
    /// Rows of a 3-stage pass: one per point of its radix-8 butterfly.
    @usableFromInline static let mergedRowCount = 8

    /// Stages per 3-stage pass.
    @inlinable static var mergedStageCount: Int {
        mergedRowCount.trailingZeroBitCount
    }

    /// The numbers of smallest-distance stages that a target may fuse.
    @usableFromInline static let smallStageCounts = 2...3

    /// Returns whether `Target`'s transforms of degree `degree` fuse the smallest-distance stages: always for columns
    /// wider than one coefficient and from `2 << smallStageCount`, a block of them and one stage more for the others.
    @inlinable
    @inline(always)
    static func fusesSmallStages<Target: NttTarget>(_: Target.Type, degree: Int) -> Bool {
        Target.laneCount > 1 || degree >= 2 << Target.smallStageCount
    }

    /// Returns whether `Target`'s settings fit the core: a power-of-two lane count, 2 or 3 fused small stages (so the
    /// single stages' smallest distance is at least a column), merged rows a power of two of at least a column apart,
    /// and columns of `laneCount` entries, which the stages' unchecked loads and stores rely on. Lax: the
    /// specializations check more stringent limits of their own (`takes(_:degree:modulus:)`, the targets' modulus
    /// limits and minimum degrees, the kernels' CPU checks).
    ///
    /// The single-entry loads of `twiddle(_:in:at:)` need no check: every target's `Scalar` is UInt32 or UInt64, whose
    /// signed scalar has its size.
    @inlinable
    @inline(always)
    package static func takes<Target: NttTarget>(_: Target.Type) -> Bool {
        Target.laneCount.isPowerOfTwo
            && smallStageCounts.contains(Target.smallStageCount) && Target.laneCount <= 1 << Target.smallStageCount
            && Target.mergedMinimumRowDistance >= Target.laneCount && Target.mergedMinimumRowDistance.isPowerOfTwo
            && MemoryLayout<Target.Column>.size == Target.laneCount * Target.entryByteCount
    }

    /// Returns whether `Target` runs degree `degree` mod `modulus`: one the core takes (`takes(_:)`), from
    /// `Target.minimumDegree`, a power of two, and an odd modulus with `2n < q` (an NTT prime is 1 mod 2n) below
    /// `Target.modulusLimit`, which bounds the degree to `2^(b-4)` for b-bit coefficients.
    @inlinable
    @inline(always)
    package static func takes<Target: NttTarget>(_: Target.Type, degree: Int, modulus: UInt64) -> Bool {
        takes(Target.self) && degree >= Target.minimumDegree && degree.isPowerOfTwo && modulus & 1 == 1
            && modulus > 2 * UInt64(degree) && modulus < Target.modulusLimit
    }

    /// Returns `round(w * 2^(b-1) / q)` from the context's `floor(w * 2^b / q)`, for b-bit `Scalar`: `(f + 1) >> 1`,
    /// without overflow.
    @inlinable
    @inline(always)
    static func roundedFactor<Scalar: CoreScalarType>(_ factor: Scalar) -> Scalar {
        (factor &>> 1) &+ (factor & 1)
    }

    /// Runs the forward NTT of `data` in place, inputs and outputs in `[0, q)`.
    ///
    /// - Parameters:
    ///   - data: The bytes of `tables.degree` coefficients mod the tables' modulus.
    ///   - tables: `Target`'s tables.
    /// - Returns: `false`, leaving `data` untouched, unless `data` holds `tables.degree` coefficients.
    @inlinable
    @inline(always)
    package static func forward<Target: NttTarget>(_ data: inout MutableRawSpan,
                                                   tables: NttTransformTables<Target>) -> Bool
    {
        let degree = tables.degree
        guard data.byteCount == degree * Target.entryByteCount else {
            return false
        }
        let twiddles = (tables.forward.roots.span.bytes, tables.forward.factors.span.bytes)
        if fusesSmallStages(Target.self, degree: degree) {
            forwardTransform(Target.self, &data, twiddles: twiddles, degree: degree, modulus: tables.modulus)
        } else {
            forwardSingleStages(Target.self, &data, twiddles: twiddles, degree: degree, modulus: tables.modulus)
        }
        return true
    }

    /// Runs the inverse NTT of `data` in place, including the scaling by the inverse of the degree, inputs and outputs
    /// in `[0, q)`.
    ///
    /// - Parameters:
    ///   - data: The bytes of `tables.degree` coefficients mod the tables' modulus.
    ///   - tables: `Target`'s tables.
    /// - Returns: `false`, leaving `data` untouched, unless `data` holds `tables.degree` coefficients.
    @inlinable
    @inline(always)
    package static func inverse<Target: NttTarget>(_ data: inout MutableRawSpan,
                                                   tables: NttTransformTables<Target>) -> Bool
    {
        let degree = tables.degree
        guard data.byteCount == degree * Target.entryByteCount else {
            return false
        }
        let twiddles = (tables.inverse.roots.span.bytes, tables.inverse.factors.span.bytes)
        if fusesSmallStages(Target.self, degree: degree) {
            inverseTransform(Target.self, &data, twiddles: twiddles, degree: degree, modulus: tables.modulus,
                             scale: tables.scale)
        } else {
            inverseSingleStages(Target.self, &data, twiddles: twiddles, degree: degree, modulus: tables.modulus,
                                scale: tables.scale)
        }
        return true
    }
}
