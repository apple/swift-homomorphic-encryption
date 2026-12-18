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

// The NTT core (module `NttCore`) compiled for AVX2 (the opt-in `SimdNtt` trait, x86_64): its target, columns of eight
// coefficients on the standard SIMD operations and a few immintrin.h intrinsics, and the entry points that run it.
//
// Swift has no per-function target attribute in the supported compilers, so Package.swift compiles this whole module
// for AVX2 with the trait, and the core is specialized here. Callers check the CPU before calling any function here.
// Keep scalar, generic and collection code that would not inline away out of this module: the standard-library
// specializations it would emit are weak symbols, which the linker may merge with the copies the rest of the program
// runs on any CPU. Weak symbols that name this module's own types (the core's specializations over its target) can
// come only from here, so none of them has another copy to merge with. Declare no type holding a vector here either:
// a type gets its value witnesses in the module that declares it, and those of a 32-byte one use
// `__swift_memcpy32_16`, a weak symbol every module with such a type defines. The columns are `SIMD8<Int32>`, whose
// witnesses are the standard library's.
//
// Package.swift compiles this module optimized in debug builds too, so the standard library's SIMD operations that
// are not transparent (`&+`, `&-`, `&*` and the comparisons of the concrete vector types) inline rather than stay
// calls to copies emitted here as weak symbols.

// Only with the trait, which compiles this module for AVX2: without it the intrinsics would be out-of-line calls.
#if SimdNtt && arch(x86_64)
package import NttCore
import _Builtin_intrinsics.intel

/// Eight 32-bit lanes: the target's column.
typealias Int32x8 = SIMD8<Int32>
/// The vector the AVX2 intrinsics take and return: 256 bits with no lane type, C's `__m256i`, which Swift imports as
/// `SIMD4<Int64>`.
typealias Avx2Vector = SIMD4<Int64>

/// Bits a 64-bit lane shifts right by to drop the 31 fraction bits of a rounding doubling high product.
private let roundingShiftCount = UInt64(31)
/// Bits a 64-bit lane shifts left by to move the same product's 32 result bits to its high word.
private let highWordShiftCount = UInt64(1)
/// Bits a 64-bit lane shifts left, then right, by to sign-extend its low word.
private let wordShiftCount = Int64(UInt32.bitWidth)
/// `2^30`, the rounding term of `(a * b + 2^30) >> 31`.
private let roundingTerm = Int64(1) << 30

/// The odd 32-bit lanes, which hold the high words of the 64-bit lanes.
///
/// A computed property, so each use is a constant: as a global, its lazy initialization would put a `swift_once`
/// check in the loops and make the blends variable (`vblendvps`) instead of immediate (`vpblendd`).
private var oddLanes: SIMDMask<SIMD8<Int32>> {
    @inline(always) get {
        SIMDMask(SIMD8<Int32>(0, -1, 0, -1, 0, -1, 0, -1))
    }
}

/// Internal rather than private, as are the `Int32x8` and `Avx2Vector` aliases these use: the file's functions use
/// these, and `NttAvx2` is this one file, so internal reaches no further.
extension Int32x8 {
    /// The same bits, as the vector the AVX2 intrinsics take.
    @inline(always)
    var bitPattern: Avx2Vector {
        unsafeBitCast(self, to: Avx2Vector.self)
    }

    /// Creates the lanes from an AVX2 intrinsic's vector, the same bits.
    ///
    /// - Parameter vector: The intrinsic's vector.
    @inline(always)
    init(bitPattern vector: Avx2Vector) {
        self = unsafeBitCast(vector, to: Int32x8.self)
    }
}

/// Returns each odd lane of `vector` in itself and the even lane below it (`vpshufd`).
@inline(always)
private func oddLanesDown(_ vector: Int32x8) -> Int32x8 {
    Int32x8(vector[1], vector[1], vector[3], vector[3], vector[5], vector[5], vector[7], vector[7])
}

/// Returns the even lanes of `vector`, then the odd ones (`vpermd`).
@inline(always)
private func evenLanesFirst(_ vector: Int32x8) -> Int32x8 {
    Int32x8(vector[0], vector[2], vector[4], vector[6], vector[1], vector[3], vector[5], vector[7])
}

/// Returns the lanes of `vector`'s two 128-bit halves interleaved, `evenLanesFirst`'s inverse (`vpermd`).
@inline(always)
private func halvesInterleaved(_ vector: Int32x8) -> Int32x8 {
    Int32x8(vector[0], vector[4], vector[1], vector[5], vector[2], vector[6], vector[3], vector[7])
}

/// Returns the low or high 128-bit halves of `lhs` and `rhs`, side by side: Swift SIMD lane picks, which LLVM compiles
/// to `vperm2i128` (a macro, its selector an immediate).
@inline(always)
private func halves(_ lhs: Int32x8, _ rhs: Int32x8, high: Bool) -> Int32x8 {
    let first = high ? 4 : 0
    return Int32x8(lhs[first], lhs[first + 1], lhs[first + 2], lhs[first + 3],
                   rhs[first], rhs[first + 1], rhs[first + 2], rhs[first + 3])
}

/// Returns 32- or 64-bit lanes of `lhs` and `rhs` interleaved within each 128-bit half (`vpunpck*`). Intrinsics, which
/// LLVM would otherwise merge with the lane picks around them into longer shuffle sequences.
@inline(always)
private func unpacked(_ lhs: Int32x8, _ rhs: Int32x8, high: Bool, wide: Bool) -> Int32x8 {
    let lhs = lhs.bitPattern, rhs = rhs.bitPattern
    let unpacked = switch (high, wide) {
    case (false, false): _mm256_unpacklo_epi32(lhs, rhs)
    case (true, false): _mm256_unpackhi_epi32(lhs, rhs)
    case (false, true): _mm256_unpacklo_epi64(lhs, rhs)
    case (true, true): _mm256_unpackhi_epi64(lhs, rhs)
    }
    return Int32x8(bitPattern: unpacked)
}

/// Transposes four rows within each 128-bit half: lane k of row j becomes lane j of row k, in each half.
@inline(always)
private func transposedHalves(_ rows: InlineArray<4, Int32x8>) -> InlineArray<4, Int32x8> {
    let low01 = unpacked(rows[0], rows[1], high: false, wide: false)
    let high01 = unpacked(rows[0], rows[1], high: true, wide: false)
    let low23 = unpacked(rows[2], rows[3], high: false, wide: false)
    let high23 = unpacked(rows[2], rows[3], high: true, wide: false)
    return [unpacked(low01, low23, high: false, wide: true), unpacked(low01, low23, high: true, wide: true),
            unpacked(high01, high23, high: false, wide: true), unpacked(high01, high23, high: true, wide: true)]
}

/// The NTT core's AVX2 target: columns of eight coefficients with the vector columns' operators (`NttVectorColumn`),
/// other standard SIMD operations, and intrinsics for the instructions those do not compile to.
package enum Avx2NttTarget: NttTarget {
    package typealias Scalar = UInt32
    package typealias Column = SIMD8<Int32>

    /// `false`: a three-stage pass is three emulated multiplies deep per row, so one iteration's chain does not
    /// overlap the next's, while a stage's short iterations do.
    package static var mergesStages: Bool {
        false
    }

    /// 3: the single stages need a distance of a whole column.
    package static var smallStageCount: Int {
        3
    }

    /// `true`: `reduceOnce` is two instructions, a lazy reduction an emulated multiply.
    package static var reducesEveryInverseSum: Bool {
        true
    }

    /// `sum - q` with the sign of `sum` (`vpsignd`), 0 for 0: in `(-q, q)` for `sum` in `(-2q, 2q)`, not `-2q`. Enough
    /// here: the twiddle products are Barrett's, in `(-q, q)`, so no sum of two reduced coefficients reaches `-2q`.
    @inline(always)
    package static func reduceOnce(_ sum: Column, modulus: NttLaneModulus<UInt32>) -> Column {
        let signedModulus = _mm256_sign_epi32(broadcast(modulus.value).bitPattern, sum.bitPattern)
        return sum &- Int32x8(bitPattern: signedModulus)
    }

    /// Even and odd lanes from separate `vpmuldq` (products of sign-extended words), blended: AVX2 has no 32-bit
    /// rounding doubling high multiply (`vpmulhrsw` is 16-bit).
    @inline(always)
    package static func roundingDoublingHigh(_ lhs: Column, _ rhs: Column) -> Column {
        let round = SIMD4<Int64>(repeating: roundingTerm)
        let evenProducts = signExtendedLowWords(lhs) &* signExtendedLowWords(rhs)
        // The odd lanes moved down by a lane pick (`vpshufd`), not a 64-bit shift: LLVM reads `vpmuldq` of shifted
        // lanes as a 64-bit multiply and expands it into three `vpmuludq`.
        let oddProducts = signExtendedLowWords(oddLanesDown(lhs)) &* signExtendedLowWords(oddLanesDown(rhs))
        // The same bits as unsigned lanes, for logical shifts: `init(truncatingIfNeeded:)` is a generic lane loop, not
        // transparent.
        let even = unsafeBitCast(evenProducts &+ round, to: SIMD4<UInt64>.self) &>> roundingShiftCount
        let odd = unsafeBitCast(oddProducts &+ round, to: SIMD4<UInt64>.self) &<< highWordShiftCount
        // Both as 32-bit lanes, the same bits again: `even` holds the even lanes' results in its low words, `odd` the
        // odd lanes' in its high words, and the blend takes each from its own.
        return unsafeBitCast(even, to: Int32x8.self)
            .replacing(with: unsafeBitCast(odd, to: Int32x8.self), where: oddLanes)
    }

    /// Returns the low word of every 64-bit lane of `vector`, sign-extended: `vpmuldq`'s operand. The lanes as 64-bit
    /// ones (`bitPattern`, the same bits) for the 64-bit shifts.
    @inline(always)
    private static func signExtendedLowWords(_ vector: Int32x8) -> SIMD4<Int64> {
        (vector.bitPattern &<< wordShiftCount) &>> wordShiftCount
    }

    /// `vpminud`, which keeps LLVM from splitting the minimum across a preceding 128-bit half swap (as it does a
    /// compare and select). `pointwiseMin` compiles to it, but leaves its specialization out of line, a weak symbol.
    @inline(always)
    package static func unsignedMinimum(_ lhs: Column, _ rhs: Column) -> Column {
        Int32x8(bitPattern: _mm256_min_epu32(lhs.bitPattern, rhs.bitPattern))
    }

    // Array literals throughout, not `InlineArray`'s closure initializer: its specializations over `SIMD8<Int32>`
    // are weak symbols that other modules can emit too (see the file comment).

    /// Four loads; a transpose within each 128-bit half leaves the even groups in the low half and the odd ones in
    /// the high half, which `vpermd` interleaves.
    @inline(always)
    package static func loadGroupsOfFour(_ data: borrowing MutableRawSpan, from start: Int) -> InlineArray<4, Column> {
        let columns = transposedHalves([row(0, of: data, from: start), row(1, of: data, from: start),
                                        row(2, of: data, from: start), row(3, of: data, from: start)])
        return [halvesInterleaved(columns[0]), halvesInterleaved(columns[1]),
                halvesInterleaved(columns[2]), halvesInterleaved(columns[3])]
    }

    /// `loadGroupsOfFour` undone: the halves apart (`vpermd`), the transpose within each half, then four stores.
    @inline(always)
    package static func storeGroupsOfFour(_ columns: InlineArray<4, Column>, to data: inout MutableRawSpan,
                                          at start: Int)
    {
        let rows = transposedHalves([evenLanesFirst(columns[0]), evenLanesFirst(columns[1]),
                                     evenLanesFirst(columns[2]), evenLanesFirst(columns[3])])
        for row in rows.indices {
            store(rows[row], to: &data, at: start &+ row &* laneCount)
        }
    }

    /// Returns row `row` of the rows of eight coefficients from coefficient `start` on.
    @inline(always)
    private static func row(_ row: Int, of data: borrowing MutableRawSpan, from start: Int) -> Int32x8 {
        load(Int32x8.self, from: data, at: start &+ row &* laneCount)
    }

    /// Eight loads, then the 8x8 transpose: lane k of row j becomes lane j of row k.
    @inline(always)
    package static func loadGroupsOfEight(_ data: borrowing MutableRawSpan, from start: Int) -> InlineArray<8, Column> {
        transposed([row(0, of: data, from: start), row(1, of: data, from: start), row(2, of: data, from: start),
                    row(3, of: data, from: start), row(4, of: data, from: start), row(5, of: data, from: start),
                    row(6, of: data, from: start), row(7, of: data, from: start)])
    }

    /// The 8x8 transpose, its own inverse, then eight stores.
    @inline(always)
    package static func storeGroupsOfEight(_ columns: InlineArray<8, Column>, to data: inout MutableRawSpan,
                                           at start: Int)
    {
        let rows = transposed(columns)
        for row in rows.indices {
            store(rows[row], to: &data, at: start &+ row &* laneCount)
        }
    }

    /// The 8x8 transpose: the 4x4 transposes within each 128-bit half, then the halves.
    @inline(always)
    private static func transposed(_ rows: InlineArray<8, Int32x8>) -> InlineArray<8, Column> {
        let top = transposedHalves([rows[0], rows[1], rows[2], rows[3]])
        let bottom = transposedHalves([rows[4], rows[5], rows[6], rows[7]])
        return [halves(top[0], bottom[0], high: false), halves(top[1], bottom[1], high: false),
                halves(top[2], bottom[2], high: false), halves(top[3], bottom[3], high: false),
                halves(top[0], bottom[0], high: true), halves(top[1], bottom[1], high: true),
                halves(top[2], bottom[2], high: true), halves(top[3], bottom[3], high: true)]
    }
}

/// Runs the forward NTT of `data` in place in code compiled for AVX2, inputs and outputs in `[0, q)`.
///
/// - Precondition: An AVX2 CPU.
/// - Parameters:
///   - data: The bytes of `tables.degree` UInt32 coefficients mod the tables' modulus.
///   - tables: `Avx2NttTarget`'s tables.
/// - Returns: `false`, leaving `data` untouched, unless `data` holds `tables.degree` coefficients.
package func forwardNttAvx2(_ data: inout MutableRawSpan, tables: NttTransformTables<Avx2NttTarget>) -> Bool {
    NttCore.forward(&data, tables: tables)
}

/// Runs the inverse NTT of `data` in place in code compiled for AVX2, including the scaling by the inverse of the
/// degree, inputs and outputs in `[0, q)`.
///
/// - Precondition: An AVX2 CPU.
/// - Parameters:
///   - data: The bytes of `tables.degree` UInt32 coefficients mod the tables' modulus.
///   - tables: `Avx2NttTarget`'s tables.
/// - Returns: `false`, leaving `data` untouched, unless `data` holds `tables.degree` coefficients.
package func inverseNttAvx2(_ data: inout MutableRawSpan, tables: NttTransformTables<Avx2NttTarget>) -> Bool {
    NttCore.inverse(&data, tables: tables)
}
#endif
