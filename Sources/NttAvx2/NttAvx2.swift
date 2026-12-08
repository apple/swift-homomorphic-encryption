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

// The SIMD NTT kernel's AVX2 build (the opt-in `SimdNtt` trait, x86_64), in Swift over immintrin.h intrinsics, for
// 32-bit moduli below `avx2NttModulusLimit`:
// - Unsigned lanes and Shoup's multiplication, the high halves from separate vpmuludq. See Algorithm 3 of
//   <https://arxiv.org/abs/1205.2926>. No reductions between passes: the butterflies keep [0, 4q) and [0, 2q).
// - One stage per pass (16 registers would spill eight rows).
// - The stages below 8 lanes on transposed 64-coefficient blocks.
//
// Swift has no per-function target attribute in the supported compilers, so Package.swift compiles this whole module
// for AVX2 with the trait. Callers check the CPU before calling any function here; only the accessors of
// `avx2NttMinimumDegree` and `avx2NttModulusLimit`, which hold no vector code, run on any CPU. Keep scalar, generic and
// collection code that would not inline away out of this module: the standard-library specializations it would emit
// are weak symbols, which the linker may merge with the copies the rest of the program runs on any CPU. So the tail
// table is built in HomomorphicEncryption, from `Avx2NttLayout`; the entry points' span accessors inline completely.
//
// The stages read and write the coefficients through one mutable raw span and the tables through raw spans, by
// coefficient index, without bounds checks: every index is inside the degree and the tables the entry guard checks.
// The spans are parameters: `Transform` and `Twiddles` hold only indices and constants, as a struct could hold a span
// only with the experimental `Lifetimes` feature and the underscored `@_lifetime` attribute. `@inline(always)` helpers
// keep each stage one loop with its rows in registers and `inverse` folded.
//
// Branches, loop bounds and memory accesses depend only on the degree and the modulus, never on the coefficients.

#if arch(x86_64)
/// Smallest degree the AVX2 kernel takes: its last stages run on 64-coefficient blocks of eight 8-lane rows.
package let avx2NttMinimumDegree = 64

/// Bound on the moduli: the unsigned lanes hold `4 q`.
package let avx2NttModulusLimit: UInt64 = 1 << 30
#endif

// Only with the trait, which compiles this module for AVX2: without it the intrinsics would be out-of-line calls.
#if SimdNtt && arch(x86_64)
import _Builtin_intrinsics.intel
import ModularArithmetic

typealias UInt32x8 = SIMD8<UInt32>
/// The vector the AVX2 intrinsics take and return: 256 bits with no lane type, C's `__m256i`, which Swift imports as
/// `SIMD4<Int64>`.
typealias Avx2Vector = SIMD4<Int64>

/// The AVX2 kernel's block and tail-table layout, which `Avx2NttKernel.tailTable` in HomomorphicEncryption
/// also builds from.
package enum Avx2NttLayout {
    /// Lanes of one vector of 32-bit coefficients, and rows of a transposed block.
    package static let laneCount = UInt32x8.scalarCount
    /// Coefficients of a transposed block: eight 8-lane rows.
    package static let blockCoefficientCount = avx2NttMinimumDegree
    /// Groups at distance 4 per block, `blockCoefficientCount / (2 * 4)`: one vector, lane j holding group j.
    package static let distance4GroupCount = blockCoefficientCount / (2 * 4)
    /// Groups at distance 2 per block, `blockCoefficientCount / (2 * 2)`: two vectors, lane j of vector h holding group
    /// `2j + h`.
    package static let distance2GroupCount = blockCoefficientCount / (2 * 2)
    /// Groups at distance 1 per block, `blockCoefficientCount / 2`: four vectors, lane j of vector p holding group
    /// `4j + p`.
    package static let distance1GroupCount = blockCoefficientCount / 2
    /// Where a block's tail entries hold the distance-2 twiddles, their factors, the distance-1 twiddles and theirs.
    package static let tailRoots2 = 0
    package static let tailFactors2 = tailRoots2 + distance2GroupCount
    package static let tailRoots1 = tailFactors2 + distance2GroupCount
    package static let tailFactors1 = tailRoots1 + distance1GroupCount
    /// Tail entries per block.
    package static let tailBlockEntryCount = tailFactors1 + distance1GroupCount
}

private typealias Layout = Avx2NttLayout

// MARK: Lane arithmetic

/// Bits a 64-bit lane shifts right by to bring its high 32-bit word down.
private let wordBitCount = Int32(UInt32.bitWidth)

/// The odd 32-bit lanes, which hold the high words of the 64-bit lanes.
private let oddLanes = SIMDMask(SIMD8<Int32>(0, -1, 0, -1, 0, -1, 0, -1))

/// Internal rather than private, as are the `UInt32x8` and `Avx2Vector` aliases these use: the file's free functions
/// use these, and `NttAvx2` is this one file, so internal reaches no further.
extension UInt32x8 {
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
        self = unsafeBitCast(vector, to: UInt32x8.self)
    }

    /// Returns the high half of each lane's 32 x 32-bit product with `other`: even and odd lanes from separate
    /// vpmuludq, blended.
    ///
    /// - Parameter other: The other factors.
    /// - Returns: Each lane's 64-bit product shifted right by 32 bits.
    @inline(always)
    func multiplyHigh(_ other: UInt32x8) -> UInt32x8 {
        let even = _mm256_srli_epi64(_mm256_mul_epu32(bitPattern, other.bitPattern), wordBitCount)
        let odd = _mm256_mul_epu32(_mm256_srli_epi64(bitPattern, wordBitCount),
                                   _mm256_srli_epi64(other.bitPattern, wordBitCount))
        return UInt32x8(bitPattern: even).replacing(with: UInt32x8(bitPattern: odd), where: oddLanes)
    }

    /// Returns `self - bound` in the lanes where `self >= bound`, for `self < 2 * bound`, as ModularArithmetic's
    /// `subtractIfExceeds` does.
    @inline(always)
    func subtractIfExceeds(_ bound: UInt32) -> UInt32x8 {
        // The intrinsic emits vpminud directly, which keeps LLVM from splitting it across a preceding 128-bit half swap
        // (as it does a compare and select).
        UInt32x8(bitPattern: _mm256_min_epu32(bitPattern, (self &- bound).bitPattern))
    }
}

/// The modulus and its double, which the butterflies' `[0, 2q)` and `[0, 4q)` bounds use.
private struct LaneModulus {
    let value: UInt32
    let doubled: UInt32

    @inline(always)
    init(_ modulus: UInt32) {
        self.value = modulus
        // Below `avx2NttModulusLimit` (2^30), which the entry guard checks, so this does not wrap.
        self.doubled = modulus << 1
    }
}

/// Runs the forward butterfly, from `x` and `y` in `[0, 4q)` to `[0, 4q)`.
@inline(always)
private func forwardButterfly(_ x: inout UInt32x8, _ y: inout UInt32x8, _ twiddle: SimdMultiplyConstantModulus,
                              _ modulus: LaneModulus)
{
    let reduced = x.subtractIfExceeds(modulus.doubled)
    let product = twiddle.multiplyModLazy(y)
    x = reduced &+ product
    // `reduced + 2q` first, off the critical path through the product; LLVM does not reassociate it here.
    y = (reduced &+ modulus.doubled) &- product
}

/// Runs the inverse butterfly, from `[0, 2q)` to `[0, 2q)`.
@inline(always)
private func inverseButterfly(_ x: inout UInt32x8, _ y: inout UInt32x8, _ twiddle: SimdMultiplyConstantModulus,
                              _ modulus: LaneModulus)
{
    let difference = x &+ modulus.doubled &- y
    x = (x &+ y).subtractIfExceeds(modulus.doubled)
    y = twiddle.multiplyModLazy(difference)
}

/// Runs the forward or inverse butterfly; `inverse` is a literal at every call.
@inline(always)
private func butterfly(
    _ x: inout UInt32x8,
    _ y: inout UInt32x8,
    _ twiddle: SimdMultiplyConstantModulus,
    _ modulus: LaneModulus,
    inverse: Bool)
{
    if inverse {
        inverseButterfly(&x, &y, twiddle, modulus)
    } else {
        forwardButterfly(&x, &y, twiddle, modulus)
    }
}

// MARK: Lane storage and twiddles

/// Bytes of one coefficient or table entry.
private let coefficientByteCount = MemoryLayout<UInt32>.stride

/// The twiddle tables' bytes: the roots, and their factors, read at the same index.
private typealias TwiddleTables = (roots: RawSpan, factors: RawSpan)

/// Every table the kernel reads: the twiddle tables, and the tail table of the stages below 8 lanes.
private typealias Tables = (twiddles: TwiddleTables, tail: RawSpan)

// The loads and stores skip bounds checks and wrap their byte offsets: `avx2KernelTakes` checks the degree and every
// table's size at entry, so each index the stages compute is inside them.

@inline(always)
private func load(_ data: borrowing MutableRawSpan, _ index: Int) -> UInt32x8 {
    data.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* coefficientByteCount, as: UInt32x8.self)
}

@inline(always)
private func load(_ table: RawSpan, _ index: Int) -> UInt32x8 {
    table.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* coefficientByteCount, as: UInt32x8.self)
}

@inline(always)
private func tableEntry(_ table: RawSpan, _ index: Int) -> UInt32 {
    table.unsafeLoad(fromUncheckedByteOffset: index &* coefficientByteCount, as: UInt32.self)
}

@inline(always)
private func store(_ data: inout MutableRawSpan, _ index: Int, _ lanes: UInt32x8) {
    data.storeBytes(of: lanes, toUncheckedByteOffset: index &* coefficientByteCount, as: UInt32x8.self)
}

/// A lane counterpart of `MultiplyConstantModulus<UInt32>`: a twiddle and its Shoup factor (the table's own
/// `floor(w * 2^32 / q)`), in every lane or one per lane, and the modulus.
private struct SimdMultiplyConstantModulus {
    let multiplicand: UInt32x8
    let factor: UInt32x8
    let modulus: UInt32

    /// Returns `w * rhs mod q` in `[0, 2q)` for any 32-bit `rhs` (Shoup's multiplication), as
    /// `MultiplyConstantModulus.multiplyModLazy` does.
    @inline(always)
    func multiplyModLazy(_ rhs: UInt32x8) -> UInt32x8 {
        multiplicand &* rhs &- factor.multiplyHigh(rhs) &* modulus
    }
}

/// In an extension, so the memberwise `init(multiplicand:factor:modulus:)` stays synthesized.
extension SimdMultiplyConstantModulus {
    /// Creates the multiplication by `constant` in every lane.
    @inline(always)
    init(repeating constant: MultiplyConstantModulus<UInt32>) {
        self.init(
            multiplicand: UInt32x8(repeating: constant.multiplicand),
            factor: UInt32x8(repeating: constant.factor),
            modulus: constant.modulus)
    }
}

/// A stage's view of the Swift NTT's twiddle tables: reads take indices from `start`, so a stage counts its twiddles
/// from 0. Every read takes the tables themselves as `TwiddleTables`.
private struct Twiddles {
    /// The table index of the stage's first twiddle, as `NttTableLayout` gives it; 0 reads the tables as they are.
    let start: Int
    /// The tables' modulus, which every twiddle read carries.
    let modulus: UInt32

    /// Returns the view whose twiddles start `offset` entries after this one's.
    ///
    /// - Parameter offset: The entries to skip, such as `NttTableLayout.inverseOffset(degree:distance:)` of a stage.
    /// - Returns: The view starting at `start + offset`.
    @inline(always)
    func advanced(by offset: Int) -> Twiddles {
        Twiddles(start: start &+ offset, modulus: modulus)
    }

    /// Returns twiddle `index` in every lane.
    @inline(always)
    func broadcast(_ index: Int, _ tables: TwiddleTables) -> SimdMultiplyConstantModulus {
        let position = start &+ index
        return SimdMultiplyConstantModulus(
            multiplicand: UInt32x8(repeating: tableEntry(tables.roots, position)),
            factor: UInt32x8(repeating: tableEntry(tables.factors, position)),
            modulus: modulus)
    }

    /// Returns twiddles `index..<index + laneCount`, one per lane.
    @inline(always)
    func lanes(_ index: Int, _ tables: TwiddleTables) -> SimdMultiplyConstantModulus {
        let position = start &+ index
        return SimdMultiplyConstantModulus(
            multiplicand: load(tables.roots, position),
            factor: load(tables.factors, position),
            modulus: modulus)
    }
}

// MARK: Tail table (stages below 8 lanes)

/// Returns the entries of the tail table for `degree`.
///
/// - Parameter degree: The polynomial degree, a multiple of `Avx2NttLayout.blockCoefficientCount`.
/// - Returns: The number of entries.
package func avx2NttTailCount(degree: Int) -> Int {
    Layout.tailBlockEntryCount * (degree / Layout.blockCoefficientCount)
}

// MARK: Stages

/// The operands every stage shares, besides the coefficients and the tables.
private struct Transform {
    let degree: Int
    let modulus: LaneModulus
    let twiddles: Twiddles
}

/// Runs one forward stage with `distance >= laneCount`: one 8-lane vector per row per step.
@inline(always)
private func forwardStage(
    _ data: inout MutableRawSpan,
    _ tables: Tables,
    _ transform: Transform,
    groupCount: Int,
    distance: Int)
{
    for group in 0..<groupCount {
        let twiddle = transform.twiddles.broadcast(groupCount &+ group, tables.twiddles)
        let xRow = 2 &* group &* distance, yRow = xRow &+ distance
        for offset in stride(from: 0, to: distance, by: Layout.laneCount) {
            var x = load(data, xRow &+ offset), y = load(data, yRow &+ offset)
            forwardButterfly(&x, &y, twiddle, transform.modulus)
            store(&data, xRow &+ offset, x)
            store(&data, yRow &+ offset, y)
        }
    }
}

/// Runs one inverse stage with `distance >= laneCount`, from `transform`'s twiddles on.
@inline(always)
private func inverseStage(
    _ data: inout MutableRawSpan,
    _ tables: Tables,
    _ transform: Transform,
    groupCount: Int,
    distance: Int)
{
    for group in 0..<groupCount {
        let twiddle = transform.twiddles.broadcast(group, tables.twiddles)
        let xRow = 2 &* group &* distance, yRow = xRow &+ distance
        for offset in stride(from: 0, to: distance, by: Layout.laneCount) {
            var x = load(data, xRow &+ offset), y = load(data, yRow &+ offset)
            inverseButterfly(&x, &y, twiddle, transform.modulus)
            store(&data, xRow &+ offset, x)
            store(&data, yRow &+ offset, y)
        }
    }
}

/// Runs the inverse's last stage: each pair's sum scaled by `inverseDegree` and difference by `inverseDegreeRoot`, to
/// `[0, q)`.
@inline(always)
private func inverseLastStage(
    _ data: inout MutableRawSpan,
    _ transform: Transform,
    inverseDegree: SimdMultiplyConstantModulus,
    inverseDegreeRoot: SimdMultiplyConstantModulus)
{
    let modulus = transform.modulus, halfDegree = transform.degree >> 1
    let xRow = 0, yRow = halfDegree
    for offset in stride(from: 0, to: halfDegree, by: Layout.laneCount) {
        let x = load(data, xRow &+ offset), y = load(data, yRow &+ offset)
        let sum = x &+ y, difference = x &+ modulus.doubled &- y
        let scaledSum = inverseDegree.multiplyModLazy(sum)
        let scaledDifference = inverseDegreeRoot.multiplyModLazy(difference)
        store(&data, xRow &+ offset, scaledSum.subtractIfExceeds(modulus.value))
        store(&data, yRow &+ offset, scaledDifference.subtractIfExceeds(modulus.value))
    }
}

// MARK: Transposed 64-coefficient blocks of 8-lane rows

/// A 64-coefficient block's eight 8-lane rows, as named values.
private struct Rows8 {
    var row0, row1, row2, row3, row4, row5, row6, row7: UInt32x8

    /// Returns the rows with `body` applied to each.
    @inline(always)
    func map(_ body: (UInt32x8) -> UInt32x8) -> Rows8 {
        Rows8(row0: body(row0), row1: body(row1), row2: body(row2), row3: body(row3), row4: body(row4),
              row5: body(row5), row6: body(row6), row7: body(row7))
    }
}

/// Returns the 64 coefficients from `start` in order as 8 rows.
@inline(always)
private func loadBlock(_ data: borrowing MutableRawSpan, _ start: Int) -> Rows8 {
    let laneCount = Layout.laneCount
    return Rows8(
        row0: load(data, start), row1: load(data, start &+ laneCount), row2: load(data, start &+ 2 &* laneCount),
        row3: load(data, start &+ 3 &* laneCount), row4: load(data, start &+ 4 &* laneCount),
        row5: load(data, start &+ 5 &* laneCount), row6: load(data, start &+ 6 &* laneCount),
        row7: load(data, start &+ 7 &* laneCount))
}

@inline(always)
private func storeBlock(_ data: inout MutableRawSpan, _ start: Int, _ rows: Rows8) {
    let laneCount = Layout.laneCount
    store(&data, start, rows.row0)
    store(&data, start &+ laneCount, rows.row1)
    store(&data, start &+ 2 &* laneCount, rows.row2)
    store(&data, start &+ 3 &* laneCount, rows.row3)
    store(&data, start &+ 4 &* laneCount, rows.row4)
    store(&data, start &+ 5 &* laneCount, rows.row5)
    store(&data, start &+ 6 &* laneCount, rows.row6)
    store(&data, start &+ 7 &* laneCount, rows.row7)
}

/// Returns the 32-bit lanes of each 128-bit half's low 64 bits, interleaved (vpunpckldq).
@inline(always)
private func low32(_ lhs: UInt32x8, _ rhs: UInt32x8) -> UInt32x8 {
    UInt32x8(bitPattern: _mm256_unpacklo_epi32(lhs.bitPattern, rhs.bitPattern))
}

/// Returns the 32-bit lanes of each 128-bit half's high 64 bits, interleaved (vpunpckhdq).
@inline(always)
private func high32(_ lhs: UInt32x8, _ rhs: UInt32x8) -> UInt32x8 {
    UInt32x8(bitPattern: _mm256_unpackhi_epi32(lhs.bitPattern, rhs.bitPattern))
}

/// Returns each 128-bit half's low 64-bit lanes, interleaved (vpunpcklqdq).
@inline(always)
private func low64(_ lhs: UInt32x8, _ rhs: UInt32x8) -> UInt32x8 {
    UInt32x8(bitPattern: _mm256_unpacklo_epi64(lhs.bitPattern, rhs.bitPattern))
}

/// Returns each 128-bit half's high 64-bit lanes, interleaved (vpunpckhqdq).
@inline(always)
private func high64(_ lhs: UInt32x8, _ rhs: UInt32x8) -> UInt32x8 {
    UInt32x8(bitPattern: _mm256_unpackhi_epi64(lhs.bitPattern, rhs.bitPattern))
}

// vperm2i128 is a macro (its selector is an immediate), so the 128-bit halves are gathered as Swift SIMD lanes.

/// Returns the low 128-bit halves of `lhs` and `rhs`.
@inline(always)
private func lowHalves(_ lhs: UInt32x8, _ rhs: UInt32x8) -> UInt32x8 {
    UInt32x8(lhs[0], lhs[1], lhs[2], lhs[3], rhs[0], rhs[1], rhs[2], rhs[3])
}

/// Returns the high 128-bit halves of `lhs` and `rhs`.
@inline(always)
private func highHalves(_ lhs: UInt32x8, _ rhs: UInt32x8) -> UInt32x8 {
    UInt32x8(lhs[4], lhs[5], lhs[6], lhs[7], rhs[4], rhs[5], rhs[6], rhs[7])
}

/// Returns the 8x8 transpose: lane j of row k becomes lane k of row j (unpack 32, unpack 64, then the 128-bit halves).
@inline(always)
private func transpose8(_ rows: Rows8) -> Rows8 {
    let low01 = low32(rows.row0, rows.row1), high01 = high32(rows.row0, rows.row1)
    let low23 = low32(rows.row2, rows.row3), high23 = high32(rows.row2, rows.row3)
    let low45 = low32(rows.row4, rows.row5), high45 = high32(rows.row4, rows.row5)
    let low67 = low32(rows.row6, rows.row7), high67 = high32(rows.row6, rows.row7)
    let quad0 = low64(low01, low23), quad1 = high64(low01, low23)
    let quad2 = low64(high01, high23), quad3 = high64(high01, high23)
    let quad4 = low64(low45, low67), quad5 = high64(low45, low67)
    let quad6 = low64(high45, high67), quad7 = high64(high45, high67)
    return Rows8(
        row0: lowHalves(quad0, quad4), row1: lowHalves(quad1, quad5), row2: lowHalves(quad2, quad6),
        row3: lowHalves(quad3, quad7), row4: highHalves(quad0, quad4), row5: highHalves(quad1, quad5),
        row6: highHalves(quad2, quad6), row7: highHalves(quad3, quad7))
}

/// Runs the distance-4 stage on a transposed block.
///
/// Lane j of row k is coefficient k of the block's 8-coefficient group j, so each stage pairs rows (distance 4: k and
/// k + 4; 2: k and k + 2 within each half; 1: k and k + 1) and its twiddles are vectors over the groups (`inverse` is a
/// literal at every call).
@inline(always)
private func transposedStage4(
    _ rows: inout Rows8,
    _ twiddle: SimdMultiplyConstantModulus,
    _ modulus: LaneModulus,
    inverse: Bool)
{
    butterfly(&rows.row0, &rows.row4, twiddle, modulus, inverse: inverse)
    butterfly(&rows.row1, &rows.row5, twiddle, modulus, inverse: inverse)
    butterfly(&rows.row2, &rows.row6, twiddle, modulus, inverse: inverse)
    butterfly(&rows.row3, &rows.row7, twiddle, modulus, inverse: inverse)
}

/// Runs the distance-2 stage on a transposed block, with the block's tail entries from `tailStart`.
@inline(always)
private func transposedStage2(_ rows: inout Rows8, _ tail: RawSpan, tailStart: Int, _ modulus: LaneModulus,
                              inverse: Bool)
{
    let laneCount = Layout.laneCount
    let first = SimdMultiplyConstantModulus(
        multiplicand: load(tail, tailStart &+ Layout.tailRoots2),
        factor: load(tail, tailStart &+ Layout.tailFactors2),
        modulus: modulus.value)
    butterfly(&rows.row0, &rows.row2, first, modulus, inverse: inverse)
    butterfly(&rows.row1, &rows.row3, first, modulus, inverse: inverse)
    let second = SimdMultiplyConstantModulus(
        multiplicand: load(tail, tailStart &+ Layout.tailRoots2 &+ laneCount),
        factor: load(tail, tailStart &+ Layout.tailFactors2 &+ laneCount),
        modulus: modulus.value)
    butterfly(&rows.row4, &rows.row6, second, modulus, inverse: inverse)
    butterfly(&rows.row5, &rows.row7, second, modulus, inverse: inverse)
}

/// Runs the distance-1 stage on a transposed block, with the block's tail entries from `tailStart`.
@inline(always)
private func transposedStage1(_ rows: inout Rows8, _ tail: RawSpan, tailStart: Int, _ modulus: LaneModulus,
                              inverse: Bool)
{
    func twiddle(_ part: Int) -> SimdMultiplyConstantModulus {
        let offset = tailStart &+ Layout.laneCount &* part
        return SimdMultiplyConstantModulus(
            multiplicand: load(tail, offset &+ Layout.tailRoots1),
            factor: load(tail, offset &+ Layout.tailFactors1),
            modulus: modulus.value)
    }
    butterfly(&rows.row0, &rows.row1, twiddle(0), modulus, inverse: inverse)
    butterfly(&rows.row2, &rows.row3, twiddle(1), modulus, inverse: inverse)
    butterfly(&rows.row4, &rows.row5, twiddle(2), modulus, inverse: inverse)
    butterfly(&rows.row6, &rows.row7, twiddle(3), modulus, inverse: inverse)
}

/// Blocks per chunk of the small stages: each stage is a sub-pass over a chunk, to stay in L1. A chunk holds
/// `chunkBlockCount * blockCoefficientCount * 4` = 2 KiB of coefficients and
/// `chunkBlockCount * tailBlockEntryCount * 4` = 3 KiB of tail table, inside any L1 data cache; the value is not tuned
/// beyond that.
private let chunkBlockCount = 8

/// Calls `body` with each chunk's blocks.
@inline(always)
private func forEachChunk(blockCount: Int, _ body: (Range<Int>) -> Void) {
    for first in stride(from: 0, to: blockCount, by: chunkBlockCount) {
        body(first..<min(first &+ chunkBlockCount, blockCount))
    }
}

/// Runs the stages with distances 4, 2 and 1 on transposed 64-coefficient blocks, each a sub-pass over a chunk of
/// blocks.
@inline(always)
private func forwardLastStages(_ data: inout MutableRawSpan, _ tables: Tables, _ transform: Transform) {
    let modulus = transform.modulus
    let base4 = NttTableLayout.forwardOffset(degree: transform.degree, distance: 4)
    forEachChunk(blockCount: transform.degree / Layout.blockCoefficientCount) { chunk in
        for block in chunk {
            let rowsStart = Layout.blockCoefficientCount &* block
            var rows = transpose8(loadBlock(data, rowsStart))
            let twiddleIndex4 = base4 &+ Layout.distance4GroupCount &* block
            transposedStage4(&rows, transform.twiddles.lanes(twiddleIndex4, tables.twiddles), modulus, inverse: false)
            storeBlock(&data, rowsStart, rows)
        }
        for block in chunk {
            let rowsStart = Layout.blockCoefficientCount &* block, tailStart = Layout.tailBlockEntryCount &* block
            var rows = loadBlock(data, rowsStart)
            transposedStage2(&rows, tables.tail, tailStart: tailStart, modulus, inverse: false)
            storeBlock(&data, rowsStart, rows)
        }
        // Distance 1 canonicalizes the outputs: [0, 4q) -> [0, q).
        for block in chunk {
            let rowsStart = Layout.blockCoefficientCount &* block, tailStart = Layout.tailBlockEntryCount &* block
            var rows = loadBlock(data, rowsStart)
            transposedStage1(&rows, tables.tail, tailStart: tailStart, modulus, inverse: false)
            let canonical = rows.map { lanes in
                lanes.subtractIfExceeds(modulus.doubled).subtractIfExceeds(modulus.value)
            }
            storeBlock(&data, rowsStart, transpose8(canonical))
        }
    }
}

/// Runs the inverse stages with distances 1, 2 and 4 on transposed blocks, in sub-passes as in forwardLastStages.
@inline(always)
private func inverseFirstStages(_ data: inout MutableRawSpan, _ tables: Tables, _ transform: Transform) {
    let modulus = transform.modulus
    let base4 = NttTableLayout.inverseOffset(degree: transform.degree, distance: 4)
    forEachChunk(blockCount: transform.degree / Layout.blockCoefficientCount) { chunk in
        for block in chunk {
            let rowsStart = Layout.blockCoefficientCount &* block, tailStart = Layout.tailBlockEntryCount &* block
            var rows = transpose8(loadBlock(data, rowsStart))
            transposedStage1(&rows, tables.tail, tailStart: tailStart, modulus, inverse: true)
            storeBlock(&data, rowsStart, rows)
        }
        for block in chunk {
            let rowsStart = Layout.blockCoefficientCount &* block, tailStart = Layout.tailBlockEntryCount &* block
            var rows = loadBlock(data, rowsStart)
            transposedStage2(&rows, tables.tail, tailStart: tailStart, modulus, inverse: true)
            storeBlock(&data, rowsStart, rows)
        }
        for block in chunk {
            let rowsStart = Layout.blockCoefficientCount &* block
            var rows = loadBlock(data, rowsStart)
            let twiddleIndex4 = base4 &+ Layout.distance4GroupCount &* block
            transposedStage4(&rows, transform.twiddles.lanes(twiddleIndex4, tables.twiddles), modulus, inverse: true)
            storeBlock(&data, rowsStart, transpose8(rows))
        }
    }
}

// MARK: Drivers

/// Returns whether the AVX2 kernel takes degree `degree` with tables `roots` and tail table `tail`.
///
/// - Parameters:
///   - degree: The polynomial degree: a power of two from `avx2NttMinimumDegree`.
///   - roots: The tables: an odd modulus with `2n < q` below `avx2NttModulusLimit`, and `degree` roots and factors.
///   - tail: The tail table's bytes, of `avx2NttTailCount(degree:)` entries.
/// - Returns: Whether the kernel takes them.
private func avx2KernelTakes(degree: Int, roots: MultiplyConstantArrayModulus<UInt32>, tail: RawSpan) -> Bool {
    let modulus = UInt64(roots.modulus)
    return degree >= avx2NttMinimumDegree
        && degree.isPowerOfTwo
        && modulus & 1 == 1
        && modulus > 2 * UInt64(degree)
        && modulus < avx2NttModulusLimit
        && roots.multiplicands.count == degree
        && roots.factors.count == degree
        && tail.byteCount == avx2NttTailCount(degree: degree) * coefficientByteCount
}

/// Runs the forward stages in order.
///
/// Out of line, so the stages' loops are not in the entry point, whose `Bool` result LLVM would set inside a loop.
@inline(never)
private func forwardTransform(_ data: inout MutableRawSpan, _ tables: Tables, _ transform: Transform) {
    var groupCount = 1, distance = transform.degree >> 1
    // Down to the last stages, whose largest distance, 4, is half a vector.
    while distance >= Layout.laneCount {
        forwardStage(&data, tables, transform, groupCount: groupCount, distance: distance)
        groupCount <<= 1
        distance >>= 1
    }
    forwardLastStages(&data, tables, transform)
}

/// Runs the inverse stages in order, out of line as `forwardTransform` is.
@inline(never)
private func inverseTransform(
    _ data: inout MutableRawSpan,
    _ tables: Tables,
    _ transform: Transform,
    inverseDegree: SimdMultiplyConstantModulus,
    inverseDegreeRoot: SimdMultiplyConstantModulus)
{
    let degree = transform.degree
    // The transposed first stages include distance 4; the next stage has distance 8, one vector.
    inverseFirstStages(&data, tables, transform)
    var groupCount = degree / (2 * Layout.laneCount), distance = Layout.laneCount
    while groupCount > 1 {
        let offset = NttTableLayout.inverseOffset(degree: degree, distance: distance)
        let twiddles = transform.twiddles.advanced(by: offset)
        let stage = Transform(degree: degree, modulus: transform.modulus, twiddles: twiddles)
        inverseStage(&data, tables, stage, groupCount: groupCount, distance: distance)
        groupCount >>= 1
        distance <<= 1
    }
    inverseLastStage(&data, transform, inverseDegree: inverseDegree, inverseDegreeRoot: inverseDegreeRoot)
}

/// Runs the forward NTT of `data` in place on the AVX2 kernel, inputs and outputs in `[0, q)`.
///
/// - Precondition: An AVX2 CPU.
/// - Parameters:
///   - data: The bytes of `degree` UInt32 coefficients mod `roots.modulus`.
///   - degree: The polynomial degree.
///   - roots: The Swift NTT's root-of-unity powers and their factors.
///   - tail: The bytes of the tail table of `roots`, as `Avx2NttKernel.tailTable` in HomomorphicEncryption builds it.
/// - Returns: `false`, leaving `data` untouched, unless the kernel takes the degree, modulus and tables, and `data`
///   holds `degree` coefficients.
package func forwardNttAvx2(
    _ data: inout MutableRawSpan, degree: Int, roots: MultiplyConstantArrayModulus<UInt32>, tail: RawSpan) -> Bool
{
    guard avx2KernelTakes(degree: degree, roots: roots, tail: tail),
          data.byteCount == degree * coefficientByteCount
    else {
        return false
    }
    let tables: Tables = (twiddles: (roots.multiplicands.span.bytes, roots.factors.span.bytes), tail: tail)
    let modulus = LaneModulus(roots.modulus)
    forwardTransform(
        &data,
        tables,
        Transform(degree: degree, modulus: modulus, twiddles: Twiddles(start: 0, modulus: modulus.value)))
    return true
}

// swiftlint:disable function_parameter_count
/// Runs the inverse NTT of `data` in place on the AVX2 kernel, including the scaling by the inverse of the degree,
/// inputs and outputs in `[0, q)`.
///
/// - Precondition: An AVX2 CPU.
/// - Parameters:
///   - data: The bytes of `degree` UInt32 coefficients mod `inverseRoots.modulus`.
///   - degree: The polynomial degree.
///   - inverseRoots: The Swift NTT's reordered inverse root-of-unity powers and their factors.
///   - tail: The bytes of the tail table of `inverseRoots`, as `Avx2NttKernel.tailTable` in
///     HomomorphicEncryption builds it.
///   - inverseDegree: Multiplication by the inverse of the degree.
///   - inverseDegreeRoot: Multiplication by the inverse of the product of the degree and the root's degree-th power.
/// - Returns: `false`, leaving `data` untouched, unless the kernel takes the degree, modulus and tables, both
///   scalings are mod the tables' modulus, and `data` holds `degree` coefficients.
package func inverseNttAvx2(
    _ data: inout MutableRawSpan,
    degree: Int,
    inverseRoots: MultiplyConstantArrayModulus<UInt32>,
    tail: RawSpan,
    inverseDegree: MultiplyConstantModulus<UInt32>,
    inverseDegreeRoot: MultiplyConstantModulus<UInt32>) -> Bool
{
    guard avx2KernelTakes(degree: degree, roots: inverseRoots, tail: tail),
          inverseDegree.modulus == inverseRoots.modulus,
          inverseDegreeRoot.modulus == inverseRoots.modulus,
          data.byteCount == degree * coefficientByteCount
    else {
        return false
    }
    let tables: Tables = (
        twiddles: (inverseRoots.multiplicands.span.bytes, inverseRoots.factors.span.bytes), tail: tail)
    let modulus = LaneModulus(inverseRoots.modulus)
    inverseTransform(
        &data, tables, Transform(
            degree: degree,
            modulus: modulus,
            twiddles: Twiddles(start: 0, modulus: modulus.value)),
        inverseDegree: SimdMultiplyConstantModulus(repeating: inverseDegree),
        inverseDegreeRoot: SimdMultiplyConstantModulus(repeating: inverseDegreeRoot))
    return true
}

// swiftlint:enable function_parameter_count
#endif
