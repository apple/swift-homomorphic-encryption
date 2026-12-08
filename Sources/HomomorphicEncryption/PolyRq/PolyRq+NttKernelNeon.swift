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

// The SIMD NTT kernel's NEON build, run by every arm64 build, in Swift over arm_neon.h intrinsics, for 32-bit moduli
// below `neonNttModulusLimit`:
// - Signed lanes with lazy Barrett reductions, the multiplication of the high halves by the rounding doubling high
//   multiply. See Algorithms 3 and 10 of <https://eprint.iacr.org/2021/986> (and bounds in Corollary 2 and Fact 2).
// - Three stages per pass where the lazy bounds allow, on eight 4-lane rows.
// - The stages below 8 lanes on 16-coefficient blocks of 4-lane rows.
//
// Branches, loop bounds and memory accesses depend only on the degree and the modulus, never on the coefficients: the
// lazy reductions are chosen by bound tracking from the modulus, and every conditional subtraction is a lane-wise
// minimum.
//
// Codegen notes, each found in the disassembly and each worth keeping: helpers are `@inline(always)`
// (`@inline(__always)` is only a hint, which large callers drop), the rows of a 16-coefficient block (`Rows4`) are
// named values rather than an `InlineArray` indexed in a loop the optimizer does not unroll (it spills them), and each
// 16-coefficient block is stored through a 4x4 transpose (Swift cannot spell st4: `vst4q_s32` is a macro).

#if arch(arm64)
import _Builtin_intrinsics.arm.neon
import ModularArithmetic

/// Lanes of one vector of 32-bit coefficients.
private let laneCount = 4
/// Coefficients of a block of the stages below 8 lanes: 4 rows of 4 lanes.
private let blockCoefficientCount = laneCount * laneCount
/// Smallest degree the NEON kernel takes: its last stages run on 16-coefficient blocks.
private let neonNttMinimumDegree = blockCoefficientCount
/// Bound on the moduli: the signed lanes need `2^31 / q` of headroom.
private let neonNttModulusLimit: UInt64 = 1 << 30

private typealias Int32x4 = SIMD4<Int32>
private typealias Int32x8 = SIMD8<Int32>
private typealias Int32x16 = SIMD16<Int32>
private typealias UInt32x4 = SIMD4<UInt32>

/// Lanes of the paired vectors the stages of 8 lanes and more run on.
private let pairedLaneCount = 2 * laneCount
/// Groups per 16-coefficient block at distance 4, `blockCoefficientCount / (2 * distance)` as at every distance.
private let distance4GroupCount = blockCoefficientCount / (2 * 4)
/// Groups per 16-coefficient block at distance 2.
private let distance2GroupCount = blockCoefficientCount / (2 * 2)
/// Groups per 16-coefficient block at distance 1.
private let distance1GroupCount = blockCoefficientCount / 2
/// The rows of a pass of three stages: one per point of its radix-8 butterfly.
private typealias MergedRows = InlineArray<8, Int32x4>
/// Rows of a pass of three stages.
private let mergedRowCount = MergedRows.count
/// Stages per pass of three stages: log2 of its row count.
private let mergedStageCount = mergedRowCount.trailingZeroBitCount
/// Rows apart that a pass's stage of the largest distance pairs.
private let halfRowCount = mergedRowCount / 2
/// Rows apart that a pass's middle stage pairs.
private let quarterRowCount = mergedRowCount / 4
/// Smallest distance of a forward pass of three stages: its third stage, at a quarter of the distance, stays above the
/// last stages' largest distance, one 4-lane row.
private let forwardMergedMinimumDistance = mergedRowCount * laneCount
/// Smallest group count of an inverse pass of three stages: its third stage, with a quarter of the groups, leaves the
/// one-group last stage out.
private let inverseMergedMinimumGroupCount = mergedRowCount

// MARK: Lane arithmetic

/// The modulus as the signed lanes use it.
private struct LaneModulus {
    let value: Int32
    let negated: Int32
    /// `round(2^31 / q)`, for the lazy reductions.
    let reduceFactor: Int32

    @inline(always)
    init(_ modulus: UInt32) {
        self.value = Int32(bitPattern: modulus)
        self.negated = -Int32(bitPattern: modulus)
        self.reduceFactor = Int32(truncatingIfNeeded: ((UInt64(1) << 31) + UInt64(modulus / 2)) / UInt64(modulus))
    }
}

/// The lanes' bound in units of the modulus, against the `floor(2^31 / q)` the signed lanes hold.
private struct LazyBound {
    /// Bound after a reduction.
    static let reduced: UInt64 = 1
    /// Growth per forward stage.
    static let forwardGrowth: UInt64 = 1
    /// Factor per inverse stage.
    static let inverseGrowth: UInt64 = 2
    /// Growth per pass of three forward stages.
    static let forwardMergedGrowth = UInt64(mergedStageCount) * forwardGrowth
    /// Factor per pass of three inverse stages: `inverseGrowth` cubed.
    static let inverseMergedGrowth = inverseGrowth * inverseGrowth * inverseGrowth

    var current: UInt64 = reduced
    let limit: UInt64

    @inline(always)
    init(modulus: UInt32) {
        self.limit = (UInt64(1) << 31) / UInt64(modulus)
    }

    /// Adds a forward pass that grows the bound by `growth`, reducing its inputs first if the bound would pass the
    /// limit.
    ///
    /// - Parameter growth: The pass's growth.
    /// - Returns: Whether the pass reduces its inputs first.
    @inline(always)
    mutating func addForwardPass(growth: UInt64) -> Bool {
        let reduces = current + growth > limit
        current = (reduces ? Self.reduced : current) + growth
        return reduces
    }

    /// Adds an inverse pass that multiplies the bound by `factor`, reducing its inputs first if the bound would pass
    /// the limit.
    ///
    /// - Parameter factor: The pass's factor.
    /// - Returns: Whether the pass reduces its inputs first.
    @inline(always)
    mutating func addInversePass(factor: UInt64) -> Bool {
        let reduces = factor * current > limit
        current = factor * (reduces ? Self.reduced : current)
        return reduces
    }
}

/// Which of the forward stages with distances 4, 2 and 1 reduce their inputs, decided once for the three: as flags read
/// inside their loop, LLVM computed every reduction on every block and selected the results.
private enum LastStagesReduction {
    /// Every stage's inputs, for moduli above `2^31 / 4`: a reduced input grows to 2, within the `floor(2^31 / q) >= 2`
    /// of every modulus below `neonNttModulusLimit`. Deciding stage by stage would reduce before one or two of the
    /// stages where `floor(2^31 / q)` is 3, and two or three where it is 2.
    case everyStage
    /// The distance-4 inputs: a reduction leaves room for the three stages. Deciding stage by stage would reduce once
    /// too.
    case firstStage
    /// None: the bound leaves room for the three stages.
    case never

    /// The stages with distances 4, 2 and 1.
    static let stageCount: UInt64 = 3
    static let growth = stageCount * LazyBound.forwardGrowth

    @inline(always)
    init(_ bound: LazyBound) {
        self = if bound.current + Self.growth <= bound.limit {
            .never
        } else if LazyBound.reduced + Self.growth <= bound.limit {
            .firstStage
        } else {
            .everyStage
        }
    }
}

// Per-width overloads rather than one function generic over the lane count: in generic code the SIMD operators resolve
// to the standard library's lane-by-lane implementations, not the vector ones, and LLVM re-vectorized those only in
// part (half vectors and scalar lanes in the 16-coefficient block loops).

/// Returns `round(2 * lhs * rhs / 2^32)` per lane, for lanes not both `-2^31`.
@inline(always)
private func roundingDoublingHigh(_ lhs: Int32x4, _ rhs: Int32x4) -> Int32x4 {
    vqrdmulhq_s32(lhs, rhs)
}

@inline(always)
private func roundingDoublingHigh(_ lhs: Int32x8, _ rhs: Int32x8) -> Int32x8 {
    Int32x8(lowHalf: vqrdmulhq_s32(lhs.lowHalf, rhs.lowHalf), highHalf: vqrdmulhq_s32(lhs.highHalf, rhs.highHalf))
}

/// Returns `w * y mod q` in `(-q, q)` for `|y| < 2^31`: Barrett multiplication.
@inline(always)
private func multiplyTwiddle(_ y: Int32x4, _ twiddle: LaneTwiddle4, _ modulus: LaneModulus) -> Int32x4 {
    y &* twiddle.root &+ roundingDoublingHigh(y, twiddle.factor) &* Int32x4(repeating: modulus.negated)
}

@inline(always)
private func multiplyTwiddle(_ y: Int32x8, _ twiddle: LaneTwiddle8, _ modulus: LaneModulus) -> Int32x8 {
    y &* twiddle.root &+ roundingDoublingHigh(y, twiddle.factor) &* Int32x8(repeating: modulus.negated)
}

/// Returns `y mod q` in `(-q, q)` for `|y| < 2^31`: Barrett reduction.
@inline(always)
private func reduceLazily(_ y: Int32x4, _ modulus: LaneModulus) -> Int32x4 {
    y &+ roundingDoublingHigh(y, Int32x4(repeating: modulus.reduceFactor)) &* Int32x4(repeating: modulus.negated)
}

@inline(always)
private func reduceLazily(_ y: Int32x8, _ modulus: LaneModulus) -> Int32x8 {
    y &+ roundingDoublingHigh(y, Int32x8(repeating: modulus.reduceFactor)) &* Int32x8(repeating: modulus.negated)
}

/// Returns the lanes, each in `(-q, q)`, in `[0, q)`: as unsigned, `u + q` is below `u` exactly when the value is
/// negative.
@inline(always)
private func canonical(_ y: Int32x4, _ modulus: LaneModulus) -> Int32x4 {
    let unsigned = UInt32x4(truncatingIfNeeded: y)
    return Int32x4(truncatingIfNeeded: vminq_u32(unsigned, unsigned &+ UInt32(bitPattern: modulus.value)))
}

@inline(always)
private func canonical(_ y: Int32x8, _ modulus: LaneModulus) -> Int32x8 {
    Int32x8(lowHalf: canonical(y.lowHalf, modulus), highHalf: canonical(y.highHalf, modulus))
}

@inline(always)
private func forwardButterfly(_ x: inout Int32x4, _ y: inout Int32x4, _ twiddle: LaneTwiddle4, _ modulus: LaneModulus) {
    let product = multiplyTwiddle(y, twiddle, modulus)
    y = x &- product
    x = x &+ product
}

@inline(always)
private func forwardButterfly(_ x: inout Int32x8, _ y: inout Int32x8, _ twiddle: LaneTwiddle8, _ modulus: LaneModulus) {
    let product = multiplyTwiddle(y, twiddle, modulus)
    y = x &- product
    x = x &+ product
}

@inline(always)
private func inverseButterfly(_ x: inout Int32x4, _ y: inout Int32x4, _ twiddle: LaneTwiddle4, _ modulus: LaneModulus) {
    let difference = x &- y
    x = x &+ y
    y = multiplyTwiddle(difference, twiddle, modulus)
}

@inline(always)
private func inverseButterfly(_ x: inout Int32x8, _ y: inout Int32x8, _ twiddle: LaneTwiddle8, _ modulus: LaneModulus) {
    let difference = x &- y
    x = x &+ y
    y = multiplyTwiddle(difference, twiddle, modulus)
}

/// Runs the forward butterfly on rows `first` and `second` of a pass's rows.
@inline(always)
private func forwardButterfly(_ rows: inout MergedRows, _ first: Int, _ second: Int, _ twiddle: LaneTwiddle4,
                              _ modulus: LaneModulus)
{
    var x = rows[first], y = rows[second]
    forwardButterfly(&x, &y, twiddle, modulus)
    rows[first] = x
    rows[second] = y
}

/// Runs the inverse butterfly on rows `first` and `second` of a pass's rows.
@inline(always)
private func inverseButterfly(_ rows: inout MergedRows, _ first: Int, _ second: Int, _ twiddle: LaneTwiddle4,
                              _ modulus: LaneModulus)
{
    var x = rows[first], y = rows[second]
    inverseButterfly(&x, &y, twiddle, modulus)
    rows[first] = x
    rows[second] = y
}

// MARK: Lane storage

// The stages read and write the coefficients through one mutable raw span and the twiddle tables through raw spans,
// by coefficient index, without bounds checks: every index is inside the degree and the tables the entry guard checks.
// The spans are parameters: `Transform` and `Twiddles` hold only indices and constants, as a struct could hold a span
// only with the experimental `Lifetimes` feature and the underscored `@_lifetime` attribute.

/// Bytes of one coefficient or table entry.
private let coefficientByteCount = MemoryLayout<UInt32>.stride

/// The twiddle tables' bytes: the roots, and their factors (`floor(w * 2^32 / q)`), read at the same index.
private typealias TwiddleTables = (roots: RawSpan, factors: RawSpan)

@inline(always)
private func loadInt32x4(_ data: borrowing MutableRawSpan, _ index: Int) -> Int32x4 {
    data.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* coefficientByteCount, as: Int32x4.self)
}

@inline(always)
private func loadInt32x8(_ data: borrowing MutableRawSpan, _ index: Int) -> Int32x8 {
    data.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* coefficientByteCount, as: Int32x8.self)
}

@inline(always)
private func loadInt32x4(_ table: RawSpan, _ index: Int) -> Int32x4 {
    table.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* coefficientByteCount, as: Int32x4.self)
}

@inline(always)
private func tableEntry(_ table: RawSpan, _ index: Int) -> UInt32 {
    table.unsafeLoad(fromUncheckedByteOffset: index &* coefficientByteCount, as: UInt32.self)
}

@inline(always)
private func store(_ data: inout MutableRawSpan, _ index: Int, _ lanes: Int32x4) {
    data.storeBytes(of: lanes, toUncheckedByteOffset: index &* coefficientByteCount, as: Int32x4.self)
}

@inline(always)
private func store(_ data: inout MutableRawSpan, _ index: Int, _ lanes: Int32x8) {
    data.storeBytes(of: lanes, toUncheckedByteOffset: index &* coefficientByteCount, as: Int32x8.self)
}

// MARK: Twiddles

/// One twiddle and its factor in every lane, or one per lane.
private struct LaneTwiddle4 {
    let root: Int32x4
    let factor: Int32x4
}

private struct LaneTwiddle8 {
    let root: Int32x8
    let factor: Int32x8

    /// Creates twiddle `root`, whose table factor is `tableFactor`, in every lane.
    @inline(always)
    init(repeating root: UInt32, tableFactor: UInt32) {
        self.root = Int32x8(repeating: Int32(bitPattern: root))
        self.factor = Int32x8(repeating: signedFactor(tableFactor))
    }

    @inline(always)
    init(root: Int32x8, factor: Int32x8) {
        self.root = root
        self.factor = factor
    }
}

/// Returns `round(w * 2^31 / q)` from the table's `floor(w * 2^32 / q)`: `(f + 1) >> 1`, without overflow.
@inline(always)
private func signedFactor(_ factor: UInt32) -> Int32 {
    Int32(bitPattern: (factor &>> 1) &+ (factor & 1))
}

/// Returns `signedFactor` of every lane.
@inline(always)
private func signedFactors(_ factors: Int32x4) -> Int32x4 {
    Int32x4(truncatingIfNeeded: vrhaddq_u32(UInt32x4(truncatingIfNeeded: factors), UInt32x4()))
}

/// A stage's view of the Swift NTT's twiddle tables: reads take indices from `start`, so a stage counts its twiddles
/// from 0. Every read takes the tables themselves as `TwiddleTables`.
private struct Twiddles {
    /// The table index of the stage's first twiddle, as `NttTableLayout` gives it; 0 reads the tables as they are.
    let start: Int

    /// Returns the view whose twiddles start `offset` entries after this one's.
    ///
    /// - Parameter offset: The entries to skip, such as `NttTableLayout.inverseOffset(degree:distance:)` of a stage.
    /// - Returns: The view starting at `start + offset`.
    @inline(always)
    func advanced(by offset: Int) -> Twiddles {
        Twiddles(start: start &+ offset)
    }

    /// Returns twiddle `index` in every lane.
    @inline(always)
    func broadcast4(_ index: Int, _ tables: TwiddleTables) -> LaneTwiddle4 {
        let position = start &+ index
        return LaneTwiddle4(root: Int32x4(repeating: Int32(bitPattern: tableEntry(tables.roots, position))),
                            factor: Int32x4(repeating: signedFactor(tableEntry(tables.factors, position))))
    }

    /// Returns twiddle `index` in every lane.
    @inline(always)
    func broadcast8(_ index: Int, _ tables: TwiddleTables) -> LaneTwiddle8 {
        let position = start &+ index
        return LaneTwiddle8(repeating: tableEntry(tables.roots, position),
                            tableFactor: tableEntry(tables.factors, position))
    }

    /// Returns twiddles `index ..< index + 4`, one per lane.
    @inline(always)
    func lanes4(_ index: Int, _ tables: TwiddleTables) -> LaneTwiddle4 {
        let position = start &+ index
        return LaneTwiddle4(root: loadInt32x4(tables.roots, position),
                            factor: signedFactors(loadInt32x4(tables.factors, position)))
    }

    /// Returns twiddles `index ..< index + 8` as even and odd lanes (ld2).
    @inline(always)
    func pairs4(_ index: Int, _ tables: TwiddleTables) -> (even: LaneTwiddle4, odd: LaneTwiddle4) {
        let position = start &+ index
        let rootPairs = tablePairs4(tables.roots, position), factorPairs = tablePairs4(tables.factors, position)
        return (LaneTwiddle4(root: rootPairs.even, factor: signedFactors(factorPairs.even)),
                LaneTwiddle4(root: rootPairs.odd, factor: signedFactors(factorPairs.odd)))
    }
}

// MARK: Stages of 8 lanes and more

/// The operands every stage shares, besides the coefficients and the tables.
private struct Transform {
    let degree: Int
    let modulus: LaneModulus
    let twiddles: Twiddles
}

/// Runs one forward stage with distance >= 8: one 8-lane vector per row per step.
@inline(always)
// swiftlint:disable:next function_parameter_count attributes
private func forwardStage(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    groupCount: Int,
    distance: Int,
    reduces: Bool)
{
    let modulus = transform.modulus
    for group in 0..<groupCount {
        let twiddle = transform.twiddles.broadcast8(groupCount &+ group, tables)
        let xRow = 2 &* group &* distance, yRow = xRow &+ distance
        for offset in stride(from: 0, to: distance, by: pairedLaneCount) {
            var x = loadInt32x8(data, xRow &+ offset), y = loadInt32x8(data, yRow &+ offset)
            if reduces {
                x = reduceLazily(x, modulus)
            }
            forwardButterfly(&x, &y, twiddle, modulus)
            store(&data, xRow &+ offset, x)
            store(&data, yRow &+ offset, y)
        }
    }
}

/// Runs the forward stages with distances t, t / 2 and t / 4 in one pass, on 8 4-lane rows t / 4 apart.
@inline(always)
// swiftlint:disable:next function_parameter_count attributes
private func forwardThreeStages(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    groupCount: Int,
    distance: Int,
    reduces: Bool)
{
    let modulus = transform.modulus, twiddles = transform.twiddles
    let quarter = distance &>> 2
    for group in 0..<groupCount {
        let twiddleIndex = groupCount &+ group
        let secondBase = 2 &* twiddleIndex, thirdBase = 4 &* twiddleIndex
        let first = twiddles.broadcast4(twiddleIndex, tables)
        let second: InlineArray<2, LaneTwiddle4> = [
            twiddles.broadcast4(secondBase, tables), twiddles.broadcast4(secondBase &+ 1, tables),
        ]
        let third: InlineArray<4, LaneTwiddle4> = [
            twiddles.broadcast4(thirdBase, tables), twiddles.broadcast4(thirdBase &+ 1, tables),
            twiddles.broadcast4(thirdBase &+ 2, tables), twiddles.broadcast4(thirdBase &+ 3, tables),
        ]
        let base = 2 &* group &* distance
        for offset in stride(from: 0, to: quarter, by: laneCount) {
            var rows = MergedRows(repeating: .zero)
            for row in rows.indices {
                rows[row] = loadInt32x4(data, base &+ offset &+ row &* quarter)
            }
            if reduces {
                for row in 0..<halfRowCount {
                    rows[row] = reduceLazily(rows[row], modulus)
                }
            }
            for row in 0..<halfRowCount {
                forwardButterfly(&rows, row, row &+ halfRowCount, first, modulus)
            }
            for half in second.indices {
                let top = half &* halfRowCount
                for row in top..<(top &+ quarterRowCount) {
                    forwardButterfly(&rows, row, row &+ quarterRowCount, second[half], modulus)
                }
            }
            for pair in third.indices {
                forwardButterfly(&rows, 2 &* pair, 2 &* pair &+ 1, third[pair], modulus)
            }
            for row in rows.indices {
                store(&data, base &+ offset &+ row &* quarter, rows[row])
            }
        }
    }
}

/// Runs one inverse stage with distance >= 8: one 8-lane vector per row per step, from `transform`'s twiddles on.
@inline(always)
// swiftlint:disable:next function_parameter_count attributes
private func inverseStage(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    groupCount: Int,
    distance: Int,
    reduces: Bool)
{
    let modulus = transform.modulus
    for group in 0..<groupCount {
        let xRow = 2 &* group &* distance, yRow = xRow &+ distance
        let twiddle = transform.twiddles.broadcast8(group, tables)
        for offset in stride(from: 0, to: distance, by: pairedLaneCount) {
            var x = loadInt32x8(data, xRow &+ offset), y = loadInt32x8(data, yRow &+ offset)
            if reduces {
                x = reduceLazily(x, modulus)
                y = reduceLazily(y, modulus)
            }
            inverseButterfly(&x, &y, twiddle, modulus)
            store(&data, xRow &+ offset, x)
            store(&data, yRow &+ offset, y)
        }
    }
}

/// Runs the inverse stage with distance 4: one 4-lane vector per row and one step per group, from `transform`'s
/// twiddles on.
///
/// Its own function, chosen per stage: with the distance tested in the group loop, the branch and the address
/// arithmetic stay in every step.
@inline(always)
private func inverseDistance4Stage(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    groupCount: Int,
    reduces: Bool)
{
    let modulus = transform.modulus
    // A running row index: computing it from the group in every step cost an instruction there.
    var xRow = 0
    for group in 0..<groupCount {
        let yRow = xRow &+ laneCount
        var x = loadInt32x4(data, xRow), y = loadInt32x4(data, yRow)
        if reduces {
            x = reduceLazily(x, modulus)
            y = reduceLazily(y, modulus)
        }
        inverseButterfly(&x, &y, transform.twiddles.broadcast4(group, tables), modulus)
        store(&data, xRow, x)
        store(&data, yRow, y)
        xRow &+= pairedLaneCount
    }
}

/// Runs the inverse stages with distances t, 2t and 4t in one pass, on each block's 8 4-lane rows t apart.
@inline(always)
// swiftlint:disable:next function_parameter_count attributes
private func inverseThreeStages(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    groupCount: Int,
    distance: Int,
    reduces: Bool)
{
    let modulus = transform.modulus, degree = transform.degree
    let firstOffset = NttTableLayout.inverseOffset(degree: degree, distance: distance)
    let secondOffset = NttTableLayout.inverseOffset(degree: degree, distance: 2 * distance)
    let thirdOffset = NttTableLayout.inverseOffset(degree: degree, distance: 4 * distance)
    let firstTwiddles = transform.twiddles.advanced(by: firstOffset)
    let secondTwiddles = transform.twiddles.advanced(by: secondOffset)
    let thirdTwiddles = transform.twiddles.advanced(by: thirdOffset)
    // A block's first stage has a group per pair of rows.
    for block in 0..<(groupCount / halfRowCount) {
        let firstBase = 4 &* block, secondBase = 2 &* block
        let first: InlineArray<4, LaneTwiddle4> = [
            firstTwiddles.broadcast4(firstBase, tables), firstTwiddles.broadcast4(firstBase &+ 1, tables),
            firstTwiddles.broadcast4(firstBase &+ 2, tables), firstTwiddles.broadcast4(firstBase &+ 3, tables),
        ]
        let second: InlineArray<2, LaneTwiddle4> = [
            secondTwiddles.broadcast4(secondBase, tables), secondTwiddles.broadcast4(secondBase &+ 1, tables),
        ]
        let third = thirdTwiddles.broadcast4(block, tables)
        let base = mergedRowCount &* block &* distance
        for offset in stride(from: 0, to: distance, by: laneCount) {
            var rows = MergedRows(repeating: .zero)
            for row in rows.indices {
                rows[row] = loadInt32x4(data, base &+ offset &+ row &* distance)
            }
            if reduces {
                for row in rows.indices {
                    rows[row] = reduceLazily(rows[row], modulus)
                }
            }
            for pair in first.indices {
                inverseButterfly(&rows, 2 &* pair, 2 &* pair &+ 1, first[pair], modulus)
            }
            for half in second.indices {
                let top = half &* halfRowCount
                for row in top..<(top &+ quarterRowCount) {
                    inverseButterfly(&rows, row, row &+ quarterRowCount, second[half], modulus)
                }
            }
            for row in 0..<halfRowCount {
                inverseButterfly(&rows, row, row &+ halfRowCount, third, modulus)
            }
            for row in rows.indices {
                store(&data, base &+ offset &+ row &* distance, rows[row])
            }
        }
    }
}

/// Runs the inverse's last stage: each pair's sum and difference scaled as `scale` holds them, canonicalized.
@inline(always)
private func inverseLastStage(
    _ data: inout MutableRawSpan,
    _ transform: Transform,
    scale: InverseScale,
    reduces: Bool)
{
    let modulus = transform.modulus
    let halfDegree = transform.degree &>> 1
    let xRow = 0, yRow = halfDegree
    for offset in stride(from: 0, to: halfDegree, by: pairedLaneCount) {
        var x = loadInt32x8(data, xRow &+ offset), y = loadInt32x8(data, yRow &+ offset)
        if reduces {
            x = reduceLazily(x, modulus)
            y = reduceLazily(y, modulus)
        }
        let scaledSum = multiplyTwiddle(x &+ y, scale.sum, modulus)
        let scaledDifference = multiplyTwiddle(x &- y, scale.difference, modulus)
        store(&data, xRow &+ offset, canonical(scaledSum, modulus))
        store(&data, yRow &+ offset, canonical(scaledDifference, modulus))
    }
}

/// The inverse's last-stage scalings in every lane: the inverse of the degree for the sums, and the inverse of the
/// product of the degree and the root's degree-th power for the differences.
private struct InverseScale {
    let sum: LaneTwiddle8
    let difference: LaneTwiddle8

    @inline(always)
    init(inverseDegree: MultiplyConstantModulus<UInt32>, inverseDegreeRoot: MultiplyConstantModulus<UInt32>) {
        self.sum = LaneTwiddle8(repeating: inverseDegree.multiplicand, tableFactor: inverseDegree.factor)
        self.difference = LaneTwiddle8(repeating: inverseDegreeRoot.multiplicand, tableFactor: inverseDegreeRoot.factor)
    }
}

// MARK: Stages below 8 lanes: 16-coefficient blocks of 4-lane rows

/// A 16-coefficient block's four 4-lane rows, as named values.
private struct Rows4 {
    var row0, row1, row2, row3: Int32x4

    /// Returns the rows with `body` applied to each.
    @inline(always)
    func map(_ body: (Int32x4) -> Int32x4) -> Rows4 {
        Rows4(row0: body(row0), row1: body(row1), row2: body(row2), row3: body(row3))
    }
}

/// Returns the 16 coefficients from `start` in order as 4 rows.
@inline(always)
private func loadBlock(_ data: borrowing MutableRawSpan, _ start: Int) -> Rows4 {
    Rows4(
        row0: loadInt32x4(data, start),
        row1: loadInt32x4(data, start &+ laneCount),
        row2: loadInt32x4(data, start &+ 2 &* laneCount),
        row3: loadInt32x4(data, start &+ 3 &* laneCount))
}

@inline(always)
private func storeBlock(_ data: inout MutableRawSpan, _ start: Int, _ rows: Rows4) {
    store(&data, start, rows.row0)
    store(&data, start &+ laneCount, rows.row1)
    store(&data, start &+ 2 &* laneCount, rows.row2)
    store(&data, start &+ 3 &* laneCount, rows.row3)
}

/// Returns the 16 coefficients from `start` as 4 rows: lane j of row e is coefficient `start + 4j + e` (ld4).
@inline(always)
private func loadRows16(_ data: borrowing MutableRawSpan, _ start: Int) -> Rows4 {
    let lanes = data.unsafeLoadUnaligned(fromUncheckedByteOffset: start &* coefficientByteCount, as: Int32x16.self)
    return Rows4(
        row0: Int32x4(lanes[0], lanes[4], lanes[8], lanes[12]),
        row1: Int32x4(lanes[1], lanes[5], lanes[9], lanes[13]),
        row2: Int32x4(lanes[2], lanes[6], lanes[10], lanes[14]),
        row3: Int32x4(lanes[3], lanes[7], lanes[11], lanes[15]))
}

/// Returns the 8 table entries from `start` as even and odd lanes (ld2).
@inline(always)
private func tablePairs4(_ table: RawSpan, _ start: Int) -> (even: Int32x4, odd: Int32x4) {
    let lanes = table.unsafeLoadUnaligned(fromUncheckedByteOffset: start &* coefficientByteCount, as: Int32x8.self)
    return (Int32x4(lanes[0], lanes[2], lanes[4], lanes[6]), Int32x4(lanes[1], lanes[3], lanes[5], lanes[7]))
}

/// Returns the low 64 bits of `lhs` followed by those of `rhs` (64-bit zip1).
@inline(always)
private func lowPairs(_ lhs: Int32x4, _ rhs: Int32x4) -> Int32x4 {
    vreinterpretq_s32_s64(vzip1q_s64(vreinterpretq_s64_s32(lhs), vreinterpretq_s64_s32(rhs)))
}

/// Returns the high 64 bits of `lhs` followed by those of `rhs` (64-bit zip2).
@inline(always)
private func highPairs(_ lhs: Int32x4, _ rhs: Int32x4) -> Int32x4 {
    vreinterpretq_s32_s64(vzip2q_s64(vreinterpretq_s64_s32(lhs), vreinterpretq_s64_s32(rhs)))
}

/// Returns the 4x4 transpose: lane e of row g becomes lane g of row e (trn1/trn2, then 64-bit zip1/zip2). It also
/// undoes loadRows16's lane order, for storeBlock.
@inline(always)
private func transpose4(_ rows: Rows4) -> Rows4 {
    let even01 = vtrn1q_s32(rows.row0, rows.row1), odd01 = vtrn2q_s32(rows.row0, rows.row1)
    let even23 = vtrn1q_s32(rows.row2, rows.row3), odd23 = vtrn2q_s32(rows.row2, rows.row3)
    return Rows4(row0: lowPairs(even01, even23), row1: lowPairs(odd01, odd23), row2: highPairs(even01, even23),
                 row3: highPairs(odd01, odd23))
}

/// The forward stages with distances 4, 2 and 1: the transform, the distance-2 and distance-1 stages' table offsets,
/// and whether the distance-4 stage and the two after it reduce their inputs.
private struct ForwardLastStages {
    let transform: Transform
    let offset2, offset1: Int
    let reducesFirst, reducesLater: Bool
}

/// Runs the stages with distances 4, 2 and 1 on one 16-coefficient block.
///
/// - Parameters:
///   - loaded: The block's coefficients, loaded in order.
///   - block: The block's index.
///   - twiddles4: Distance-4 twiddles, of which the block's are lanes `lane` and `lane + 1`.
///   - lane: The block's first distance-4 twiddle in `twiddles4`.
///   - stages: The stages' operands.
///   - tables: The twiddle tables.
/// - Returns: The block's outputs in `[0, q)`, transposed for storeBlock.
@inline(always)
// swiftlint:disable:next function_parameter_count attributes
private func forwardLastStagesBlock(_ loaded: Rows4, block: Int, twiddles4: LaneTwiddle4, lane: Int,
                                    stages: ForwardLastStages, tables: TwiddleTables) -> Rows4
{
    let modulus = stages.transform.modulus, twiddles = stages.transform.twiddles
    var rows = loaded
    if stages.reducesFirst {
        rows.row0 = reduceLazily(rows.row0, modulus)
        rows.row2 = reduceLazily(rows.row2, modulus)
    }
    let nextLane = lane &+ 1
    let first = LaneTwiddle4(root: Int32x4(repeating: twiddles4.root[lane]),
                             factor: Int32x4(repeating: twiddles4.factor[lane]))
    let second = LaneTwiddle4(root: Int32x4(repeating: twiddles4.root[nextLane]),
                              factor: Int32x4(repeating: twiddles4.factor[nextLane]))
    forwardButterfly(&rows.row0, &rows.row1, first, modulus)
    forwardButterfly(&rows.row2, &rows.row3, second, modulus)
    var transposed = transpose4(rows)
    if stages.reducesLater {
        transposed.row0 = reduceLazily(transposed.row0, modulus)
        transposed.row1 = reduceLazily(transposed.row1, modulus)
    }
    let twiddleIndex2 = stages.offset2 &+ distance2GroupCount &* block
    let twiddles2 = twiddles.lanes4(twiddleIndex2, tables)
    forwardButterfly(&transposed.row0, &transposed.row2, twiddles2, modulus)
    forwardButterfly(&transposed.row1, &transposed.row3, twiddles2, modulus)
    if stages.reducesLater {
        transposed.row0 = reduceLazily(transposed.row0, modulus)
        transposed.row2 = reduceLazily(transposed.row2, modulus)
    }
    let twiddleIndex1 = stages.offset1 &+ distance1GroupCount &* block
    let twiddles1 = twiddles.pairs4(twiddleIndex1, tables)
    forwardButterfly(&transposed.row0, &transposed.row1, twiddles1.even, modulus)
    forwardButterfly(&transposed.row2, &transposed.row3, twiddles1.odd, modulus)
    // Canonicalized after the transpose, which it commutes with: canonicalizing first let LLVM move the shuffles above
    // the lane-wise operations and split them into half-vector operations.
    return transpose4(transposed).map { lanes in canonical(reduceLazily(lanes, modulus), modulus) }
}

/// Runs the stages with distances 4, 2 and 1 on 16-coefficient blocks, `blockCount` per step.
///
/// The blocks of a step share one distance-4 twiddle load, and are all loaded before any is stored.
/// - Parameters:
///   - data: The coefficients.
///   - tables: The twiddle tables.
///   - stages: The stages' operands.
///   - blockCount: Blocks per step: 2, or 1 for degree 16.
@inline(always)
private func forwardLastStages(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ stages: ForwardLastStages,
    blockCount: Int)
{
    let degree = stages.transform.degree
    let offset4 = NttTableLayout.forwardOffset(degree: degree, distance: 4)
    for block in stride(from: 0, to: degree / blockCoefficientCount, by: blockCount) {
        // With one block per step (degree 16) this also reads the two entries after the stage's, up to index n / 4 + 1,
        // inside the table.
        let twiddleIndex4 = offset4 &+ distance4GroupCount &* block
        let twiddles4 = stages.transform.twiddles.lanes4(twiddleIndex4, tables)
        let firstBlock = blockCoefficientCount &* block
        let first = loadBlock(data, firstBlock)
        if blockCount == 2 {
            let secondBlock = firstBlock &+ blockCoefficientCount
            let second = loadBlock(data, secondBlock)
            let firstOutput = forwardLastStagesBlock(
                first, block: block, twiddles4: twiddles4, lane: 0, stages: stages, tables: tables)
            storeBlock(&data, firstBlock, firstOutput)
            let secondOutput = forwardLastStagesBlock(
                second, block: block &+ 1, twiddles4: twiddles4, lane: 2, stages: stages, tables: tables)
            storeBlock(&data, secondBlock, secondOutput)
        } else {
            let output = forwardLastStagesBlock(
                first, block: block, twiddles4: twiddles4, lane: 0, stages: stages, tables: tables)
            storeBlock(&data, firstBlock, output)
        }
    }
}

/// Runs the inverse stages with distances 1 and 2 on 16-coefficient blocks, laid out as in forwardLastStages.
///
/// The distance-1 stage never reduces its inputs (see inverseTransform); `reducesSecond` says whether the distance-2
/// stage does.
@inline(always)
private func inverseFirstStages(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    reducesSecond: Bool)
{
    let modulus = transform.modulus, twiddles = transform.twiddles, degree = transform.degree
    let offset1 = NttTableLayout.inverseOffset(degree: degree, distance: 1)
    let offset2 = NttTableLayout.inverseOffset(degree: degree, distance: 2)
    for block in 0..<(degree / blockCoefficientCount) {
        let blockStart = blockCoefficientCount &* block
        var rows = loadRows16(data, blockStart)
        let twiddleIndex1 = offset1 &+ distance1GroupCount &* block
        let twiddles1 = twiddles.pairs4(twiddleIndex1, tables)
        inverseButterfly(&rows.row0, &rows.row1, twiddles1.even, modulus)
        inverseButterfly(&rows.row2, &rows.row3, twiddles1.odd, modulus)
        if reducesSecond {
            rows = rows.map { lanes in reduceLazily(lanes, modulus) }
        }
        let twiddleIndex2 = offset2 &+ distance2GroupCount &* block
        let twiddles2 = twiddles.lanes4(twiddleIndex2, tables)
        inverseButterfly(&rows.row0, &rows.row2, twiddles2, modulus)
        inverseButterfly(&rows.row1, &rows.row3, twiddles2, modulus)
        storeBlock(&data, blockStart, transpose4(rows))
    }
}

// MARK: Drivers

/// Returns whether the NEON kernel takes degree `degree` with tables `roots`.
///
/// - Parameters:
///   - degree: The polynomial degree: a power of two from `neonNttMinimumDegree`, for the last stages' blocks.
///   - roots: The tables: an odd modulus with `2n < q` (an NTT prime is 1 mod 2n) below `neonNttModulusLimit`, for the
///     signed lanes' lazy bounds, and `degree` roots and factors.
/// - Returns: Whether the kernel takes them.
@inline(always)
private func neonKernelTakes(degree: Int, roots: MultiplyConstantArrayModulus<UInt32>) -> Bool {
    let modulus = UInt64(roots.modulus)
    return degree >= neonNttMinimumDegree
        && degree.isPowerOfTwo
        && modulus & 1 == 1
        && modulus > 2 * UInt64(degree)
        && modulus < neonNttModulusLimit
        && roots.multiplicands.count == degree
        && roots.factors.count == degree
}

/// Runs the forward stages in order, each reducing its inputs where the lazy bound requires.
///
/// Out of line, so the stages' loops are not in the entry point: there LLVM set its `Bool` result inside a loop.
@inline(never)
private func forwardTransform(_ data: inout MutableRawSpan, _ tables: TwiddleTables, _ transform: Transform) {
    let degree = transform.degree
    var bound = LazyBound(modulus: UInt32(bitPattern: transform.modulus.value))
    var groupCount = 1, distance = degree >> 1
    let mergesStages = LazyBound.reduced + LazyBound.forwardMergedGrowth <= bound.limit
    while mergesStages, distance >= forwardMergedMinimumDistance {
        if bound.addForwardPass(growth: LazyBound.forwardMergedGrowth) {
            forwardThreeStages(&data, tables, transform, groupCount: groupCount, distance: distance, reduces: true)
        } else {
            forwardThreeStages(&data, tables, transform, groupCount: groupCount, distance: distance, reduces: false)
        }
        groupCount <<= mergedStageCount
        distance >>= mergedStageCount
    }
    // Down to the last stages, whose largest distance is one 4-lane row.
    while distance > laneCount {
        if bound.addForwardPass(growth: LazyBound.forwardGrowth) {
            forwardStage(&data, tables, transform, groupCount: groupCount, distance: distance, reduces: true)
        } else {
            forwardStage(&data, tables, transform, groupCount: groupCount, distance: distance, reduces: false)
        }
        groupCount <<= 1
        distance >>= 1
    }
    switch LastStagesReduction(bound) {
    case .never: forwardLastStages(&data, tables, transform, reducesFirst: false, reducesLater: false)
    case .firstStage: forwardLastStages(&data, tables, transform, reducesFirst: true, reducesLater: false)
    case .everyStage: forwardLastStages(&data, tables, transform, reducesFirst: true, reducesLater: true)
    }
}

/// Runs the stages with distances 4, 2 and 1, reducing as the constant flags say: each choice runs its own loop.
@inline(always)
private func forwardLastStages(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    reducesFirst: Bool,
    reducesLater: Bool)
{
    let degree = transform.degree
    let stages = ForwardLastStages(
        transform: transform,
        offset2: NttTableLayout.forwardOffset(degree: degree, distance: 2),
        offset1: NttTableLayout.forwardOffset(degree: degree, distance: 1),
        reducesFirst: reducesFirst,
        reducesLater: reducesLater)
    if degree >= 2 * blockCoefficientCount {
        forwardLastStages(&data, tables, stages, blockCount: 2)
    } else {
        forwardLastStages(&data, tables, stages, blockCount: 1)
    }
}

/// Runs the inverse stages in order, each reducing its inputs where the lazy bound requires.
///
/// Out of line, as `forwardTransform` is.
@inline(never)
private func inverseTransform(
    _ data: inout MutableRawSpan,
    _ tables: TwiddleTables,
    _ transform: Transform,
    scale: InverseScale)
{
    let degree = transform.degree
    var bound = LazyBound(modulus: UInt32(bitPattern: transform.modulus.value))
    // The distance-1 stage never reduces: its inputs are in [0, q), and every modulus below `neonNttModulusLimit`
    // leaves `floor(2^31 / q) >= 2`.
    _ = bound.addInversePass(factor: LazyBound.inverseGrowth)
    if bound.addInversePass(factor: LazyBound.inverseGrowth) {
        inverseFirstStages(&data, tables, transform, reducesSecond: true)
    } else {
        inverseFirstStages(&data, tables, transform, reducesSecond: false)
    }
    // The next stage has distance 4, one 4-lane row.
    var groupCount = degree / (2 * laneCount), distance = laneCount
    let mergesStages = LazyBound.inverseMergedGrowth * LazyBound.reduced <= bound.limit
    while mergesStages, groupCount >= inverseMergedMinimumGroupCount {
        if bound.addInversePass(factor: LazyBound.inverseMergedGrowth) {
            inverseThreeStages(&data, tables, transform, groupCount: groupCount, distance: distance, reduces: true)
        } else {
            inverseThreeStages(&data, tables, transform, groupCount: groupCount, distance: distance, reduces: false)
        }
        groupCount >>= mergedStageCount
        distance <<= mergedStageCount
    }
    // Every stage but the one-group last.
    while groupCount > 1 {
        let offset = NttTableLayout.inverseOffset(degree: degree, distance: distance)
        let twiddles = transform.twiddles.advanced(by: offset)
        let stage = Transform(degree: degree, modulus: transform.modulus, twiddles: twiddles)
        let reduces = bound.addInversePass(factor: LazyBound.inverseGrowth)
        // Decided per stage: distance 4 runs on half vectors.
        switch (distance >= pairedLaneCount, reduces) {
        case (true, true):
            inverseStage(&data, tables, stage, groupCount: groupCount, distance: distance, reduces: true)
        case (true, false):
            inverseStage(&data, tables, stage, groupCount: groupCount, distance: distance, reduces: false)
        case (false, true):
            inverseDistance4Stage(&data, tables, stage, groupCount: groupCount, reduces: true)
        case (false, false):
            inverseDistance4Stage(&data, tables, stage, groupCount: groupCount, reduces: false)
        }
        groupCount >>= 1
        distance <<= 1
    }
    if bound.addInversePass(factor: LazyBound.inverseGrowth) {
        inverseLastStage(&data, transform, scale: scale, reduces: true)
    } else {
        inverseLastStage(&data, transform, scale: scale, reduces: false)
    }
}

// MARK: Kernel

/// The SIMD NTT kernel's NEON build, which `SelectedSimdNttKernel` picks in every arm64 build.
@usableFromInline
enum NeonNttKernel: SimdNttKernel {
    /// No tables: the NEON kernel reads only the NTT's own twiddles.
    @usableFromInline
    struct Tables: Sendable {
        @inlinable
        init() {}
    }

    @inlinable static var isBuilt: Bool {
        true
    }

    /// Every arm64 CPU has NEON.
    @inlinable static var cpuSupportsKernel: Bool {
        true
    }

    @usableFromInline static let minimumDegree = neonNttMinimumDegree

    @usableFromInline static let modulusLimit = neonNttModulusLimit

    @inlinable
    static func makeTables<Scalar: ScalarType>(
        roots: MultiplyConstantArrayModulus<Scalar>,
        inverseRoots _: MultiplyConstantArrayModulus<Scalar>) throws -> Tables
    {
        // Validated for every kernel alike, though the NEON kernel reads the twiddles from the context.
        _ = try kernelTwiddles(roots)
        return Tables()
    }

    /// Runs the forward NTT of `data` in place on the NEON kernel, inputs and outputs in `[0, q)`.
    ///
    /// - Parameters:
    ///   - data: The bytes of `degree` UInt32 coefficients mod `roots.modulus`.
    ///   - degree: The polynomial degree.
    ///   - roots: The Swift NTT's root-of-unity powers and their factors.
    ///   - tables: Unused: the NEON kernel needs no tables beyond `roots`.
    /// - Returns: `false`, leaving `data` untouched, unless the kernel takes the degree, modulus and tables, and `data`
    ///   holds `degree` coefficients.
    @usableFromInline
    static func forward(
        _ data: inout MutableRawSpan,
        degree: Int,
        roots: MultiplyConstantArrayModulus<UInt32>,
        tables _: Tables) -> Bool
    {
        guard neonKernelTakes(degree: degree, roots: roots), data.byteCount == degree * coefficientByteCount else {
            return false
        }
        let tables: TwiddleTables = (roots.multiplicands.span.bytes, roots.factors.span.bytes)
        let transform = Transform(degree: degree, modulus: LaneModulus(roots.modulus), twiddles: Twiddles(start: 0))
        forwardTransform(&data, tables, transform)
        return true
    }

    /// Runs the inverse NTT of `data` in place on the NEON kernel, including the scaling by the inverse of the degree,
    /// inputs and outputs in `[0, q)`.
    ///
    /// - Parameters:
    ///   - data: The bytes of `degree` UInt32 coefficients mod `inverseRoots.modulus`.
    ///   - degree: The polynomial degree.
    ///   - inverseRoots: The Swift NTT's reordered inverse root-of-unity powers and their factors.
    ///   - tables: Unused: the NEON kernel needs no tables beyond `inverseRoots`.
    ///   - inverseDegree: Multiplication by the inverse of the degree.
    ///   - inverseDegreeRoot: Multiplication by `(degree * w^degree)^-1`, for `w` the root of unity.
    /// - Returns: `false`, leaving `data` untouched, unless the kernel takes the degree, modulus and tables, both
    ///   scalings are mod the tables' modulus, and `data` holds `degree` coefficients.
    @usableFromInline
    // swiftlint:disable:next function_parameter_count attributes
    static func inverse(
        _ data: inout MutableRawSpan,
        degree: Int,
        inverseRoots: MultiplyConstantArrayModulus<UInt32>,
        tables _: Tables,
        inverseDegree: MultiplyConstantModulus<UInt32>,
        inverseDegreeRoot: MultiplyConstantModulus<UInt32>) -> Bool
    {
        guard neonKernelTakes(degree: degree, roots: inverseRoots),
              inverseDegree.modulus == inverseRoots.modulus,
              inverseDegreeRoot.modulus == inverseRoots.modulus,
              data.byteCount == degree * coefficientByteCount
        else {
            return false
        }
        let scale = InverseScale(inverseDegree: inverseDegree, inverseDegreeRoot: inverseDegreeRoot)
        let tables: TwiddleTables = (inverseRoots.multiplicands.span.bytes, inverseRoots.factors.span.bytes)
        let transform = Transform(
            degree: degree,
            modulus: LaneModulus(inverseRoots.modulus),
            twiddles: Twiddles(start: 0))
        inverseTransform(&data, tables, transform, scale: scale)
        return true
    }
}
#endif
