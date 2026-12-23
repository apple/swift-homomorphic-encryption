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

public import ModularArithmetic

/// The bytes of one direction's twiddle tables, as the stages read them: the roots and the factors
/// `NttColumns.multiplyTwiddle` takes, at the same index.
@usableFromInline
package typealias NttTwiddleBytes = (roots: RawSpan, factors: RawSpan)

/// The order a target reads one direction's twiddles in: the context's order (`NttTableLayout`), but for the fused
/// small stages whose blocks read theirs as columns.
///
/// A stage with `g` twiddles per group of `1 << smallStageCount` coefficients reads each block's `g * laneCount`
/// entries as `g` columns, column k the k-th twiddle of every group: each block's run of entries transposed, so the
/// columns are plain loads, not shuffles of interleaved entries.
@usableFromInline
struct NttTwiddleLayout {
    @usableFromInline let laneCount: Int
    @usableFromInline let smallStageCount: Int
    @usableFromInline let isInverse: Bool

    /// The layout `Target` reads the inverse's twiddles in if `inverse`, otherwise the forward's.
    @inlinable
    init<Target: NttTarget>(_: Target.Type, inverse: Bool) {
        self.laneCount = Target.laneCount
        self.smallStageCount = Target.smallStageCount
        self.isInverse = inverse
    }

    /// Returns `entries` (`degree` of them, in the context's layout) in this layout, for a degree the target takes.
    ///
    /// Stages with 1 twiddle per group, and columns of 1 coefficient, keep the context's order and write nothing:
    /// an unchanged result shares the storage of `entries`.
    @inlinable
    func arranged<Entry>(_ entries: [Entry], degree: Int) -> [Entry] {
        guard laneCount > 1 else {
            return entries
        }
        var arranged = entries
        for stage in 0..<smallStageCount where (1 << (smallStageCount - 1)) >> stage > 1 {
            let distance = 1 << stage
            let start = isInverse ? NttTableLayout.inverseOffset(degree: degree, distance: distance)
                : NttTableLayout.forwardOffset(degree: degree, distance: distance)
            // Twiddles per group and per block of `laneCount` groups.
            let groupTwiddleCount = (1 << (smallStageCount - 1)) / distance
            let blockTwiddleCount = groupTwiddleCount * laneCount
            for index in 0..<(degree / (2 * distance)) {
                let block = index / blockTwiddleCount, inBlock = index % blockTwiddleCount
                let group = inBlock / groupTwiddleCount, twiddle = inBlock % groupTwiddleCount
                let contextIndex = start + index
                let arrangedIndex = start + block * blockTwiddleCount + twiddle * laneCount + group
                arranged[arrangedIndex] = entries[contextIndex]
            }
        }
        return arranged
    }
}

/// One direction's twiddles as a target reads them: the roots and the factors `NttColumns.multiplyTwiddle` takes
/// (`NttColumns.twiddleFactor(_:)`) in the target's layout.
@usableFromInline
struct NttTwiddles<Scalar: CoreScalarType>: Sendable {
    @usableFromInline let roots: [Scalar]
    @usableFromInline let factors: [Scalar]

    /// Creates the twiddles `Target` reads from the context's: its root-of-unity powers if not `inverse`, else its
    /// reordered inverse ones, one per coefficient and with one factor per root, for a degree and modulus the target
    /// takes.
    @inlinable
    init<Target: NttTarget>(_: Target.Type, _ twiddles: MultiplyConstantArrayModulus<Scalar>, inverse: Bool)
        where Target.Scalar == Scalar
    {
        let degree = twiddles.multiplicands.count
        let layout = NttTwiddleLayout(Target.self, inverse: inverse)
        // For columns of one coefficient `arranged` returns its entries as they are, so the roots, and the factors a
        // target takes as they are, share the context's storage.
        self.roots = layout.arranged(twiddles.multiplicands, degree: degree)
        self.factors = layout.arranged(
            Target.takesContextFactors ? twiddles.factors : twiddles.factors.map(Target.twiddleFactor), degree: degree)
    }
}

/// A context's tables as `Target`'s transforms read them: both directions' twiddles in its layout, the modulus and the
/// inverse's scaling.
@usableFromInline
package struct NttTransformTables<Target: NttTarget>: Sendable {
    /// Coefficients per transform, and entries per table.
    @usableFromInline let degree: Int
    @usableFromInline let modulus: NttLaneModulus<Target.Scalar>
    @usableFromInline let forward: NttTwiddles<Target.Scalar>
    @usableFromInline let inverse: NttTwiddles<Target.Scalar>
    @usableFromInline let scale: NttInverseScale<Target.Scalar>

    /// Creates `Target`'s tables from a context's forward and reordered inverse twiddles and the inverse's scalings:
    /// multiplication by the inverse of the degree, and by `(degree * w^degree)^-1` for `w` the root of unity.
    ///
    /// Returns `nil` unless `Target` takes the degree and modulus, the inverse twiddles have the forward's degree and
    /// modulus, each table has one factor per root, and both scalings are mod the same modulus.
    @inlinable
    package init?(roots: MultiplyConstantArrayModulus<Target.Scalar>,
                  inverseRoots: MultiplyConstantArrayModulus<Target.Scalar>,
                  inverseDegree: MultiplyConstantModulus<Target.Scalar>,
                  inverseDegreeRoot: MultiplyConstantModulus<Target.Scalar>)
    {
        let degree = roots.multiplicands.count, modulus = roots.modulus
        guard NttCore.takes(Target.self, degree: degree, modulus: UInt64(modulus)), roots.factors.count == degree,
              inverseRoots.multiplicands.count == degree, inverseRoots.factors.count == degree,
              inverseRoots.modulus == modulus, inverseDegree.modulus == modulus, inverseDegreeRoot.modulus == modulus
        else {
            return nil
        }
        self.degree = degree
        self.modulus = NttLaneModulus(modulus)
        self.forward = NttTwiddles(Target.self, roots, inverse: false)
        self.inverse = NttTwiddles(Target.self, inverseRoots, inverse: true)
        self.scale = NttInverseScale(Target.self, inverseDegree: inverseDegree, inverseDegreeRoot: inverseDegreeRoot)
    }
}

/// A column of twiddles and the factors `NttColumns.multiplyTwiddle` takes (`NttColumns.twiddleFactor(_:)`): one
/// twiddle in every coefficient or a small stage's column of one twiddle per group.
@usableFromInline
package struct NttTwiddleColumn<Column: BitwiseCopyable>: BitwiseCopyable {
    @usableFromInline package let root: Column
    @usableFromInline package let factor: Column

    @inlinable
    @inline(always)
    package init(root: Column, factor: Column) {
        self.root = root
        self.factor = factor
    }
}

extension NttCore {
    /// Returns table entry `index` in every coefficient of a column.
    @inlinable
    @inline(always)
    static func twiddle<Columns: NttColumns>(_: Columns.Type, in tables: NttTwiddleBytes,
                                             at index: Int) -> NttTwiddleColumn<Columns.Column>
    {
        typealias Lane = Columns.Scalar.SignedScalar
        // Unchecked: each table holds `degree` entries (`NttTransformTables.init`), see `NttColumns.load`.
        let offset = index &* Columns.entryByteCount
        return NttTwiddleColumn(
            root: Columns.broadcast(tables.roots.unsafeLoad(fromUncheckedByteOffset: offset, as: Lane.self)),
            factor: Columns.broadcast(tables.factors.unsafeLoad(fromUncheckedByteOffset: offset, as: Lane.self)))
    }

    /// Returns `count` twiddles from table entry `start` on, each in every coefficient of a column, repeated to fill
    /// 4: a stage's for a pass or a single stage as `forwardButterflies` reads them.
    ///
    /// Important: array literals here and in `twiddleColumns`, not `InlineArray`'s closure initializer: its
    /// specializations over a 256-bit column are weak symbols other modules can emit too (see `NttAvx2`).
    @inlinable
    @inline(always)
    static func twiddles<Columns: NttColumns>(_: Columns.Type, in tables: NttTwiddleBytes, from start: Int,
                                              count: Int) -> InlineArray<4, NttTwiddleColumn<Columns.Column>>
    {
        let last = count &- 1
        return [twiddle(Columns.self, in: tables, at: start),
                twiddle(Columns.self, in: tables, at: start &+ (1 & last)),
                twiddle(Columns.self, in: tables, at: start &+ (2 & last)),
                twiddle(Columns.self, in: tables, at: start &+ (3 & last))]
    }

    /// Returns the twiddle column from table entry `start` on: twiddle k of a block's group k.
    @inlinable
    @inline(always)
    static func twiddleColumn<Columns: NttColumns>(_: Columns.Type, in tables: NttTwiddleBytes,
                                                   from start: Int) -> NttTwiddleColumn<Columns.Column>
    {
        NttTwiddleColumn(root: Columns.load(Columns.Column.self, from: tables.roots, at: start),
                         factor: Columns.load(Columns.Column.self, from: tables.factors, at: start))
    }

    /// Returns a small stage's `count` twiddle columns from table entry `start` on, repeated to fill 4: a block's
    /// run of entries in `NttTwiddleLayout`'s order, column k the k-th twiddle of every group.
    ///
    /// Important: array literals here and in `twiddles`, not `InlineArray`'s closure initializer: its
    /// specializations over a 256-bit column are weak symbols other modules can emit too (see `NttAvx2`).
    @inlinable
    @inline(always)
    static func twiddleColumns<Columns: NttColumns>(_: Columns.Type, in tables: NttTwiddleBytes, from start: Int,
                                                    count: Int) -> InlineArray<4, NttTwiddleColumn<Columns.Column>>
    {
        let last = count &- 1, laneCount = Columns.laneCount
        return [twiddleColumn(Columns.self, in: tables, from: start),
                twiddleColumn(Columns.self, in: tables, from: start &+ (1 & last) &* laneCount),
                twiddleColumn(Columns.self, in: tables, from: start &+ (2 & last) &* laneCount),
                twiddleColumn(Columns.self, in: tables, from: start &+ (3 & last) &* laneCount)]
    }
}
