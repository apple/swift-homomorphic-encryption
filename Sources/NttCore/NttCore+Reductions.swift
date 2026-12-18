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

/// Where a run of 2 or 3 stages reduces, from the bound tracked stage by stage: the forward's `x` inputs
/// (`NttLazyBound.addForwardPass`) or the inverse's sums (`NttLazyBound.addInverseStage`).
///
/// An inverse stage reduces its sums, not the next stage's inputs: only a sum grows, a difference leaves the twiddle
/// multiplication reduced, so reducing the sums, half the rows, leaves every row reduced, at half the cost and for a
/// lower bound.
///
/// A run that would reduce at more than one of its stages reduces at every stage instead. Moduli with room for 3
/// stages need at most one reduction per run of 3, so the stages specialize for these five cases only.
@usableFromInline
enum NttStageReduction {
    case everyStage
    case firstStage
    case never
    case secondStage
    case thirdStage

    /// Adds `stageCount` forward stages, at most 3, to `bound` and returns where they reduce their `x` inputs.
    @inlinable
    @inline(always)
    init(forwardStageCount stageCount: Int, bound: inout NttLazyBound) {
        var stages = 0
        for stage in 0..<stageCount where bound.addForwardPass(growth: NttLazyBound.forwardGrowth) {
            stages |= 1 << stage
        }
        self.init(stages: stages)
        if self == .everyStage {
            bound.current = NttLazyBound.reduced + NttLazyBound.forwardGrowth
        }
    }

    /// Adds `stageCount` inverse stages, at most 3, to `bound` and returns where they reduce their sums.
    @inlinable
    @inline(always)
    init(inverseStageCount stageCount: Int, bound: inout NttLazyBound) {
        var stages = 0
        for stage in 0..<stageCount where bound.addInverseStage() {
            stages |= 1 << stage
        }
        self.init(stages: stages)
        if self == .everyStage {
            bound.current = NttLazyBound.reduced
        }
    }

    /// The run's reductions from a bit per stage, more than one of them reducing at every stage.
    @inlinable
    @inline(always)
    init(stages: Int) {
        self = switch stages {
        case 0: .never
        case 1: .firstStage
        case 2: .secondStage
        case 4: .thirdStage
        default: .everyStage
        }
    }

    /// Returns whether stage `stage` (from 0) of the run reduces.
    @inlinable
    @inline(always)
    func reduces(stage: Int) -> Bool {
        switch self {
        case .never: false
        case .firstStage: stage == 0
        case .secondStage: stage == 1
        case .thirdStage: stage == 2
        case .everyStage: true
        }
    }
}

/// The coefficients' bound in units of the modulus, against the `floor(2^(b-1) / q)` a signed b-bit coefficient holds.
@usableFromInline
struct NttLazyBound {
    /// Bound after a reduction.
    @usableFromInline static let reduced: UInt64 = 1
    /// Growth per forward stage.
    @usableFromInline static let forwardGrowth: UInt64 = 1
    /// Factor per inverse stage.
    @usableFromInline static let inverseGrowth: UInt64 = 2

    /// Growth per pass of three forward stages.
    @inlinable static var forwardMergedGrowth: UInt64 {
        UInt64(NttCore.mergedStageCount) * forwardGrowth
    }

    /// Factor per pass of 3 inverse stages: `inverseGrowth` cubed.
    @inlinable static var inverseMergedGrowth: UInt64 {
        inverseGrowth * inverseGrowth * inverseGrowth
    }

    @usableFromInline var current: UInt64 = reduced
    @usableFromInline let limit: UInt64
    /// Whether every inverse stage reduces its sums (`NttColumns.reducesEveryInverseSum`).
    @usableFromInline let reducesEveryInverseSum: Bool

    /// Whether a pass of 3 forward stages fits from reduced inputs, so the stages may merge: a limit of at least 4.
    @inlinable var fitsForwardMergedPass: Bool {
        Self.reduced + Self.forwardMergedGrowth <= limit
    }

    /// Creates the bound of reduced coefficients mod `modulus`, below `2^(b-2)` for b-bit `Scalar`: the limit is below
    /// `2^63 / 3`, so four times it fits.
    @inlinable
    @inline(always)
    init<Scalar: CoreScalarType>(modulus: Scalar, reducesEveryInverseSum: Bool = false) {
        typealias Wide = Scalar.DoubleWidth
        self.limit = UInt64(truncatingIfNeeded: (Wide(1) << (Scalar.bitWidth - 1)) / Wide(modulus))
        self.reducesEveryInverseSum = reducesEveryInverseSum
    }

    /// Adds a forward pass that grows the bound by `growth`, reducing its inputs first if the bound would grow past the
    /// limit, and returns whether it does.
    @inlinable
    @inline(always)
    mutating func addForwardPass(growth: UInt64) -> Bool {
        let reduces = current + growth > limit
        current = (reduces ? Self.reduced : current) + growth
        return reduces
    }

    /// Adds an inverse stage and returns whether it reduces its sums: where the next stage's sums would pass the
    /// limit, as late as they can, or every stage's with `reducesEveryInverseSum`. Every stage's sums fit: the first
    /// stage's inputs are reduced, and every modulus the core takes has a limit of at least 2.
    @inlinable
    @inline(always)
    mutating func addInverseStage() -> Bool {
        let sums = Self.inverseGrowth * current
        let reduces = reducesEveryInverseSum || Self.inverseGrowth * sums > limit
        current = reduces ? Self.reduced : sums
        return reduces
    }
}

/// The inverse's last-stage scalings: the inverse of the degree for the sums, and the inverse of the product of the
/// degree and the root's degree-th power for the differences, each as a twiddle of the columns that read it
/// (`NttColumns.twiddleFactor(_:)`).
@usableFromInline
struct NttInverseScale<Scalar: CoreScalarType>: Sendable {
    @usableFromInline let sumRoot, sumFactor: Scalar.SignedScalar
    @usableFromInline let differenceRoot, differenceFactor: Scalar.SignedScalar

    @inlinable
    @inline(always)
    init<Columns: NttColumns>(_: Columns.Type, inverseDegree: MultiplyConstantModulus<Scalar>,
                              inverseDegreeRoot: MultiplyConstantModulus<Scalar>) where Columns.Scalar == Scalar
    {
        self.sumRoot = Scalar.SignedScalar(bitPattern: inverseDegree.multiplicand)
        self.sumFactor = Scalar.SignedScalar(bitPattern: Columns.twiddleFactor(inverseDegree.factor))
        self.differenceRoot = Scalar.SignedScalar(bitPattern: inverseDegreeRoot.multiplicand)
        self.differenceFactor = Scalar.SignedScalar(bitPattern: Columns.twiddleFactor(inverseDegreeRoot.factor))
    }
}

extension NttCore {
    /// Returns `y mod q` in `(-q, q)` for `|y| < 2^(b-1)`: Barrett reduction.
    @inlinable
    @inline(always)
    static func reduceLazily<Columns: NttColumns>(_: Columns.Type, _ y: Columns.Column,
                                                  modulus: NttLaneModulus<Columns.Scalar>) -> Columns.Column
    {
        Columns.add(y, Columns.multiplyLow(Columns.roundingDoublingHigh(y, Columns.broadcast(modulus.reduceFactor)),
                                           Columns.broadcast(modulus.negated)))
    }

    /// Returns `y mod q` from a signed coefficient, its remainder: like `centeredToRemainder(modulus:)`, for a wider
    /// input.
    ///
    /// - Input: `y` in `[-q, q)`.
    /// - Output: `y mod q` in `[0, q)`: the smaller of `y` and `y + q` read as unsigned, which is `y + q` exactly when
    ///   `y` is negative.
    @inlinable
    @inline(always)
    static func signedToRemainder<Columns: NttColumns>(_: Columns.Type, _ y: Columns.Column,
                                                       modulus: NttLaneModulus<Columns.Scalar>) -> Columns.Column
    {
        Columns.unsignedMinimum(y, Columns.add(y, Columns.broadcast(modulus.value)))
    }

    /// Returns `y mod q` from a signed coefficient of twice the range, its remainder.
    ///
    /// - Input: `y` in `[-2q, 2q)`.
    /// - Output: `y mod q` in `[0, q)`: `y + 2q` for negative `y`, as in `signedToRemainder(_:_:modulus:)`, then
    ///   less `q` where the result is at least `q`. Two minimums, instead of the lazy reduction's multiplies before
    ///   `signedToRemainder(_:_:modulus:)`.
    @inlinable
    @inline(always)
    static func signedToRemainder<Columns: NttColumns>(_: Columns.Type, doubled y: Columns.Column,
                                                       modulus: NttLaneModulus<Columns.Scalar>) -> Columns.Column
    {
        let nonNegative = Columns.unsignedMinimum(y, Columns.add(y, Columns.broadcast(modulus.doubled)))
        return Columns.unsignedMinimum(nonNegative, Columns.add(nonNegative, Columns.broadcast(modulus.negated)))
    }

    /// Returns a butterfly's sum `y` reduced into `(-q, q)`: by `Columns.reduceOnce` where every inverse stage reduces
    /// its sums and keeps them within `[-2q, 2q)`, otherwise lazily.
    @inlinable
    @inline(always)
    static func reduceSum<Columns: NttColumns>(_: Columns.Type, _ y: Columns.Column,
                                               modulus: NttLaneModulus<Columns.Scalar>) -> Columns.Column
    {
        Columns.reducesEveryInverseSum ? Columns.reduceOnce(y, modulus: modulus)
            : reduceLazily(Columns.self, y, modulus: modulus)
    }
}
