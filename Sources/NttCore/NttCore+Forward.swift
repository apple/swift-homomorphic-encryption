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

extension NttCore {
    /// Runs the forward NTT: 3-stage passes if `Target.mergesStages`, while the bound allows and their rows are at
    /// least `Target.mergedMinimumRowDistance` apart, single stages down to `1 << Target.smallStageCount`, then the
    /// fused stages of the smaller distances, which leave the outputs in `[0, q)`.
    @inlinable
    @inline(never)
    static func forwardTransform<Target: NttTarget>(
        _: Target.Type,
        _ span: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        degree: Int,
        modulus: NttLaneModulus<Target.Scalar>)
    {
        // Code-gen: a local span: stores through the parameter's could alias the span itself, and LLVM would reload its
        // base before every vector store.
        var data = span._mutatingExtracting(...)
        var bound = NttLazyBound(modulus: Target.Scalar(bitPattern: modulus.value))
        var groupCount = 1, distance = degree >> 1
        let mergesStages = Target.mergesStages && bound.fitsForwardMergedPass
        // A pass's rows are `distance / 4` apart, its last stage's distance: at least the target's row distance and
        // above the fused small stages.
        let mergedMinimumDistance = max(Target.mergedMinimumRowDistance, 1 << Target.smallStageCount)
        while mergesStages, distance >> 2 >= mergedMinimumDistance {
            if bound.addForwardPass(growth: NttLazyBound.forwardMergedGrowth) {
                forwardThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, groupCount: groupCount,
                                   distance: distance, reduces: true)
            } else {
                forwardThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, groupCount: groupCount,
                                   distance: distance, reduces: false)
            }
            groupCount <<= mergedStageCount
            distance >>= mergedStageCount
        }
        // Single stages down to the fused small stages' largest distance.
        forwardStages(Target.self, &data, twiddles: tables, modulus: modulus, groupCount: &groupCount,
                      distance: &distance, aboveDistance: 1 << (Target.smallStageCount &- 1), bound: &bound)
        // The fused small stages: 2 on columns of groups of 4, or 3 on columns of groups of 8. The last of 3 always
        // reduces its `x` inputs (see `forwardLastThreeStages`), and so does the last of 2 with
        // `Target.reducesLastSmallStage`; the bound decides the other reductions. A reduced stage has room for its
        // growth as every modulus the core takes has a limit of at least 2.
        if Target.smallStageCount == smallStageCounts.lowerBound, Target.reducesLastSmallStage {
            if NttStageReduction(forwardStageCount: 1, bound: &bound) == .never {
                forwardLastTwoStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                     reduction: .secondStage)
            } else {
                forwardLastTwoStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                     reduction: .everyStage)
            }
            return
        }
        // A run of 2 stages has no 3rd: `.thirdStage` cannot occur.
        switch NttStageReduction(forwardStageCount: smallStageCounts.lowerBound, bound: &bound) {
        case .never:
            forwardSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .never)
        case .firstStage:
            forwardSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .firstStage)
        case .secondStage:
            forwardSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .secondStage)
        case .thirdStage, .everyStage:
            forwardSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .everyStage)
        }
    }

    /// Runs the fused forward small stages, 2 or 3 of them as `Target` says; `reduction` is a literal at every call.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardSmallStages<Target: NttTarget>(
        _: Target.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Target.Scalar>,
        degree: Int,
        reduction: NttStageReduction)
    {
        if Target.smallStageCount == smallStageCounts.lowerBound {
            forwardLastTwoStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                 reduction: reduction)
        } else {
            forwardLastThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                   reduction: reduction)
        }
    }

    /// Runs the forward stages with distances t, t / 2 and t / 4 in one pass, on 8 rows t / 4 apart.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardThreeStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        groupCount: Int,
        distance: Int,
        reduces: Bool)
    {
        let quarter = distance &>> 2
        for group in 0..<groupCount {
            let index = groupCount &+ group
            let first = twiddles(Columns.self, in: tables, from: index, count: 1)
            let second = twiddles(Columns.self, in: tables, from: 2 &* index, count: 2)
            let third = twiddles(Columns.self, in: tables, from: 4 &* index, count: 4)
            let base = 2 &* group &* distance
            for column in 0..<(quarter / Columns.laneCount) {
                let start = base &+ column &* Columns.laneCount
                var rows: InlineArray<8, Columns.Column> = loadRows(Columns.self, data, from: start, stride: quarter)
                forwardButterflies(Columns.self, &rows, distance: 4, twiddles: first, reduces: reduces,
                                   modulus: modulus)
                forwardButterflies(Columns.self, &rows, distance: 2, twiddles: second, reduces: false, modulus: modulus)
                forwardButterflies(Columns.self, &rows, distance: 1, twiddles: third, reduces: false, modulus: modulus)
                storeRows(Columns.self, rows, to: &data, at: start, stride: quarter)
            }
        }
    }

    /// Runs one forward stage of distance `distance`, a multiple of `Columns.laneCount`.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardStage<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        groupCount: Int,
        distance: Int,
        reduces: Bool)
    {
        for group in 0..<groupCount {
            let twiddle = twiddles(Columns.self, in: tables, from: groupCount &+ group, count: 1)
            for column in 0..<(distance / Columns.laneCount) {
                let start = 2 &* group &* distance &+ column &* Columns.laneCount
                var rows: InlineArray<2, Columns.Column> = loadRows(Columns.self, data, from: start, stride: distance)
                forwardButterflies(Columns.self, &rows, distance: 1, twiddles: twiddle, reduces: reduces,
                                   modulus: modulus)
                storeRows(Columns.self, rows, to: &data, at: start, stride: distance)
            }
        }
    }

    /// Runs the forward NTT on columns of 1 coefficient without fused small stages (`fusesSmallStages`): single
    /// stages down to distance 2, then the last stage into `[0, q)`.
    @inlinable
    @inline(never)
    static func forwardSingleStages<Target: NttTarget>(
        _: Target.Type,
        _ span: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        degree: Int,
        modulus: NttLaneModulus<Target.Scalar>)
    {
        var data = span._mutatingExtracting(...)
        var bound = NttLazyBound(modulus: Target.Scalar(bitPattern: modulus.value))
        var groupCount = 1, distance = degree >> 1
        forwardStages(Target.self, &data, twiddles: tables, modulus: modulus, groupCount: &groupCount,
                      distance: &distance, aboveDistance: 1, bound: &bound)
        if distance == 1 {
            forwardLastStage(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree)
        }
    }

    /// Runs single forward stages from `distance` on while it is above `aboveDistance`, each reducing its `x` inputs
    /// where `bound` needs it, and leaves `groupCount` and `distance` at the next stage's.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        groupCount: inout Int,
        distance: inout Int,
        aboveDistance: Int,
        bound: inout NttLazyBound)
    {
        while distance > aboveDistance {
            if bound.addForwardPass(growth: NttLazyBound.forwardGrowth) {
                forwardStage(Columns.self, &data, twiddles: tables, modulus: modulus, groupCount: groupCount,
                             distance: distance, reduces: true)
            } else {
                forwardStage(Columns.self, &data, twiddles: tables, modulus: modulus, groupCount: groupCount,
                             distance: distance, reduces: false)
            }
            groupCount <<= 1
            distance >>= 1
        }
    }

    /// Runs the forward stage of distance 1 on columns of one coefficient, outputs in `[0, q)`: each pair's `x` reduced
    /// whatever the bound, which leaves room for the stage's growth, and two minimums bring its outputs to `[0, q)`.
    @inlinable
    @inline(always)
    static func forwardLastStage<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int)
    {
        let groupCount = degree &>> 1
        for group in 0..<groupCount {
            let start = 2 &* group
            var rows: InlineArray<2, Columns.Column> = loadRows(Columns.self, data, from: start, stride: 1)
            forwardButterflies(Columns.self, &rows, distance: 1,
                               twiddles: twiddles(Columns.self, in: tables, from: groupCount &+ group, count: 1),
                               reduces: true, modulus: modulus)
            storeRows(Columns.self, remainderOutputs(Columns.self, rows, inputsReduced: true, modulus: modulus),
                      to: &data, at: start, stride: 1)
        }
    }

    /// Runs the forward stages of distances 2 and 1 in one pass, outputs in `[0, q)`: blocks of `Columns.laneCount`
    /// groups of 4 coefficients, transposed so that each butterfly runs on whole columns. With scalar columns the
    /// vectorizer loads the groups deinterleaved.
    ///
    /// With reduced `x` inputs the last stage's outputs are in (-2q, 2q), which two minimums bring to [0, q); otherwise
    /// each output is reduced first. Only with `Target.reducesLastSmallStage` does the last stage reduce just for that:
    /// where the multiply is one instruction, a lazy reduction costs as much as it saves.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardLastTwoStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        reduction: NttStageReduction)
    {
        // The distance-2 stage's groups.
        let groupCount = degree &>> 2
        for block in 0..<(groupCount / Columns.laneCount) {
            let group = block &* Columns.laneCount, start = 4 &* group
            let index = groupCount &+ group
            var rows = Columns.loadGroupsOfFour(data, from: start)
            let firstTwiddles = twiddleColumns(Columns.self, in: tables, from: index, count: 1)
            forwardButterflies(Columns.self, &rows, distance: 2, twiddles: firstTwiddles,
                               reduces: reduction.reduces(stage: 0), modulus: modulus)
            let secondTwiddles = twiddleColumns(Columns.self, in: tables, from: 2 &* index, count: 2)
            forwardButterflies(Columns.self, &rows, distance: 1, twiddles: secondTwiddles,
                               reduces: reduction.reduces(stage: 1), modulus: modulus)
            Columns.storeGroupsOfFour(
                remainderOutputs(Columns.self, rows, inputsReduced: reduction.reduces(stage: 1), modulus: modulus),
                to: &data, at: start)
        }
    }

    /// Runs the forward stages of distances 4, 2 and 1, outputs in `[0, q)`: on blocks of `Columns.laneCount` groups of
    /// eight coefficients as eight columns of coefficient k of every group, one sweep per stage. The first sweep
    /// transposes the blocks into columns and the last transposes them back. `reduction` places the first two stages'
    /// reductions; the last reduces its `x` inputs whatever the bound, so two minimums bring its outputs to [0, q):
    /// with an emulated multiply, 4 reductions cost less than 8 of the outputs.
    ///
    /// One sweep per stage, not one for all three: a block's 3 stages in one loop body are one long chain of dependent
    /// multiplies, so one iteration's chain does not overlap the next's.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardLastThreeStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        reduction: NttStageReduction)
    {
        // The distance-4 stage's groups.
        let laneCount = Columns.laneCount, groupCount = degree &>> 3, blockCount = groupCount / laneCount
        for block in 0..<blockCount {
            let group = block &* laneCount, start = 8 &* group
            var rows = Columns.loadGroupsOfEight(data, from: start)
            forwardButterflies(Columns.self, &rows, distance: 4,
                               twiddles: twiddleColumns(Columns.self, in: tables, from: groupCount &+ group, count: 1),
                               reduces: reduction.reduces(stage: 0), modulus: modulus)
            storeRows(Columns.self, rows, to: &data, at: start, stride: laneCount)
        }
        for block in 0..<blockCount {
            let group = block &* laneCount, start = 8 &* group
            var rows: InlineArray<8, Columns.Column> = loadRows(Columns.self, data, from: start, stride: laneCount)
            forwardButterflies(Columns.self, &rows, distance: 2,
                               twiddles: twiddleColumns(Columns.self, in: tables,
                                                        from: 2 &* (groupCount &+ group), count: 2),
                               reduces: reduction.reduces(stage: 1), modulus: modulus)
            storeRows(Columns.self, rows, to: &data, at: start, stride: laneCount)
        }
        for block in 0..<blockCount {
            let group = block &* laneCount, start = 8 &* group
            var rows: InlineArray<8, Columns.Column> = loadRows(Columns.self, data, from: start, stride: laneCount)
            forwardButterflies(Columns.self, &rows, distance: 1,
                               twiddles: twiddleColumns(Columns.self, in: tables,
                                                        from: 4 &* (groupCount &+ group), count: 4),
                               reduces: true, modulus: modulus)
            Columns.storeGroupsOfEight(remainderOutputs(Columns.self, rows, inputsReduced: true, modulus: modulus),
                                       to: &data, at: start)
        }
    }
}
