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
    /// Runs the inverse NTT, including the scaling: the stages of distances below `1 << Target.smallStageCount`
    /// in one pass, single stages up to the first distance of `Target.mergedMinimumRowDistance`, 3-stage passes if
    /// `Target.mergesStages` while 8 groups or more remain and one reduction per pass is enough, single stages down to
    /// 2 groups, finally the scaled last stage. Every stage reduces its sums where the bound needs it.
    @inlinable
    @inline(never)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseTransform<Target: NttTarget>(
        _: Target.Type,
        _ span: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        degree: Int,
        modulus: NttLaneModulus<Target.Scalar>,
        scale: NttInverseScale<Target.Scalar>)
    {
        // A local span, as in `forwardTransform`.
        var data = span._mutatingExtracting(...)
        var bound = NttLazyBound(modulus: Target.Scalar(bitPattern: modulus.value),
                                 reducesEveryInverseSum: Target.reducesEveryInverseSum)
        // `.thirdStage` occurs with three small stages only; two treat it as `.never`.
        switch NttStageReduction(inverseStageCount: Target.smallStageCount, bound: &bound) {
        case .never:
            inverseSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .never)
        case .firstStage:
            inverseSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .firstStage)
        case .secondStage:
            inverseSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .secondStage)
        case .thirdStage:
            inverseSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .thirdStage)
        case .everyStage:
            inverseSmallStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               reduction: .everyStage)
        }
        var distance = 1 << Target.smallStageCount, groupCount = degree / (2 * distance)
        // With room for 3 stages from a reduced row, a pass reduces the sums of one stage at most; reducing every
        // stage's sums needs no room.
        let mergesStages = Target.mergesStages
            && (Target.reducesEveryInverseSum || NttLazyBound.inverseMergedGrowth * NttLazyBound.reduced <= bound.limit)
        // Single stages up to the passes' smallest distance, and once no full pass of 8 groups is left.
        while groupCount > 1,
              !mergesStages || distance < Target.mergedMinimumRowDistance || groupCount < mergedRowCount
        {
            inverseSingleStage(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               groupCount: groupCount, distance: distance, bound: &bound)
            groupCount >>= 1
            distance <<= 1
        }
        while groupCount >= mergedRowCount {
            switch NttStageReduction(inverseStageCount: mergedStageCount, bound: &bound) {
            case .never:
                inverseThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                   groupCount: groupCount, distance: distance, reduction: .never)
            case .firstStage:
                inverseThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                   groupCount: groupCount, distance: distance, reduction: .firstStage)
            case .secondStage:
                inverseThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                   groupCount: groupCount, distance: distance, reduction: .secondStage)
            case .thirdStage:
                inverseThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                   groupCount: groupCount, distance: distance, reduction: .thirdStage)
            case .everyStage:
                inverseThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                   groupCount: groupCount, distance: distance, reduction: .everyStage)
            }
            groupCount >>= mergedStageCount
            distance <<= mergedStageCount
        }
        inverseStagesBeforeLast(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                groupCount: groupCount, distance: distance, bound: &bound)
        // The bound leaves room for the last stage's sums, as for every stage's.
        inverseScaledStage(Target.self, &data, modulus: modulus, halfDegree: degree &>> 1, scale: scale)
    }

    /// Runs the inverse NTT on columns of 1 coefficient without fused small stages (`fusesSmallStages`), including
    /// the scaling: single stages from distance 1 down to two groups, then the scaled last stage.
    @inlinable
    @inline(never)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseSingleStages<Target: NttTarget>(
        _: Target.Type,
        _ span: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        degree: Int,
        modulus: NttLaneModulus<Target.Scalar>,
        scale: NttInverseScale<Target.Scalar>)
    {
        var data = span._mutatingExtracting(...)
        var bound = NttLazyBound(modulus: Target.Scalar(bitPattern: modulus.value),
                                 reducesEveryInverseSum: Target.reducesEveryInverseSum)
        inverseStagesBeforeLast(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                groupCount: degree >> 1, distance: 1, bound: &bound)
        inverseScaledStage(Target.self, &data, modulus: modulus, halfDegree: degree &>> 1, scale: scale)
    }

    /// Runs the fused inverse small stages, 2 or 3 of them as `Target` says; `reduction` is a literal at every call.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseSmallStages<Target: NttTarget>(
        _: Target.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Target.Scalar>,
        degree: Int,
        reduction: NttStageReduction)
    {
        if Target.smallStageCount == smallStageCounts.upperBound {
            inverseFirstThreeStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                    reduction: reduction)
        } else {
            inverseFirstTwoStages(Target.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                                  reduction: reduction)
        }
    }

    /// Runs the inverse stages of distances 1, 2 and 4 on inputs in `[0, q)`: one sweep per stage over blocks of
    /// `Columns.laneCount` groups of 8 coefficients, as in `forwardLastThreeStages`.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseFirstThreeStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        reduction: NttStageReduction)
    {
        let laneCount = Columns.laneCount, blockCount = (degree &>> 3) / laneCount
        let firstStart = NttTableLayout.inverseOffset(degree: degree, distance: 1)
        for block in 0..<blockCount {
            let group = block &* laneCount, start = 8 &* group
            var rows = Columns.loadGroupsOfEight(data, from: start)
            inverseButterflies(Columns.self, &rows, distance: 1,
                               twiddles: twiddleColumns(Columns.self, in: tables,
                                                        from: firstStart &+ 4 &* group, count: 4),
                               reducesSums: reduction.reduces(stage: 0), modulus: modulus)
            storeRows(Columns.self, rows, to: &data, at: start, stride: laneCount)
        }
        let secondStart = NttTableLayout.inverseOffset(degree: degree, distance: 2)
        for block in 0..<blockCount {
            let group = block &* laneCount, start = 8 &* group
            var rows: InlineArray<8, Columns.Column> = loadRows(Columns.self, data, from: start, stride: laneCount)
            inverseButterflies(Columns.self, &rows, distance: 2,
                               twiddles: twiddleColumns(Columns.self, in: tables,
                                                        from: secondStart &+ 2 &* group, count: 2),
                               reducesSums: reduction.reduces(stage: 1), modulus: modulus)
            storeRows(Columns.self, rows, to: &data, at: start, stride: laneCount)
        }
        let thirdStart = NttTableLayout.inverseOffset(degree: degree, distance: 4)
        for block in 0..<blockCount {
            let group = block &* laneCount, start = 8 &* group
            var rows: InlineArray<8, Columns.Column> = loadRows(Columns.self, data, from: start, stride: laneCount)
            inverseButterflies(Columns.self, &rows, distance: 4,
                               twiddles: twiddleColumns(Columns.self, in: tables, from: thirdStart &+ group, count: 1),
                               reducesSums: reduction.reduces(stage: 2), modulus: modulus)
            Columns.storeGroupsOfEight(rows, to: &data, at: start)
        }
    }

    /// Runs the inverse stages of distances 1 and 2 in one pass on inputs in `[0, q)`: blocks of `Columns.laneCount`
    /// groups of 4 coefficients, transposed as in `forwardLastTwoStages`.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseFirstTwoStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        reduction: NttStageReduction)
    {
        let firstStart = NttTableLayout.inverseOffset(degree: degree, distance: 1)
        let secondStart = NttTableLayout.inverseOffset(degree: degree, distance: 2)
        for block in 0..<((degree &>> 2) / Columns.laneCount) {
            let group = block &* Columns.laneCount, start = 4 &* group
            var rows = Columns.loadGroupsOfFour(data, from: start)
            inverseButterflies(Columns.self, &rows, distance: 1,
                               twiddles: twiddleColumns(Columns.self, in: tables,
                                                        from: firstStart &+ 2 &* group, count: 2),
                               reducesSums: reduction.reduces(stage: 0), modulus: modulus)
            inverseButterflies(Columns.self, &rows, distance: 2,
                               twiddles: twiddleColumns(Columns.self, in: tables, from: secondStart &+ group, count: 1),
                               reducesSums: reduction.reduces(stage: 1), modulus: modulus)
            Columns.storeGroupsOfFour(rows, to: &data, at: start)
        }
    }

    /// Runs the inverse stages with distances t, 2t and 4t in one pass, on each block's 8 rows t apart.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseThreeStages<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        groupCount: Int,
        distance: Int,
        reduction: NttStageReduction)
    {
        let firstOffset = NttTableLayout.inverseOffset(degree: degree, distance: distance)
        let secondOffset = NttTableLayout.inverseOffset(degree: degree, distance: 2 * distance)
        let thirdOffset = NttTableLayout.inverseOffset(degree: degree, distance: 4 * distance)
        // A block's first stage has a group per pair of rows.
        for block in 0..<(groupCount / (mergedRowCount / 2)) {
            let first = twiddles(Columns.self, in: tables, from: firstOffset &+ 4 &* block, count: 4)
            let second = twiddles(Columns.self, in: tables, from: secondOffset &+ 2 &* block, count: 2)
            let third = twiddles(Columns.self, in: tables, from: thirdOffset &+ block, count: 1)
            let base = mergedRowCount &* block &* distance
            for column in 0..<(distance / Columns.laneCount) {
                let start = base &+ column &* Columns.laneCount
                var rows: InlineArray<8, Columns.Column> = loadRows(Columns.self, data, from: start, stride: distance)
                inverseButterflies(Columns.self, &rows, distance: 1, twiddles: first,
                                   reducesSums: reduction.reduces(stage: 0), modulus: modulus)
                inverseButterflies(Columns.self, &rows, distance: 2, twiddles: second,
                                   reducesSums: reduction.reduces(stage: 1), modulus: modulus)
                inverseButterflies(Columns.self, &rows, distance: 4, twiddles: third,
                                   reducesSums: reduction.reduces(stage: 2), modulus: modulus)
                storeRows(Columns.self, rows, to: &data, at: start, stride: distance)
            }
        }
    }

    /// Runs single inverse stages from `distance` and `groupCount` on, every stage but the 1-group last, each reducing
    /// its sums where `bound` needs it.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseStagesBeforeLast<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        groupCount: Int,
        distance: Int,
        bound: inout NttLazyBound)
    {
        var groupCount = groupCount, distance = distance
        while groupCount > 1 {
            inverseSingleStage(Columns.self, &data, twiddles: tables, modulus: modulus, degree: degree,
                               groupCount: groupCount, distance: distance, bound: &bound)
            groupCount >>= 1
            distance <<= 1
        }
    }

    /// Runs one inverse stage of distance `distance`, a multiple of `Columns.laneCount`, reducing its sums if `bound`
    /// needs it.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseSingleStage<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        degree: Int,
        groupCount: Int,
        distance: Int,
        bound: inout NttLazyBound)
    {
        let twiddleStart = NttTableLayout.inverseOffset(degree: degree, distance: distance)
        if bound.addInverseStage() {
            inverseStage(Columns.self, &data, twiddles: tables, modulus: modulus, groupCount: groupCount,
                         distance: distance, twiddleStart: twiddleStart, reducesSums: true)
        } else {
            inverseStage(Columns.self, &data, twiddles: tables, modulus: modulus, groupCount: groupCount,
                         distance: distance, twiddleStart: twiddleStart, reducesSums: false)
        }
    }

    /// Runs one inverse stage of distance `distance`, a multiple of `Columns.laneCount`, its twiddles from table entry
    /// `twiddleStart`.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseStage<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        twiddles tables: NttTwiddleBytes,
        modulus: NttLaneModulus<Columns.Scalar>,
        groupCount: Int,
        distance: Int,
        twiddleStart: Int,
        reducesSums: Bool)
    {
        for group in 0..<groupCount {
            let twiddle = twiddles(Columns.self, in: tables, from: twiddleStart &+ group, count: 1)
            for column in 0..<(distance / Columns.laneCount) {
                let start = 2 &* group &* distance &+ column &* Columns.laneCount
                var rows: InlineArray<2, Columns.Column> = loadRows(Columns.self, data, from: start, stride: distance)
                inverseButterflies(Columns.self, &rows, distance: 1, twiddles: twiddle, reducesSums: reducesSums,
                                   modulus: modulus)
                storeRows(Columns.self, rows, to: &data, at: start, stride: distance)
            }
        }
    }

    /// Runs the inverse's last stage: each pair's sum and difference scaled by `scale`, outputs in `[0, q)`.
    @inlinable
    @inline(always)
    static func inverseScaledStage<Columns: NttColumns>(
        _: Columns.Type,
        _ data: inout MutableRawSpan,
        modulus: NttLaneModulus<Columns.Scalar>,
        halfDegree: Int,
        scale: NttInverseScale<Columns.Scalar>)
    {
        let sum = NttTwiddleColumn(root: Columns.broadcast(scale.sumRoot), factor: Columns.broadcast(scale.sumFactor))
        let difference = NttTwiddleColumn(root: Columns.broadcast(scale.differenceRoot),
                                          factor: Columns.broadcast(scale.differenceFactor))
        for step in 0..<(halfDegree / Columns.laneCount) {
            let column = step &* Columns.laneCount
            let x = Columns.load(Columns.Column.self, from: data, at: column)
            let y = Columns.load(Columns.Column.self, from: data, at: column &+ halfDegree)
            let scaledSum = Columns.multiplyTwiddle(Columns.add(x, y), by: sum, modulus: modulus)
            Columns.store(signedToRemainder(Columns.self, scaledSum, modulus: modulus), to: &data, at: column)
            let scaledDifference = Columns.multiplyTwiddle(Columns.subtract(x, y), by: difference, modulus: modulus)
            Columns.store(signedToRemainder(Columns.self, scaledDifference, modulus: modulus), to: &data,
                          at: column &+ halfDegree)
        }
    }
}
