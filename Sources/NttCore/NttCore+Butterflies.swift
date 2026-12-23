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

extension NttCore {
    /// Returns `rowCount` columns from coefficient `start` on, `stride` coefficients apart.
    @inlinable
    @inline(always)
    static func loadRows<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ data: borrowing MutableRawSpan,
        from start: Int,
        stride: Int) -> InlineArray<rowCount, Columns.Column>
    {
        var rows = InlineArray<rowCount, Columns.Column>(
            repeating: Columns.load(Columns.Column.self, from: data, at: start))
        for row in 1..<rowCount {
            rows[row] = Columns.load(Columns.Column.self, from: data, at: start &+ row &* stride)
        }
        return rows
    }

    /// Stores `rows` as `loadRows` returns them (`stride` coefficients apart).
    @inlinable
    @inline(always)
    static func storeRows<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ rows: InlineArray<rowCount, Columns.Column>,
        to data: inout MutableRawSpan,
        at start: Int,
        stride: Int)
    {
        for row in rows.indices {
            Columns.store(rows[row], to: &data, at: start &+ row &* stride)
        }
    }

    /// Runs the forward butterflies `distance` rows apart: rows `x` and `x + distance` for every `x` with bit
    /// `distance` clear, with twiddle `x / (2 * distance)`, reducing row `x` first if `reduces`.
    ///
    /// Code-gen: the `rowCount / 2` butterflies, at most 4, are written out, not a loop over the rows: where the
    /// multiply is emulated LLVM keeps such a loop and the rows on the stack.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardButterflies<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ rows: inout InlineArray<rowCount, Columns.Column>,
        distance: Int,
        twiddles: InlineArray<4, NttTwiddleColumn<Columns.Column>>,
        reduces: Bool,
        modulus: NttLaneModulus<Columns.Scalar>)
    {
        forwardButterfly(Columns.self, &rows, butterfly: 0, distance: distance, twiddles: twiddles,
                         reduces: reduces, modulus: modulus)
        if rowCount > 2 {
            forwardButterfly(Columns.self, &rows, butterfly: 1, distance: distance, twiddles: twiddles,
                             reduces: reduces, modulus: modulus)
        }
        if rowCount > 4 {
            forwardButterfly(Columns.self, &rows, butterfly: 2, distance: distance, twiddles: twiddles,
                             reduces: reduces, modulus: modulus)
            forwardButterfly(Columns.self, &rows, butterfly: 3, distance: distance, twiddles: twiddles,
                             reduces: reduces, modulus: modulus)
        }
    }

    /// Runs butterfly `butterfly` of `forwardButterflies`: on rows `2 * distance * (butterfly / distance) +
    /// butterfly % distance` and `distance` below it, with twiddle `butterfly / distance`. The rows' columns are `x`
    /// and `y`, as in the butterfly `(x, y) -> (x + w * y, x - w * y)` of the NTT literature.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func forwardButterfly<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ rows: inout InlineArray<rowCount, Columns.Column>,
        butterfly: Int,
        distance: Int,
        twiddles: InlineArray<4, NttTwiddleColumn<Columns.Column>>,
        reduces: Bool,
        modulus: NttLaneModulus<Columns.Scalar>)
    {
        // The butterfly's group, which its twiddle is for.
        let group = butterfly / distance
        let xRow = group &* 2 &* distance &+ butterfly % distance, yRow = xRow &+ distance
        let twiddle = twiddles[group]
        let x = reduces ? reduceLazily(Columns.self, rows[xRow], modulus: modulus) : rows[xRow]
        let product = Columns.multiplyTwiddle(rows[yRow], by: twiddle, modulus: modulus)
        rows[xRow] = Columns.add(x, product)
        rows[yRow] = Columns.subtract(x, product)
    }

    /// Runs the inverse butterflies `distance` rows apart, on the rows and twiddles `forwardButterflies` pairs,
    /// reducing the sums with `reduceSum` if `reducesSums`.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseButterflies<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ rows: inout InlineArray<rowCount, Columns.Column>,
        distance: Int,
        twiddles: InlineArray<4, NttTwiddleColumn<Columns.Column>>,
        reducesSums: Bool,
        modulus: NttLaneModulus<Columns.Scalar>)
    {
        inverseButterfly(Columns.self, &rows, butterfly: 0, distance: distance, twiddles: twiddles,
                         reducesSums: reducesSums, modulus: modulus)
        if rowCount > 2 {
            inverseButterfly(Columns.self, &rows, butterfly: 1, distance: distance, twiddles: twiddles,
                             reducesSums: reducesSums, modulus: modulus)
        }
        if rowCount > 4 {
            inverseButterfly(Columns.self, &rows, butterfly: 2, distance: distance, twiddles: twiddles,
                             reducesSums: reducesSums, modulus: modulus)
            inverseButterfly(Columns.self, &rows, butterfly: 3, distance: distance, twiddles: twiddles,
                             reducesSums: reducesSums, modulus: modulus)
        }
    }

    /// Runs butterfly `butterfly` of `inverseButterflies` on the rows and twiddle of `forwardButterfly`:
    /// `(x, y) -> (x + y, w * (x - y))`.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func inverseButterfly<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ rows: inout InlineArray<rowCount, Columns.Column>,
        butterfly: Int,
        distance: Int,
        twiddles: InlineArray<4, NttTwiddleColumn<Columns.Column>>,
        reducesSums: Bool,
        modulus: NttLaneModulus<Columns.Scalar>)
    {
        // The butterfly's group, which its twiddle is for.
        let group = butterfly / distance
        let xRow = group &* 2 &* distance &+ butterfly % distance, yRow = xRow &+ distance
        let twiddle = twiddles[group]
        let x = rows[xRow], y = rows[yRow]
        let sum = Columns.add(x, y)
        rows[xRow] = reducesSums ? reduceSum(Columns.self, sum, modulus: modulus) : sum
        rows[yRow] = Columns.multiplyTwiddle(Columns.subtract(x, y), by: twiddle, modulus: modulus)
    }

    /// Returns the forward's outputs in `[0, q)` from its last stage's `rows`: by two minimums from `(-2q, 2q)` if
    /// that stage reduced its `x` inputs, or else reduced first.
    @inlinable
    @inline(always)
    static func remainderOutputs<Columns: NttColumns, let rowCount: Int>(
        _: Columns.Type,
        _ rows: InlineArray<rowCount, Columns.Column>,
        inputsReduced: Bool,
        modulus: NttLaneModulus<Columns.Scalar>) -> InlineArray<rowCount, Columns.Column>
    {
        var outputs = rows
        for row in rows.indices {
            outputs[row] = inputsReduced ? signedToRemainder(Columns.self, doubled: rows[row], modulus: modulus)
                : signedToRemainder(Columns.self, reduceLazily(Columns.self, rows[row], modulus: modulus),
                                    modulus: modulus)
        }
        return outputs
    }
}
