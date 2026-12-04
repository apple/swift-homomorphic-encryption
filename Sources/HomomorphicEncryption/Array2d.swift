// Copyright 2024-2026 Apple Inc. and the Swift Homomorphic Encryption project authors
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

/// Stores values in a 2 dimensional array.
public struct Array2d<T: Equatable & AdditiveArithmetic & Sendable>: Equatable, Sendable {
    /// Values stored in row-major order.
    @usableFromInline package var data: [T]
    @usableFromInline package var rowCount: Int
    @usableFromInline package var columnCount: Int

    /// The row and column counts.
    public var shape: (rowCount: Int, columnCount: Int) { (rowCount: rowCount, columnCount: columnCount) }
    /// The number of entries in the array.
    public var count: Int { rowCount * columnCount }

    /// Creates a new ``Array2d``.
    /// - Parameter data: Row-major entries of the array. Each row must have the same number of entries.
    @inlinable
    public init(data: [[T]] = []) {
        if data.isEmpty {
            self.init(data: [], rowCount: 0, columnCount: 0)
        } else {
            let flatData = data.flatMap(\.self)
            if flatData.isEmpty {
                self.init(data: [], rowCount: 0, columnCount: 0)
            } else {
                self.init(data: flatData, rowCount: data.count, columnCount: data[0].count)
            }
        }
    }

    /// Creates a new ``Array2d``.
    /// - Parameters:
    ///   - data: Row-major entries of the array. Must have `rowCount * columnCount` entries.
    ///   - rowCount: Number of rows. Must be non-negative.
    ///   - columnCount: Number of columns. Must be non-negative.
    @inlinable
    public init(data: [T], rowCount: Int, columnCount: Int) {
        precondition(data.count == rowCount * columnCount, "Wrong data count \(data.count)")
        precondition(rowCount >= 0 && columnCount >= 0)
        self.data = data
        self.rowCount = rowCount
        self.columnCount = columnCount
    }

    /// Creates a new ``Array2d`` from an existing array.
    /// - Parameter array: Existing array; must have entry type representable by `T`.
    @inlinable
    public init(array: Array2d<some FixedWidthInteger>) where T: FixedWidthInteger {
        self.columnCount = array.columnCount
        self.rowCount = array.rowCount
        self.data = array.data.map { T($0) }
    }

    /// Creates a new array of zeros.
    /// - Parameters:
    ///   - rowCount: Number of rows.
    ///   - columnCount: Number of columns.
    /// - Returns: The array of zeros.
    @inlinable
    public static func zero(rowCount: Int, columnCount: Int) -> Self {
        self.init(
            data: [T](Array(repeating: T.zero, count: rowCount * columnCount)),
            rowCount: rowCount,
            columnCount: columnCount)
    }
}

extension Array2d {
    /// Equality comparison.
    ///
    /// When `T` is a `FixedWidthInteger`, compares all elements using bitwise operations with no data-dependent
    /// branching or early exit, so the running time depends only on the array shape and not on the values being
    /// compared. This makes it safe to compare arrays holding secret data (e.g. polynomial coefficients) without
    /// leaking their contents through timing. Since this is the sole `Equatable` witness, equality on any type that
    /// composes an ``Array2d`` (e.g. through a compiler-synthesized `==`) also routes through this comparison.
    ///
    /// For other element types, e.g. `Float`, elements are compared with `T`'s `==`, which may exit early.
    /// - Parameters:
    ///   - lhs: Array to compare.
    ///   - rhs: Array to compare.
    /// - Returns: Whether the two arrays are equal.
    @inlinable
    public static func == (lhs: Self, rhs: Self) -> Bool {
        // The array shape is not considered secret, so it is safe to branch on it. Comparing the shape rather than
        // just the element count also distinguishes arrays that hold the same elements in a different layout.
        guard lhs.shape == rhs.shape else {
            return false
        }
        if let integerType = T.self as? any FixedWidthInteger.Type {
            return constantTimeEquals(lhs.data, rhs.data, as: integerType)
        }
        return lhs.data == rhs.data
    }

    /// Constant-time equality comparison of equal-length arrays of a `FixedWidthInteger` element type.
    /// - Parameters:
    ///   - lhs: Array to compare.
    ///   - rhs: Array to compare. Must have the same count as `lhs`.
    ///   - _: `T`, as a `FixedWidthInteger` type.
    /// - Returns: Whether the two arrays are equal.
    @inlinable
    static func constantTimeEquals<V: FixedWidthInteger>(_ lhs: [T], _ rhs: [T], as _: V.Type) -> Bool {
        // `V` is `T`, so reinterpreting `[T]` as `[V]` is a no-op.
        assert(T.self == V.self)
        return unsafeBitCast(lhs, to: [V].self).constantTimeEquals(unsafeBitCast(rhs, to: [V].self))
    }
}

extension Array2d {
    @inlinable
    func index(row: Int, column: Int) -> Int {
        row &* columnCount &+ column
    }

    @inlinable
    func rowIndices(row: Int) -> Range<Int> {
        index(row: row, column: 0)..<index(row: row, column: columnCount)
    }

    @inlinable
    func columnIndices(column: Int) -> StrideTo<Int> {
        stride(from: index(row: 0, column: column), to: index(row: rowCount, column: column), by: columnCount)
    }

    /// Returns the entries in the row.
    /// - Parameter row: Index of the row. Must be in `[0, rowCount)`.
    /// - Returns: The entries in the row.
    @inlinable
    public func row(_ row: Int) -> [T] {
        Array(data[rowIndices(row: row)])
    }

    /// Gathers array values into an array.
    /// - Parameter indices: Indices whose values to gather.
    /// - Returns: The values of the array in order of the given indices.
    @inlinable
    func collectValues(indices: any Sequence<Int>) -> [T] {
        indices.map { data[$0] }
    }

    /// Transposes the values.
    /// - Returns: The transposed values.
    @inlinable
    public func transposed() -> Self {
        var transposed = Self(
            data: Array(repeating: T.zero, count: count),
            rowCount: columnCount,
            columnCount: rowCount)
        for row in 0..<rowCount {
            for column in 0..<columnCount {
                transposed[column, row] = self[row, column]
            }
        }
        return transposed
    }

    @inlinable
    subscript(_ index: Int) -> T {
        get {
            data[index]
        }
        set {
            data[index] = newValue
        }
    }

    /// Access for the `(row, column)` entry.
    /// - Parameters:
    ///     - `row`: Must be in `[0, rowCount)`
    ///     - `column`: Must be in `[0, columnCount)`
    @inlinable
    public subscript(_ row: Int, _ column: Int) -> T {
        get {
            data[index(row: row, column: column)]
        }
        set {
            data[index(row: row, column: column)] = newValue
        }
    }
}

extension Array2d {
    // rotate every `range` elements left by `step` elements
    @inlinable
    mutating func rotate(range: Int, step: Int) throws {
        guard columnCount.isMultiple(of: range) else {
            throw HeError.invalidRotationParameter(range: range, columnCount: data.count)
        }

        let effectiveStep = step.toRemainder(range, variableTime: true)
        for index in stride(from: 0, to: data.count, by: range) {
            let replacement = data[index + effectiveStep..<index + range] + data[index..<index + effectiveStep]
            data.replaceSubrange(index..<index + range, with: replacement)
        }
    }

    @inlinable
    mutating func resizeColumn(newColumnCount: Int) where T: AdditiveArithmetic {
        resizeColumn(newColumnCount: newColumnCount, defaultValue: T.zero)
    }

    @inlinable
    mutating func resizeColumn(newColumnCount: Int, defaultValue: T) {
        var newData = [T]()
        let newSize = rowCount * newColumnCount
        newData.reserveCapacity(newSize)
        for i in stride(from: 0, to: rowCount * columnCount, by: columnCount) {
            newData.append(contentsOf: data[i..<i + min(columnCount, newColumnCount)])
            if newColumnCount > columnCount {
                newData.append(contentsOf: Array(repeating: defaultValue, count: newColumnCount - columnCount))
            }
        }
        data = newData
        columnCount = newColumnCount
    }

    /// Drops the last `k` rows of the array.
    /// - Parameter k: The number of rows to remove. `k` Must be greater than or equal to zero and must not exceed
    /// `rowCount`.
    @inlinable
    mutating func removeLastRows(_ k: Int) {
        precondition(k >= 0 && k <= rowCount)
        rowCount -= k
        data.removeLast(columnCount * k)
    }

    /// Appends extra rows to the array.
    /// - Parameter rows: The row-major elements to append. Must have count dividing `columnCount`.
    @inlinable
    package mutating func append(rows: [T]) {
        let (newRowCount, leftover) = rows.count.quotientAndRemainder(dividingBy: columnCount)
        precondition(leftover == 0)
        data.append(contentsOf: rows)
        rowCount += newRowCount
    }

    /// Sets all the data to zero. This is useful for clearing sensitive data.
    ///
    /// - Warning: Scrubs only storage uniquely referenced by `self`. If the backing
    /// storage is shared via copy-on-write, Swift clones the buffer and only the clone
    /// is zeroed; the shared original survives. Callers erasing secrets must ensure
    /// `self` uniquely owns its storage.
    @inlinable
    package mutating func zeroize() {
        data.withUnsafeMutableBytes { dataPointer in
            // swiftlint:disable:next force_unwrapping
            HomomorphicEncryption.zeroize(dataPointer.baseAddress!, dataPointer.count)
        }
    }

    /// Returns the matrix after transforming each entry with a function.
    /// - Parameter transform: A mapping closure. `transform` accepts an element of the array as its parameter and
    /// returns a transformed value of the same or of a different type.
    /// - Returns: The transformed matrix.
    @inlinable
    public func map<V: Equatable & AdditiveArithmetic & Sendable>(_ transform: (T) -> (V)) -> Array2d<V> {
        Array2d<V>(
            data: data.map { value in transform(value) },
            rowCount: rowCount,
            columnCount: columnCount)
    }
}
