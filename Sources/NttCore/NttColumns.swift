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

/// Storage and operations for the coefficients that each step of the core's loops handles.
///
/// One signed scalar (`Scalar.SignedScalar`), which the compiler vectorizes where it can, or a vector of them, for
/// operations the compiler does not vectorize to the target's instruction.
@usableFromInline
package protocol NttColumns {
    /// The coefficients and table entries in memory, UInt32 or UInt64; the columns hold them as `Scalar.SignedScalar`.
    associatedtype Scalar: CoreScalarType

    /// One column of coefficients.
    associatedtype Column: BitwiseCopyable

    /// Coefficients per column.
    static var laneCount: Int { get }

    /// Whether every inverse stage reduces its sums with `reduceOnce`: set where that costs less than the lazy
    /// reductions it saves. `false` by default.
    static var reducesEveryInverseSum: Bool { get }

    /// Whether `multiplyTwiddle` takes the context's factors `floor(w * 2^b / q)` as they are, or their rounded
    /// factors `round(w * 2^(b-1) / q)` (`NttCore.roundedFactor`). `false` by default.
    static var takesContextFactors: Bool { get }

    /// Returns `value` in every coefficient.
    static func broadcast(_ value: Scalar.SignedScalar) -> Column

    /// Returns `lhs + rhs` per coefficient, wrapping.
    static func add(_ lhs: Column, _ rhs: Column) -> Column

    /// Returns `lhs - rhs` per coefficient, wrapping.
    static func subtract(_ lhs: Column, _ rhs: Column) -> Column

    /// Returns the low b bits of `lhs * rhs` per b-bit coefficient.
    static func multiplyLow(_ lhs: Column, _ rhs: Column) -> Column

    /// Returns `(lhs * rhs + 2^(b-2)) >> (b-1)` per coefficient, for `rhs` in `[0, 2^(b-1))`: a rounded factor.
    static func roundingDoublingHigh(_ lhs: Column, _ rhs: Column) -> Column

    /// Returns the smaller of `lhs` and `rhs` per coefficient, both read as unsigned.
    static func unsignedMinimum(_ lhs: Column, _ rhs: Column) -> Column

    /// Returns `laneCount` groups of 4 coefficients from coefficient `start` on as 4 columns: column k holds
    /// coefficient k of every group.
    static func loadGroupsOfFour(_ data: borrowing MutableRawSpan, from start: Int) -> InlineArray<4, Column>

    /// Stores 4 columns as `loadGroupsOfFour` returns them, from coefficient `start` on.
    static func storeGroupsOfFour(_ columns: InlineArray<4, Column>, to data: inout MutableRawSpan, at start: Int)

    /// Returns `laneCount` groups of 8 coefficients from coefficient `start` on as 8 columns: column k holds
    /// coefficient k of every group.
    static func loadGroupsOfEight(_ data: borrowing MutableRawSpan, from start: Int) -> InlineArray<8, Column>

    /// Stores 8 columns as `loadGroupsOfEight` returns them, from coefficient `start` on.
    static func storeGroupsOfEight(_ columns: InlineArray<8, Column>, to data: inout MutableRawSpan, at start: Int)

    /// Returns `sum` in `(-q, q)` for `sum` in `[-2q, 2q)`, the sum of a pair of reduced coefficients, each in
    /// `[-q, q)` as `multiplyTwiddle` may return it. A target whose `multiplyTwiddle` returns `(-q, q)` may exclude
    /// `-2q`, which no such sum reaches. By default `NttCore.signedToRemainder(_:doubled:modulus:)`: two minimums.
    static func reduceOnce(_ sum: Column, modulus: NttLaneModulus<Scalar>) -> Column

    /// Returns `w * y mod q` in `[-q, q)` for `|y|` up to `floor(2^(b-1) / q) * q`, the bound tracking's limit
    /// (`NttLazyBound`), as every caller's is, from the twiddle's root `w` and its factor as `twiddleFactor(_:)`
    /// returns it. By default Barrett multiplication by the rounded factor, in `(-q, q)` for any `|y| < 2^(b-1)`.
    static func multiplyTwiddle(_ y: Column, by twiddle: NttTwiddleColumn<Column>,
                                modulus: NttLaneModulus<Scalar>) -> Column
}

extension NttColumns {
    @inlinable package static var reducesEveryInverseSum: Bool {
        false
    }

    @inlinable package static var takesContextFactors: Bool {
        false
    }

    /// Bytes of one coefficient or table entry.
    @inlinable package static var entryByteCount: Int {
        MemoryLayout<Scalar>.stride
    }

    /// Bound on the moduli the core takes for these coefficients, itself excluded: `2^(b-2)`, so the signed
    /// coefficients have `floor(2^(b-1) / q) >= 2` of headroom, which every stage's bound tracking relies on.
    @inlinable package static var modulusLimit: UInt64 {
        1 << (Scalar.bitWidth - 2)
    }

    /// Returns the factor `multiplyTwiddle` takes for a twiddle from the context's factor `floor(w * 2^b / q)`: the
    /// factor itself or its rounded factor, as per `takesContextFactors`.
    @inlinable
    @inline(always)
    package static func twiddleFactor(_ factor: Scalar) -> Scalar {
        takesContextFactors ? factor : NttCore.roundedFactor(factor)
    }

    /// Returns `sum` in `[0, q)` for `sum` in `[-2q, 2q)`, inside the requirement's `(-q, q)`:
    /// `signedToRemainder(_:doubled:modulus:)`'s two unsigned minimums, with no multiply.
    @inlinable
    @inline(always)
    package static func reduceOnce(_ sum: Column, modulus: NttLaneModulus<Scalar>) -> Column {
        NttCore.signedToRemainder(Self.self, doubled: sum, modulus: modulus)
    }

    /// Barrett multiplication: `w * y + round(y * f / 2^(b-1)) * -q` for the rounded factor `f`.
    @inlinable
    @inline(always)
    package static func multiplyTwiddle(_ y: Column, by twiddle: NttTwiddleColumn<Column>,
                                        modulus: NttLaneModulus<Scalar>) -> Column
    {
        add(multiplyLow(y, twiddle.root),
            multiplyLow(roundingDoublingHigh(y, twiddle.factor), broadcast(modulus.negated)))
    }

    // The column accessors use the unchecked span accesses: the checked ones would put a compare and a trap on every
    // coefficient load and store in the stages' loops, the transforms' hot path. The offsets stay in bounds as each
    // table holds `degree` entries (`NttTransformTables.init`) and the core's entry points check the data against it
    // first (`NttCore.forward`, `NttCore.inverse`).

    /// Returns the `Value` at coefficient `index` of `data`.
    @inlinable
    @inline(always)
    package static func load<Value: BitwiseCopyable>(_: Value.Type, from data: borrowing MutableRawSpan,
                                                     at index: Int) -> Value
    {
        data.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* entryByteCount, as: Value.self)
    }

    /// Returns table entries from `index` on as a `Value`.
    @inlinable
    @inline(always)
    package static func load<Value: BitwiseCopyable>(_: Value.Type, from table: RawSpan, at index: Int) -> Value {
        table.unsafeLoadUnaligned(fromUncheckedByteOffset: index &* entryByteCount, as: Value.self)
    }

    /// Stores `value` at coefficient `index` of `data`.
    @inlinable
    @inline(always)
    package static func store<Value: BitwiseCopyable>(_ value: Value, to data: inout MutableRawSpan, at index: Int) {
        data.storeBytes(of: value, toUncheckedByteOffset: index &* entryByteCount, as: Value.self)
    }
}

/// The type a module specializes the NTT core for, with the columns its stages step over.
///
/// Declare each target in the module that specializes the core for it: the specializations are named for the target,
/// so only that module emits them.
@usableFromInline
package protocol NttTarget: NttColumns {
    /// Whether the stages of the larger distances run 3 to a pass (`true` by default), or 1.
    static var mergesStages: Bool { get }

    /// The smallest distance between a 3-stage pass's rows, its loop's trip count per group, in coefficients;
    /// unused unless `mergesStages`.
    static var mergedMinimumRowDistance: Int { get }

    /// The number of smallest-distance stages fused on groups of `1 << smallStageCount` coefficients, 2 or 3.
    ///
    /// 3 for columns wider than 4 whose single stages need a distance of a whole column. Columns of 1 coefficient
    /// run every stage singly at degrees below `2 << smallStageCount` (`NttCore.fusesSmallStages`).
    static var smallStageCount: Int { get }

    /// Whether the forward's 2 fused small stages reduce the last one's `x` inputs whatever the bound, so its outputs
    /// take 2 minimums each, i.e. where a lazy reduction costs more than the minimums, as with an emulated multiply.
    /// `false` by default; three fused small stages always do.
    static var reducesLastSmallStage: Bool { get }
}

/// The plan settings' defaults.
extension NttTarget {
    @inlinable package static var mergesStages: Bool {
        true
    }

    @inlinable package static var reducesLastSmallStage: Bool {
        false
    }

    /// The smallest degree the target runs: 1 block of the fused small stages and a stage of distance
    /// `1 << smallStageCount` for the inverse's scaled last one; any degree for columns of 1 coefficient.
    @inlinable package static var minimumDegree: Int {
        laneCount == 1 ? 1 : max(laneCount, 2) << smallStageCount
    }
}

/// Scalar columns: plain Swift for auto-vectorization.
extension NttColumns where Column == Scalar.SignedScalar {
    @inlinable package static var laneCount: Int {
        1
    }

    @inlinable
    @inline(always)
    package static func broadcast(_ value: Column) -> Column {
        value
    }

    @inlinable
    @inline(always)
    package static func add(_ lhs: Column, _ rhs: Column) -> Column {
        lhs &+ rhs
    }

    @inlinable
    @inline(always)
    package static func subtract(_ lhs: Column, _ rhs: Column) -> Column {
        lhs &- rhs
    }

    @inlinable
    @inline(always)
    package static func multiplyLow(_ lhs: Column, _ rhs: Column) -> Column {
        lhs &* rhs
    }

    /// A select. No Swift spelling was found that guarantees branch-free code, but a disassembly scan of every
    /// transform on arm64 and x86_64 (the default CPU, `SimdNtt`, and an AVX2 target CPU) found no branch on
    /// coefficient data: the minimum compiles to `csel` or `cmov` in scalar loops and to `umin`, `pminud` or a compare
    /// and blend in vector loops. `subtractIfExceeds` compiles to the same selects but longer code (one more
    /// instruction per subtraction in vector loops, 38 more in the AVX2 forward), so it is not used. See also
    /// `BfvPlaintext.convertToEvalFormat`.
    @inlinable
    @inline(always)
    package static func unsignedMinimum(_ lhs: Column, _ rhs: Column) -> Column {
        Column(bitPattern: min(Scalar(bitPattern: lhs), Scalar(bitPattern: rhs)))
    }

    /// A group's 4 coefficients, one per column.
    @inlinable
    @inline(always)
    package static func loadGroupsOfFour(_ data: borrowing MutableRawSpan, from start: Int) -> InlineArray<4, Column> {
        [load(Column.self, from: data, at: start), load(Column.self, from: data, at: start &+ 1),
         load(Column.self, from: data, at: start &+ 2), load(Column.self, from: data, at: start &+ 3)]
    }

    @inlinable
    @inline(always)
    package static func storeGroupsOfFour(_ columns: InlineArray<4, Column>, to data: inout MutableRawSpan,
                                          at start: Int)
    {
        for column in columns.indices {
            store(columns[column], to: &data, at: start &+ column)
        }
    }

    @inlinable
    @inline(always)
    package static func loadGroupsOfEight(_ data: borrowing MutableRawSpan, from start: Int) -> InlineArray<8, Column> {
        InlineArray { load(Column.self, from: data, at: start &+ $0) }
    }

    @inlinable
    @inline(always)
    package static func storeGroupsOfEight(_ columns: InlineArray<8, Column>, to data: inout MutableRawSpan,
                                           at start: Int)
    {
        for column in columns.indices {
            store(columns[column], to: &data, at: start &+ column)
        }
    }
}

extension NttColumns where Scalar == UInt32, Column == Int32 {
    /// The widened product. No scalar spelling vectorizes to arm64's `sqrdmulh`: this one becomes `smull`, `smull2`,
    /// `rshrn` and `rshrn2`.
    ///
    /// Where the loop-invariant factors lose their sign extension, x86 and arm64_32, an unsigned product instead, of
    /// `lhs + 2^31` (the sign bit flipped), less `rhs`: the product is `2^31 * rhs` larger, `rhs` after the shift.
    /// LLVM widens the factors once, outside the loop: a splat it does not see as sign-extended takes a full 64-bit
    /// multiply, a zero-extended one a single `pmuludq` or `umull`. On arm64 the signed product's `smull` is cheaper.
    @inlinable
    @inline(always)
    package static func roundingDoublingHigh(_ lhs: Int32, _ rhs: Int32) -> Int32 {
        #if arch(x86_64) || arch(arm64_32)
        let biased = UInt64(UInt32(bitPattern: lhs) ^ (1 << 31))
        return Int32(truncatingIfNeeded: (biased &* UInt64(UInt32(bitPattern: rhs)) &+ (1 << 30)) &>> 31) &- rhs
        #else
        Int32(truncatingIfNeeded: (Int64(lhs) &* Int64(rhs) &+ (1 << 30)) &>> 31)
        #endif
    }
}

/// Scalar 64-bit columns, which neither NEON nor AVX2 vectorizes: neither multiplies 64-bit lanes to a high half.
extension NttColumns where Scalar == UInt64, Column == Int64 {
    /// The 128-bit product: `mul` and `smulh` on arm64, one-operand `imul` on x86.
    @inlinable
    @inline(always)
    package static func roundingDoublingHigh(_ lhs: Int64, _ rhs: Int64) -> Int64 {
        Int64(truncatingIfNeeded: (Int128(lhs) &* Int128(rhs) &+ (1 << 62)) &>> 63)
    }
}

extension NttTarget where Column == Scalar.SignedScalar {
    /// For scalar columns, 16: where the vectorizer takes a pass's loop, it checks every pair of rows for aliasing
    /// first, which empirically costs more than merging the stages saves below that.
    @inlinable package static var mergedMinimumRowDistance: Int {
        16
    }

    /// For scalar columns, 2: the vectorizer deinterleaves groups of 4, not of 8.
    @inlinable package static var smallStageCount: Int {
        2
    }

    /// For scalar columns, `true`: the compiler's multiplies take several instructions.
    @inlinable package static var reducesLastSmallStage: Bool {
        true
    }
}

/// A vector of coefficients as a column, with one vector instruction per operator.
///
/// The operators are requirements so that the core reaches the vector type's own, not the generic `SIMD` ones: lane
/// loops, which LLVM folds into the transposes' lane picks.
@usableFromInline
package protocol NttVectorColumn: BitwiseCopyable {
    /// The coefficient in each lane.
    associatedtype Scalar

    /// Coefficients per vector.
    static var scalarCount: Int { get }

    /// Creates a vector with `value` in every lane.
    init(repeating value: Scalar)

    /// Returns `lhs + rhs` per lane, wrapping.
    static func &+ (lhs: Self, rhs: Self) -> Self

    /// Returns `lhs - rhs` per lane, wrapping.
    static func &- (lhs: Self, rhs: Self) -> Self

    /// Returns the low bits of `lhs * rhs` per lane.
    static func &* (lhs: Self, rhs: Self) -> Self
}

/// The NEON target's column.
extension SIMD4: NttVectorColumn where Scalar == Int32 {}

/// The AVX2 target's column. Declared here (with the protocol) so the witnesses are this module's, compiled for any
/// CPU: `NttAvx2`'s specializations of the core inline the operators and never call them.
extension SIMD8: NttVectorColumn where Scalar == Int32 {}

/// Vector columns: the vector's operators.
extension NttColumns where Column: NttVectorColumn, Column.Scalar == Scalar.SignedScalar {
    @inlinable package static var laneCount: Int {
        Column.scalarCount
    }

    @inlinable
    @inline(always)
    package static func broadcast(_ value: Column.Scalar) -> Column {
        Column(repeating: value)
    }

    @inlinable
    @inline(always)
    package static func add(_ lhs: Column, _ rhs: Column) -> Column {
        lhs &+ rhs
    }

    @inlinable
    @inline(always)
    package static func subtract(_ lhs: Column, _ rhs: Column) -> Column {
        lhs &- rhs
    }

    @inlinable
    @inline(always)
    package static func multiplyLow(_ lhs: Column, _ rhs: Column) -> Column {
        lhs &* rhs
    }
}

extension NttTarget where Column: NttVectorColumn, Column.Scalar == Scalar.SignedScalar {
    /// For vector columns, 1 column: they need no alias checks.
    @inlinable package static var mergedMinimumRowDistance: Int {
        laneCount
    }
}

/// The modulus as the signed b-bit coefficients use it.
@usableFromInline
package struct NttLaneModulus<Scalar: CoreScalarType>: Sendable {
    @usableFromInline package let value: Scalar.SignedScalar
    @usableFromInline package let negated: Scalar.SignedScalar
    /// `2q`, below `2^(b-1)`.
    @usableFromInline package let doubled: Scalar.SignedScalar
    /// `round(2^(b-1) / q)`, for the lazy reductions, and the multiple of `q` a target may add to make a twiddle
    /// multiplication's input nonnegative (`UInt64NttTarget`'s Shoup multiplication).
    @usableFromInline package let reduceFactor: Scalar.SignedScalar

    /// Creates the modulus `modulus`, below `2^(b-2)`.
    @inlinable
    @inline(always)
    package init(_ modulus: Scalar) {
        typealias Wide = Scalar.DoubleWidth
        self.value = Scalar.SignedScalar(bitPattern: modulus)
        self.negated = -Scalar.SignedScalar(bitPattern: modulus)
        self.doubled = Scalar.SignedScalar(bitPattern: modulus << 1)
        self.reduceFactor = Scalar.SignedScalar(
            truncatingIfNeeded: ((Wide(1) << (Scalar.bitWidth - 1)) + Wide(modulus >> 1)) / Wide(modulus))
    }
}
