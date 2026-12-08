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

// The NEON kernels for the BFV key-switching product of UInt32 polynomials, in Swift over arm_neon.h intrinsics: the
// digits' scaling by `2^32 mod q`, and the inner product of the digits with the key rows. Every architecture condition
// for them is in this file; `Bfv.keySwitchingProduct` calls `Bfv.scaleDigitsOnKernel(_:from:by:)` and
// `Bfv.keySwitchingInnerProductOnKernel(digits:keys:keyOffset:reduction:output0:output1:outputOffset:)` when
// `Bfv.keySwitchingKernelApplies(degree:)` holds.

import ModularArithmetic
#if arch(arm64)
import _Builtin_intrinsics.arm.neon
import Algorithms
#endif

/// Coefficients the key-switching kernels compute per step: one 4-lane vector of 32-bit coefficients.
@usableFromInline let keySwitchingKernelLaneCount = 4

extension Bfv {
    /// Returns whether the key-switching kernels take polynomials of `degree`.
    ///
    /// - Parameter degree: The polynomial degree.
    /// - Returns: Whether this is an arm64 build, `Scalar` is `UInt32` and `degree` is a multiple of
    ///   `keySwitchingKernelLaneCount`.
    @inlinable
    static func keySwitchingKernelApplies(degree: Int) -> Bool {
        #if arch(arm64)
        Scalar.self == UInt32.self && degree.isMultiple(of: keySwitchingKernelLaneCount)
        #else
        false
        #endif
    }

    /// Writes `target * wordScaling mod q` into `digits` on the NEON kernel, as `keySwitchingProduct`'s `scaleDigits`
    /// does.
    ///
    /// Requires `keySwitchingKernelApplies(degree:)`.
    /// - Parameters:
    ///   - digits: As many coefficients as `target`.
    ///   - target: The coefficients to scale, each below its own modulus.
    ///   - wordScaling: Multiplication by `2^32 mod q`.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` if this is not an arm64 build or `Scalar` is not
    ///   `UInt32`, or if the kernel rejects the counts, before it writes any digit.
    @inlinable
    static func scaleDigitsOnKernel(
        _ digits: inout [Scalar],
        from target: [Scalar],
        by wordScaling: MultiplyConstantModulus<Scalar>) throws
    {
        #if arch(arm64)
        guard Scalar.self == UInt32.self else {
            throw HeError.unsupportedHeOperation(description: "key-switching kernel needs UInt32")
        }
        // The guard above ensures `Scalar == UInt32`, so these reinterpretations are exact.
        let scaling = unsafeBitCast(wordScaling, to: MultiplyConstantModulus<UInt32>.self)
        let input = unsafeBitCast(target, to: [UInt32].self)
        // The digits' bytes through a buffer, as `Scalar` is not known to be BitwiseCopyable, which
        // `MutableSpan.mutableBytes` needs; the kernel reads and writes them through raw spans.
        let ran = digits.withUnsafeMutableBytes { buffer in
            var bytes = buffer.mutableBytes
            return scaleDigitsNeon(&bytes, from: input.span.bytes, by: scaling)
        }
        guard ran else {
            throw HeError.unsupportedHeOperation(
                description: "key-switching kernel rejects \(digits.count) digits for \(target.count) inputs")
        }
        #else
        throw HeError.unsupportedHeOperation(description: "key-switching kernel needs arm64")
        #endif
    }

    /// Writes, for both key polys over one RNS limb, the sum of every digit times its key row mod `q` on the NEON
    /// kernel, as `keySwitchingInnerProduct(digits:keys:keyOffset:reduction:output0:output1:outputOffset:)` does.
    ///
    /// Requires `keySwitchingKernelApplies(degree:)`.
    /// - Parameters:
    ///   - digits: `keys.count` scaled, transformed digit rows of the degree.
    ///   - keys: One key ciphertext per digit.
    ///   - keyOffset: Where the limb's row starts in each key poly's data.
    ///   - reduction: The Montgomery reduction mod the limb's modulus.
    ///   - output0: The first output poly's data.
    ///   - output1: The second output poly's data.
    ///   - outputOffset: Where the limb's row starts in each output's data.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` if this is not an arm64 build or `Scalar` is not
    ///   `UInt32`, or if a count, offset or row length does not fit the kernel, before it writes any output.
    @inlinable
    // swiftlint:disable:next function_parameter_count attributes
    static func keySwitchingInnerProductOnKernel(
        digits: [Scalar],
        keys: ArraySlice<Ciphertext<Self, Eval>>,
        keyOffset: Int,
        reduction: MontgomeryLazySumReduction<Scalar>,
        output0: inout [Scalar],
        output1: inout [Scalar],
        outputOffset: Int) throws
    {
        #if arch(arm64)
        guard Scalar.self == UInt32.self else {
            throw HeError.unsupportedHeOperation(description: "key-switching kernel needs UInt32")
        }
        let degree = try validateKeySwitchingKernelOperands(
            digitCount: digits.count,
            keys: keys,
            keyOffset: keyOffset,
            outputCounts: (output0.count, output1.count),
            outputOffset: outputOffset)
        let outputEnd = outputOffset + degree
        let keyRowEnd = keyOffset + degree
        // The guard at the top ensures `Scalar == UInt32`, so these reinterpretations are exact.
        let words = unsafeBitCast(digits, to: [UInt32].self)
        let montgomery = unsafeBitCast(reduction, to: MontgomeryLazySumReduction<UInt32>.self)
        let coefficientByteCount = MemoryLayout<UInt32>.stride
        let outputRow = outputOffset * coefficientByteCount..<outputEnd * coefficientByteCount
        let keyRow = keyOffset * coefficientByteCount..<keyRowEnd * coefficientByteCount
        // The outputs' bytes through buffers, as `Scalar` is not known to be BitwiseCopyable, which
        // `MutableSpan.mutableBytes` needs; every pass reads and writes the rows through raw spans.
        try output0.withUnsafeMutableBytes { buffer0 in
            try output1.withUnsafeMutableBytes { buffer1 in
                // Sliced as buffers before the span views: Swift 6.5 deprecates `MutableRawSpan`'s mutating
                // `extracting`, and 6.3 has no other. The guards above keep `outputRow` in both outputs.
                var sums0 = UnsafeMutableRawBufferPointer(rebasing: buffer0[outputRow]).mutableBytes
                var sums1 = UnsafeMutableRawBufferPointer(rebasing: buffer1[outputRow]).mutableBytes
                let digitBytes = words.span.bytes
                let rowByteCount = degree * coefficientByteCount
                for pass in keys.indices.chunks(ofCount: keySwitchingDigitsPerPass) {
                    let first = pass.lowerBound - keys.startIndex
                    let end = pass.upperBound - keys.startIndex
                    let passDigits = (first * rowByteCount)..<(end * rowByteCount)
                    let shape = KeySwitchingPassShape(
                        degree: degree, digitCount: pass.count, accumulates: first > 0, reduction: montgomery)
                    try withKeyRows(of: keys, from: first, count: pass.count, at: keyRow) { key0, key1, key2 in
                        try keySwitchingPassNeon(&sums0, &sums1, digits: digitBytes.extracting(passDigits),
                                                 keys: key0, key1, key2, shape: shape)
                    }
                }
            }
        }
        #else
        throw HeError.unsupportedHeOperation(description: "key-switching kernel needs arm64")
        #endif
    }

    /// Checks the operands of `keySwitchingInnerProductOnKernel`.
    ///
    /// The kernel reads and writes `degree` coefficients of every digit row, from `keyOffset` in each key poly and from
    /// `outputOffset` in each output, 4 lanes at a time, so these keep it in bounds.
    /// - Parameters:
    ///   - digitCount: The number of digit coefficients.
    ///   - keys: The key ciphertexts, one per digit.
    ///   - keyOffset: Where the limb's row starts in each key poly's data.
    ///   - outputCounts: The number of coefficients in each output.
    ///   - outputOffset: Where the limb's row starts in each output.
    /// - Returns: The degree, the number of coefficients in each digit row.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` naming the first operand that does not fit.
    @inlinable
    static func validateKeySwitchingKernelOperands(
        digitCount: Int,
        keys: ArraySlice<Ciphertext<Self, Eval>>,
        keyOffset: Int,
        outputCounts: (Int, Int),
        outputOffset: Int) throws -> Int
    {
        guard !keys.isEmpty else {
            throw HeError.unsupportedHeOperation(description: "key-switching kernel needs keys")
        }
        let degree = digitCount / keys.count
        guard digitCount == keys.count * degree else {
            throw HeError.unsupportedHeOperation(
                description: "key-switching kernel: \(digitCount) digit coefficients for \(keys.count) keys")
        }
        guard degree > 0, degree.isMultiple(of: keySwitchingKernelLaneCount) else {
            throw HeError.unsupportedHeOperation(description: "key-switching kernel rejects degree \(degree)")
        }
        guard keyOffset >= 0 else {
            throw HeError.unsupportedHeOperation(description: "negative key-switching kernel key offset \(keyOffset)")
        }
        guard outputOffset >= 0 else {
            throw HeError.unsupportedHeOperation(
                description: "negative key-switching kernel output offset \(outputOffset)")
        }
        let outputEnd = outputOffset + degree
        guard outputCounts.0 >= outputEnd else {
            throw HeError.unsupportedHeOperation(
                description: "key-switching kernel output0 holds \(outputCounts.0), needs \(outputEnd)")
        }
        guard outputCounts.1 >= outputEnd else {
            throw HeError.unsupportedHeOperation(
                description: "key-switching kernel output1 holds \(outputCounts.1), needs \(outputEnd)")
        }
        let keyRowEnd = keyOffset + degree
        // The passes read both polys of every key, `polys[0]` and `polys[1]`.
        guard keys.allSatisfy({ key in key.polys.count == freshCiphertextPolyCount }) else {
            throw HeError.unsupportedHeOperation(
                description: "key-switching kernel key without \(freshCiphertextPolyCount) polys")
        }
        guard keys.allSatisfy({ key in key.polys.allSatisfy { $0.data.data.count >= keyRowEnd } }) else {
            throw HeError.unsupportedHeOperation(description: "key-switching kernel key poly shorter than \(keyRowEnd)")
        }
        return degree
    }

    #if arch(arm64)
    /// Calls `body` with the rows of the keys `first ..< first + count`, both polys each, entries past `count`
    /// repeating an earlier one: nested closures of a fixed depth, as a function cannot return spans.
    ///
    /// - Parameters:
    ///   - keys: The key ciphertexts, one per digit, each of `UInt32` polys.
    ///   - first: The pass's first key.
    ///   - count: The pass's number of keys, 1 through `keySwitchingKernelMaximumDigitCount`.
    ///   - keyRow: The bytes of the limb's row in each key poly's data, which the caller checked every poly holds.
    ///   - body: Receives the rows, valid for the call.
    @inlinable
    static func withKeyRows(
        of keys: ArraySlice<Ciphertext<Self, Eval>>,
        from first: Int,
        count: Int,
        at keyRow: Range<Int>,
        _ body: (KeySwitchingKeyRow, KeySwitchingKeyRow, KeySwitchingKeyRow) throws -> Void) rethrows
    {
        func rows(_ index: Int, _ useRow: (KeySwitchingKeyRow) throws -> Void) rethrows {
            let keyIndex = keys.startIndex + first + index
            let key = keys[keyIndex]
            let poly0 = unsafeBitCast(key.polys[0].data.data, to: [UInt32].self)
            let poly1 = unsafeBitCast(key.polys[1].data.data, to: [UInt32].self)
            try useRow((poly0.span.bytes.extracting(keyRow), poly1.span.bytes.extracting(keyRow)))
        }
        try rows(0) { row0 in
            guard count > 1 else {
                return try body(row0, row0, row0)
            }
            try rows(1) { row1 in
                guard count > 2 else {
                    return try body(row0, row1, row1)
                }
                try rows(2) { row2 in try body(row0, row1, row2) }
            }
        }
    }
    #endif
}

#if arch(arm64)
typealias KeySwitchingLanes = SIMD4<UInt32>

/// One digit's key row over one RNS limb: the bytes of its row in both key polys.
@usableFromInline typealias KeySwitchingKeyRow = (poly0: RawSpan, poly1: RawSpan)

/// The most digits one pass takes: `keySwitchingPassNeon` has a term for each (a test pins `keySwitchingDigitsPerPass`
/// to at most it).
@usableFromInline let keySwitchingKernelMaximumDigitCount = 3

/// One pass's constants: the degree, its digit count, whether it adds to the sums, and the limb's reduction.
@usableFromInline
struct KeySwitchingPassShape {
    @usableFromInline let degree: Int
    @usableFromInline let digitCount: Int
    /// Whether to add to the sums rather than store: every pass but the first.
    @usableFromInline let accumulates: Bool
    @usableFromInline let reduction: MontgomeryLazySumReduction<UInt32>

    @inlinable
    init(degree: Int, digitCount: Int, accumulates: Bool, reduction: MontgomeryLazySumReduction<UInt32>) {
        self.degree = degree
        self.digitCount = digitCount
        self.accumulates = accumulates
        self.reduction = reduction
    }
}

/// Writes `input * scaling mod q` into `digits`, for inputs below `2^31`.
///
/// The Shoup product's doubling high multiply reads its input as a signed 32-bit lane, with half the Shoup factor, and
/// yields a quotient at most one below the exact one; one conditional subtraction corrects it.
/// - Parameters:
///   - digits: Room for as many UInt32 coefficients as `input` holds.
///   - input: The bytes of the UInt32 coefficients to scale, each below `2^31` (coefficients are below their moduli,
///     which are below `2^30`).
///   - scaling: Multiplication by a constant mod `q`.
/// - Returns: `false`, leaving `digits` untouched, unless `digits` and `input` have the same byte count, a multiple of
///   a vector's.
@usableFromInline
func scaleDigitsNeon(_ digits: inout MutableRawSpan, from input: RawSpan,
                     by scaling: MultiplyConstantModulus<UInt32>) -> Bool
{
    // The vector loop reads and writes 4 lanes at a time up to the count without bounds checks, so these keep it in
    // bounds.
    let vectorByteCount = MemoryLayout<KeySwitchingLanes>.size
    guard digits.byteCount == input.byteCount, input.byteCount.isMultiple(of: vectorByteCount) else {
        return false
    }
    let scalingLanes = NeonMultiplyConstantModulus(scaling)
    for byteOffset in stride(from: 0, to: input.byteCount, by: vectorByteCount) {
        let value = input.unsafeLoadUnaligned(fromUncheckedByteOffset: byteOffset, as: KeySwitchingLanes.self)
        let product = scalingLanes.multiplyMod(value)
        digits.storeBytes(of: product, toUncheckedByteOffset: byteOffset, as: KeySwitchingLanes.self)
    }
    return true
}

/// Writes into `sums0` and `sums1` the sum over the pass's digits of each digit row times its key rows mod `q`: stores
/// in the first pass, adds with one conditional subtraction in later ones.
///
/// Sums its products in 64-bit lanes with widening multiply-accumulates and reduces once, as
/// `MontgomeryLazySumReduction.reduceLazySum(_:)` does, whose bound makes the sum of a pass's products fit.
/// - Parameters:
///   - sums0: The bytes of the first output poly's limb row.
///   - sums1: The bytes of the second output poly's limb row.
///   - digits: The bytes of the pass's digit rows, `shape.digitCount` rows of `shape.degree` coefficients.
///   - key0: The first digit's key rows.
///   - key1: The second digit's key rows, or an earlier digit's when the pass has fewer.
///   - key2: The third digit's key rows, or an earlier digit's when the pass has fewer.
///   - shape: The pass's constants, its degree a positive multiple of `keySwitchingKernelLaneCount`.
/// - Throws: ``HeError/unsupportedHeOperation(description:)`` if the pass's shape does not match its spans, before
/// writing either sum.
@usableFromInline
// swiftlint:disable:next function_parameter_count attributes
func keySwitchingPassNeon(
    _ sums0: inout MutableRawSpan,
    _ sums1: inout MutableRawSpan,
    digits: RawSpan,
    keys key0: KeySwitchingKeyRow,
    _ key1: KeySwitchingKeyRow,
    _ key2: KeySwitchingKeyRow,
    shape: KeySwitchingPassShape) throws
{
    typealias Lanes = KeySwitchingLanes
    typealias Sums = SIMD2<UInt64>
    // A product sum's low and high 64-bit lane pairs.
    typealias SumHalves = (low: Sums, high: Sums)
    let rowByteCount = shape.degree * MemoryLayout<UInt32>.stride
    let vectorByteCount = MemoryLayout<Lanes>.size
    // The vector loop reads and writes 4 lanes at a time across each row without bounds checks, and its unrolled terms
    // stop at `shape.digitCount`. `keySwitchingInnerProductOnKernel` checks the operands before writing any output, and
    // builds every pass, so these hold unless code in this module builds one wrongly.
    func reject(_ reason: String) -> HeError {
        HeError.unsupportedHeOperation(description: "key-switching pass: \(reason)")
    }
    guard shape.degree > 0, shape.degree.isMultiple(of: keySwitchingKernelLaneCount) else {
        throw reject("degree \(shape.degree) not a positive multiple of \(keySwitchingKernelLaneCount)")
    }
    guard (1...keySwitchingKernelMaximumDigitCount).contains(shape.digitCount) else {
        throw reject("digit count \(shape.digitCount) out of range")
    }
    guard sums0.byteCount == rowByteCount, sums1.byteCount == rowByteCount else {
        throw reject("sums not one row")
    }
    guard digits.byteCount == shape.digitCount * rowByteCount else {
        throw reject("digits not one row each")
    }
    guard key0.poly0.byteCount == rowByteCount, key0.poly1.byteCount == rowByteCount,
          key1.poly0.byteCount == rowByteCount, key1.poly1.byteCount == rowByteCount,
          key2.poly0.byteCount == rowByteCount, key2.poly1.byteCount == rowByteCount
    else {
        throw reject("key rows not one row each")
    }
    let modulus = Lanes(repeating: shape.reduction.modulus)
    let modulusInverse = Lanes(repeating: shape.reduction.modulusInverse)

    @inline(always)
    func load(_ row: RawSpan, _ byteOffset: Int) -> Lanes {
        row.unsafeLoadUnaligned(fromUncheckedByteOffset: byteOffset, as: Lanes.self)
    }
    // (low | high) * 2^-32 mod q in [0, q) for the four 64-bit lanes `low`, `high`, each below `q * 2^32`: Montgomery's
    // REDC as `reduceLazySum`, `x - m q` having a zero low word.
    @inline(always)
    func reduce(_ low: Sums, _ high: Sums) -> Lanes {
        let lowWords = vuzp1q_u32(vreinterpretq_u32_u64(low), vreinterpretq_u32_u64(high))
        let highWords = vuzp2q_u32(vreinterpretq_u32_u64(low), vreinterpretq_u32_u64(high))
        let quotient = lowWords &* modulusInverse
        let quotientHigh = quotient.multiplyHigh(modulus)
        // In (-q, q), wrapped: adding q to a negative difference is the smaller unsigned value.
        let difference = highWords &- quotientHigh
        return vminq_u32(difference, difference &+ modulus)
    }
    @inline(always)
    func accumulate(_ sums: inout SumHalves, _ digit: Lanes, _ key: Lanes) {
        sums.low = vmlal_u32(sums.low, vget_low_u32(digit), vget_low_u32(key))
        sums.high = vmlal_high_u32(sums.high, digit, key)
    }
    // The loop for one digit count and mode, each a literal at every call so each loop is specialized.
    @inline(always)
    func loop(digitCount: Int, accumulates: Bool) {
        // Rows past `digitCount` are never read: key entries repeat an earlier row, and digit rows the pass lacks
        // start at its first, so no offset leaves the digits. The conditions fold away with the literal.
        let digitRow1 = digitCount > 1 ? rowByteCount : 0
        let digitRow2 = digitCount > 2 ? 2 * rowByteCount : 0
        @inline(always)
        func store(_ reduced: Lanes, to sums: inout MutableRawSpan, at byteOffset: Int) {
            let result: Lanes
            if accumulates {
                let sum = reduced &+ sums.unsafeLoadUnaligned(fromUncheckedByteOffset: byteOffset, as: Lanes.self)
                result = vminq_u32(sum, sum &- modulus)
            } else {
                result = reduced
            }
            sums.storeBytes(of: result, toUncheckedByteOffset: byteOffset, as: Lanes.self)
        }
        for column in stride(from: 0, to: rowByteCount, by: vectorByteCount) {
            var poly0: SumHalves = (Sums(), Sums()), poly1: SumHalves = (Sums(), Sums())
            let digit0 = load(digits, column)
            accumulate(&poly0, digit0, load(key0.poly0, column))
            accumulate(&poly1, digit0, load(key0.poly1, column))
            if digitCount > 1 {
                let digit1 = load(digits, digitRow1 &+ column)
                accumulate(&poly0, digit1, load(key1.poly0, column))
                accumulate(&poly1, digit1, load(key1.poly1, column))
            }
            if digitCount > 2 {
                let digit2 = load(digits, digitRow2 &+ column)
                accumulate(&poly0, digit2, load(key2.poly0, column))
                accumulate(&poly1, digit2, load(key2.poly1, column))
            }
            store(reduce(poly0.low, poly0.high), to: &sums0, at: column)
            store(reduce(poly1.low, poly1.high), to: &sums1, at: column)
        }
    }
    switch (shape.digitCount, shape.accumulates) {
    case (1, false): loop(digitCount: 1, accumulates: false)
    case (2, false): loop(digitCount: 2, accumulates: false)
    case (_, false): loop(digitCount: 3, accumulates: false)
    case (1, true): loop(digitCount: 1, accumulates: true)
    case (2, true): loop(digitCount: 2, accumulates: true)
    case (_, true): loop(digitCount: 3, accumulates: true)
    }
}
#endif
