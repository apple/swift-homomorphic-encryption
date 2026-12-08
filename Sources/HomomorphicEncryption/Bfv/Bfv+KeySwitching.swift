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

public import Algorithms
import ModularArithmetic

@usableFromInline
struct MontgomeryLazySumReduction<Scalar: ScalarType> {
    /// `R = 2^bitWidth`.
    @inlinable static var wordRadix: Scalar.DoubleWidth {
        Scalar.DoubleWidth((high: 1, low: 0))
    }

    @usableFromInline let modulus: Scalar
    /// `modulus^-1 mod 2^bitWidth`.
    @usableFromInline let modulusInverse: Scalar

    /// Requires `supports(modulus:termCount:)`.
    ///
    /// `modulusInverse` comes from Newton's iteration: an odd modulus is its own inverse to 3 bits and each step
    /// doubles the correct bits, so `log2(bitWidth) - 1` steps cover any odd modulus, 4 for UInt32 and 5 for UInt64.
    @inlinable
    @inline(always)
    init(modulus: Scalar) {
        self.modulus = modulus
        let newtonStepCount = Scalar.bitWidth.trailingZeroBitCount - 1
        self.modulusInverse = (0..<newtonStepCount)
            .reduce(modulus) { inverse, _ in inverse &* (2 &- modulus &* inverse) }
    }

    /// Whether all conditions are satisfied:
    /// - `modulus` is odd
    /// - at most `Modulus.max` (below `2^(bitWidth - 2)`, which keeps the final correction in range)
    /// - `termCount` products of operands below it sum `< modulus * R` (`R = 2^bitWidth`).
    @inlinable
    static func supports(modulus: Scalar, termCount: Int) -> Bool {
        termCount > 0 && modulus & 1 == 1 && modulus <= Modulus<Scalar>.max
            && Scalar.DoubleWidth(Scalar(termCount)) * Scalar.DoubleWidth(modulus) <= wordRadix
    }

    /// Scales (`2^bitWidth mod modulus`) for reduction.
    @inlinable
    static func wordScaling(modulus: Modulus<Scalar>) -> MultiplyConstantModulus<Scalar> {
        MultiplyConstantModulus(
            multiplicand: modulus.reduce(wordRadix),
            modulus: modulus.modulus,
            variableTime: true)
    }

    /// Montgomery's REDC with `R = 2^bitWidth`: `sum * R^-1 mod modulus` in `[0, modulus)`, for `sum < modulus * R`,
    /// and a small modification (described below).
    ///
    /// With `T = sum` and `q = modulus`, `m = T q^-1 mod R` makes `m q` agree with `T` in the low word, and
    /// `(T - m q) / R` is the difference of their high words. That's `T R^-1 mod q` in `(-q, q)` since `T < q R` and
    /// `m < R`; then adding `q` and one conditional subtraction bring it to `[0, q)`.
    ///
    /// The paper adds `m' q` with `m' = -m` instead, which lands in `[0, 2q)` but needs headroom above `q R` for
    /// `T + m' q`.
    ///
    /// - seealso: Algorithm REDC of <https://doi.org/10.1090/S0025-5718-1985-0777282-X>.
    @inlinable
    func reduceLazySum(_ sum: Scalar.DoubleWidth) -> Scalar {
        // `m = T q^-1 mod R`: only the low word of `T` matters, and the single-word product wraps mod `R`.
        let quotient = sum.low &* modulusInverse
        // `(T - m q) / R = high(T) - high(m q)`, as the low words are equal; in `(-q, q)`, wrapped.
        let difference = sum.high &- quotient.multiplyHigh(modulus)
        // `[0, 2q)` after adding `q`, then `[0, q)`.
        return (difference &+ modulus).subtractIfExceeds(modulus)
    }
}

/// Digits per pass of the key-switching inner product, at most the 3 that `keySwitchingPass` and the NEON
/// `keySwitchingPassNeon` unroll (a test pins it).
///
/// Three products of operands below `q` sum below `q * 2^bitWidth` for every valid modulus, and so would four; but
/// every secure predefined parameter set key-switches with 2 digits, so a 4-digit pass would only run for custom
/// parameters with 5 or more moduli.
@usableFromInline let keySwitchingDigitsPerPass = 3

/// The operands of one RNS limb of the key-switching product.
@usableFromInline
struct KeySwitchingLimb<Scalar: ScalarType> {
    /// Where the limb's row starts in each key poly's data.
    @usableFromInline let keyOffset: Int
    /// The limb's modulus.
    @usableFromInline let modulus: Scalar
    /// Multiplication by `2^bitWidth mod modulus`, for the Montgomery reduction.
    @usableFromInline let wordScaling: MultiplyConstantModulus<Scalar>
    /// The Montgomery reduction mod `modulus`.
    @usableFromInline let reduction: MontgomeryLazySumReduction<Scalar>

    @inlinable
    init(keyOffset: Int, modulus: Scalar, wordScaling: MultiplyConstantModulus<Scalar>,
         reduction: MontgomeryLazySumReduction<Scalar>)
    {
        self.keyOffset = keyOffset
        self.modulus = modulus
        self.wordScaling = wordScaling
        self.reduction = reduction
    }
}

extension Bfv {
    /// Key-switching product of `computeKeySwitchingUpdate(context:target:keySwitchingKey:)`, in ``Eval`` format.
    ///
    /// Each key poly is read at `keyIndex * degree` for every RNS modulus, so the key's shape is checked before any
    /// product. Valid coefficient moduli are odd and below `2^(bitWidth - 2)`, so `MontgomeryLazySumReduction`
    /// supports every one of them.
    /// - Throws: ``HeError/invalidContext(_:)-swift.enum.case`` if this context has no key-switching contexts;
    /// ``HeError/invalidPolyContext(_:)-swift.enum.case`` if the target has more moduli than this context's
    /// ciphertexts, or is not over this context's ciphertext moduli at its level; ``HeError/polyContextMismatch(_:)``
    /// if the target's data does not have a row per modulus; ``HeError/invalidDegree(_:)`` if its column count is not
    /// its degree; ``HeError/incompatibleCiphertextCount(_:)`` if the key has fewer ciphertexts than the target has
    /// moduli; ``HeError/invalidModulus(_:)`` if a key-switching modulus does not support
    /// `keySwitchingDigitsPerPass`-term sums, which no valid parameters give; ``HeError/invalidCiphertext(_:)`` if one
    /// of the key ciphertexts the target uses does not have 2 polys, or one of their polys does not have the top
    /// key-switching context's row count and the target's degree; ``HeError/polyContextMismatch(_:)`` if one of those
    /// polys is not over the top key-switching context; ``HeError/unsupportedHeOperation(description:)`` if a NEON
    /// kernel rejects the limb's operands, which the checks above rule out.
    @inlinable
    static func keySwitchingProduct(
        context: Context<Self>,
        target: PolyRq<Scalar, Coeff>,
        keySwitchingKey: KeySwitchKey<Self>) throws -> [PolyRq<Scalar, Eval>]
    {
        // The implementation loosely follows the outline on page 36 of <https://eprint.iacr.org/2021/204.pdf>.
        // The inner product is computed in an extended base `q_0, q_1, ..., q_l, q_{ks}`, where `q_{ks}` is the special
        // key-switching modulus.

        let degree = target.degree
        let decomposeModuliCount = target.moduli.count
        let rnsModuliCount = decomposeModuliCount + 1
        let keyCiphers = keySwitchingKey.ciphers
        guard let topKeySwitchingContext = context.keySwitchingContexts.last else {
            throw HeError.invalidContext(context)
        }
        guard decomposeModuliCount <= context.keySwitchingContexts.count else {
            throw HeError.invalidPolyContext(target.context)
        }
        guard target.data.rowCount == decomposeModuliCount else {
            throw HeError.polyContextMismatch(
                "Target has \(target.data.rowCount) rows, expected \(decomposeModuliCount)")
        }
        guard target.data.columnCount == degree else {
            throw HeError.invalidDegree(target.data.columnCount)
        }
        guard keyCiphers.count >= decomposeModuliCount else {
            throw HeError.incompatibleCiphertextCount(keyCiphers.count, expected: decomposeModuliCount)
        }
        let keySwitchingContext = context.keySwitchingContexts[decomposeModuliCount - 1]
        // The ladder's rung for `decomposeModuliCount` moduli drops the special modulus to the ciphertext context at
        // that level: a target over other moduli of the same count would switch to a wrong result.
        guard let targetLevel = keySwitchingContext.next, target.context == targetLevel else {
            throw HeError.invalidPolyContext(target.context)
        }
        let keySwitchingModuli = keySwitchingContext.reduceModuli
        let topKeyIndex = topKeySwitchingContext.moduli.count - 1
        // Valid coefficient moduli always pass: this keeps a change to their bound from breaking the sums silently.
        for modulus in keySwitchingModuli
            where !MontgomeryLazySumReduction.supports(modulus: modulus.modulus, termCount: keySwitchingDigitsPerPass)
        {
            throw HeError.invalidModulus(Int64(modulus.modulus))
        }
        let keys = keyCiphers.prefix(decomposeModuliCount)
        for key in keys {
            guard key.polys.count == Self.freshCiphertextPolyCount else {
                throw HeError.invalidCiphertext(
                    "Key-switching key with \(key.polys.count) polys, expected \(Self.freshCiphertextPolyCount)")
            }
            for poly in key.polys {
                guard poly.context == topKeySwitchingContext else {
                    throw HeError.polyContextMismatch(got: poly.context, expected: topKeySwitchingContext)
                }
                guard poly.data.rowCount == topKeyIndex + 1, poly.data.columnCount == degree else {
                    throw HeError.invalidCiphertext(
                        "Key-switching key poly of \(poly.data.rowCount) x \(poly.data.columnCount), " +
                            "expected \(topKeyIndex + 1) x \(degree)")
                }
            }
        }
        // 1 NTT'd digit per decomposition modulus, rewritten for each RNS modulus.
        var digits = [Scalar](repeating: 0, count: decomposeModuliCount * degree)
        var output0 = [Scalar](repeating: 0, count: rnsModuliCount * degree)
        var output1 = output0
        let targetData = target.data.data
        // Scales the target's digits by `2^bitWidth mod q` into `digits`, for the Montgomery reduction.
        func scaleDigits(by wordScaling: MultiplyConstantModulus<Scalar>) {
            let targetSpan = targetData.span
            var digitsSpan = digits.mutableSpan
            for index in digitsSpan.indices {
                digitsSpan[index] = wordScaling.multiplyMod(targetSpan[index])
            }
        }
        // Transforms the digits mod `modulus`; the NTT entry point takes a pointer, which a span cannot pass on.
        func transformDigits(modulus: Scalar) throws {
            try digits.withUnsafeMutableBufferPointer { buffer in
                // Empty only without digits, when there is nothing to transform.
                guard let base = buffer.baseAddress else {
                    return
                }
                for row in buffer.indices.chunks(ofCount: degree) {
                    try topKeySwitchingContext.forwardNtt(dataPtr: base + row.lowerBound, modulus: modulus)
                }
            }
        }
        // The limb at `rnsIndex`: where its key row starts, its modulus, the scaling by `2^bitWidth mod q` and its
        // Montgomery reduction. The top limb's key row is the special modulus's.
        func limb(_ rnsIndex: Int) -> KeySwitchingLimb<Scalar> {
            let keyModulus = keySwitchingModuli[rnsIndex]
            let keyIndex = rnsIndex == rnsModuliCount - 1 ? topKeyIndex : rnsIndex
            return KeySwitchingLimb(
                keyOffset: keyIndex * degree,
                modulus: keyModulus.modulus,
                wordScaling: MontgomeryLazySumReduction.wordScaling(modulus: keyModulus),
                reduction: MontgomeryLazySumReduction(modulus: keyModulus.modulus))
        }
        // UInt32 on arm64 scales and sums on the NEON kernels, for every limb alike.
        if keySwitchingKernelApplies(degree: degree) {
            for rnsIndex in 0..<rnsModuliCount {
                let limb = limb(rnsIndex)
                try scaleDigitsOnKernel(&digits, from: targetData, by: limb.wordScaling)
                try transformDigits(modulus: limb.modulus)
                try keySwitchingInnerProductOnKernel(
                    digits: digits,
                    keys: keys,
                    keyOffset: limb.keyOffset,
                    reduction: limb.reduction,
                    output0: &output0,
                    output1: &output1,
                    outputOffset: rnsIndex * degree)
            }
        } else {
            for rnsIndex in 0..<rnsModuliCount {
                let limb = limb(rnsIndex)
                scaleDigits(by: limb.wordScaling)
                try transformDigits(modulus: limb.modulus)
                var output0Span = output0.mutableSpan
                var output1Span = output1.mutableSpan
                keySwitchingInnerProduct(
                    digits: digits.span,
                    keys: keys,
                    keyOffset: limb.keyOffset,
                    reduction: limb.reduction,
                    output0: &output0Span,
                    output1: &output1Span,
                    outputOffset: rnsIndex * degree)
            }
        }
        // Moved into the polys, so the inverse NTT that follows transforms them in place instead of copying them.
        return [
            PolyRq(
                context: keySwitchingContext,
                data: Array2d(data: consume output0, rowCount: rnsModuliCount, columnCount: degree)),
            PolyRq(
                context: keySwitchingContext,
                data: Array2d(data: consume output1, rowCount: rnsModuliCount, columnCount: degree)),
        ]
    }

    /// Writes, for both key polys over one RNS limb, the sum of every digit times its key row mod `q`,
    /// `keySwitchingDigitsPerPass` digits per pass.
    ///
    /// Always inlined so `reduction` stays a value built into the caller and the loops vectorize. Spans cannot be
    /// stored in a struct to group the operands, so they are passed individually.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func keySwitchingInnerProduct(
        digits: Span<Scalar>,
        keys: ArraySlice<Ciphertext<Self, Eval>>,
        keyOffset: Int,
        reduction: MontgomeryLazySumReduction<Scalar>,
        output0: inout MutableSpan<Scalar>,
        output1: inout MutableSpan<Scalar>,
        outputOffset: Int)
    {
        let degree = digits.count / keys.count
        let keyLimb = keyOffset..<(keyOffset + degree)
        var sums0 = output0._mutatingExtracting(outputOffset..<(outputOffset + degree))
        var sums1 = output1._mutatingExtracting(outputOffset..<(outputOffset + degree))
        for pass in keys.indices.chunks(ofCount: keySwitchingDigitsPerPass) {
            // Inlined (specialized) with `accumulates` constant: loops either store or add, no branching.
            if pass.lowerBound == keys.startIndex {
                keySwitchingPass(
                    pass, digits: digits, keys: keys, keyLimb: keyLimb, reduction: reduction,
                    accumulates: false, sums0: &sums0, sums1: &sums1)
            } else {
                keySwitchingPass(
                    pass, digits: digits, keys: keys, keyLimb: keyLimb, reduction: reduction,
                    accumulates: true, sums0: &sums0, sums1: &sums1)
            }
        }
    }

    /// Stores the reduced sums of the digits `pass`, or with `accumulates` adds them to `sums0` and `sums1`.
    ///
    /// Always inlined to remove store/accumulate branch.
    @inlinable
    @inline(always)
    // swiftlint:disable:next function_parameter_count attributes
    static func keySwitchingPass(
        _ pass: Range<Int>,
        digits: Span<Scalar>,
        keys: ArraySlice<Ciphertext<Self, Eval>>,
        keyLimb: Range<Int>,
        reduction: MontgomeryLazySumReduction<Scalar>,
        accumulates: Bool,
        sums0: inout MutableSpan<Scalar>,
        sums1: inout MutableSpan<Scalar>)
    {
        let degree = keyLimb.count
        let modulus = reduction.modulus
        let first = pass.lowerBound
        func keyRows(_ digit: Int) -> ([Scalar], [Scalar]) {
            (keys[digit].polys[0].data.data, keys[digit].polys[1].data.data)
        }
        func digitLimb(_ digit: Int) -> Range<Int> {
            let row = digit - keys.startIndex
            return (row * degree)..<((row + 1) * degree)
        }
        // Stores `reduced`, or with `accumulates` adds it with one conditional subtraction.
        func store(_ reduced: Scalar, to sums: inout MutableSpan<Scalar>, at column: Int) {
            sums[column] = accumulates ? (reduced &+ sums[column]).subtractIfExceeds(modulus) : reduced
        }
        let digitRow0 = digits.extracting(digitLimb(first))
        let (key0Data0, key1Data0) = keyRows(first)
        let (key0Row0, key1Row0) = (key0Data0.span.extracting(keyLimb), key1Data0.span.extracting(keyLimb))
        switch pass.count {
        case 1:
            for column in digitRow0.indices {
                let digit0 = digitRow0[column]
                let reduced0 = reduction.reduceLazySum(digit0.multipliedDoubleWidth(by: key0Row0[column]))
                let reduced1 = reduction.reduceLazySum(digit0.multipliedDoubleWidth(by: key1Row0[column]))
                store(reduced0, to: &sums0, at: column)
                store(reduced1, to: &sums1, at: column)
            }
        case 2:
            let digitRow1 = digits.extracting(digitLimb(first + 1))
            let (key0Data1, key1Data1) = keyRows(first + 1)
            let (key0Row1, key1Row1) = (key0Data1.span.extracting(keyLimb), key1Data1.span.extracting(keyLimb))
            for column in digitRow0.indices {
                let (digit0, digit1) = (digitRow0[column], digitRow1[column])
                let reduced0 = reduction.reduceLazySum(
                    digit0.multipliedDoubleWidth(by: key0Row0[column])
                        &+ digit1.multipliedDoubleWidth(by: key0Row1[column]))
                let reduced1 = reduction.reduceLazySum(
                    digit0.multipliedDoubleWidth(by: key1Row0[column])
                        &+ digit1.multipliedDoubleWidth(by: key1Row1[column]))
                store(reduced0, to: &sums0, at: column)
                store(reduced1, to: &sums1, at: column)
            }
        default:
            // 3 digits: passes are at most `keySwitchingDigitsPerPass` digits long.
            let digitRow1 = digits.extracting(digitLimb(first + 1))
            let digitRow2 = digits.extracting(digitLimb(first + 2))
            let (key0Data1, key1Data1) = keyRows(first + 1)
            let (key0Data2, key1Data2) = keyRows(first + 2)
            let (key0Row1, key1Row1) = (key0Data1.span.extracting(keyLimb), key1Data1.span.extracting(keyLimb))
            let (key0Row2, key1Row2) = (key0Data2.span.extracting(keyLimb), key1Data2.span.extracting(keyLimb))
            for column in digitRow0.indices {
                let (digit0, digit1, digit2) = (digitRow0[column], digitRow1[column], digitRow2[column])
                let reduced0 = reduction.reduceLazySum(
                    digit0.multipliedDoubleWidth(by: key0Row0[column])
                        &+ digit1.multipliedDoubleWidth(by: key0Row1[column])
                        &+ digit2.multipliedDoubleWidth(by: key0Row2[column]))
                let reduced1 = reduction.reduceLazySum(
                    digit0.multipliedDoubleWidth(by: key1Row0[column])
                        &+ digit1.multipliedDoubleWidth(by: key1Row1[column])
                        &+ digit2.multipliedDoubleWidth(by: key1Row2[column]))
                store(reduced0, to: &sums0, at: column)
                store(reduced1, to: &sums1, at: column)
            }
        }
    }
}
