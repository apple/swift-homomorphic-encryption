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

import HomomorphicEncryption
import ModularArithmetic

@usableFromInline
package enum PirUtil<Scheme: HeScheme> {
    @usableFromInline package typealias CanonicalCiphertext = Scheme.CanonicalCiphertext
    typealias CoeffCiphertext = Scheme.CoeffCiphertext
    typealias EvalCiphertext = Scheme.EvalCiphertext

    /// Selects the Galois element for one step of query expansion.
    ///
    /// The step needs the automorphism `x -> x^{targetElement}` with
    /// `targetElement = 2^{log2(degree) - logStep + 1} + 1`. The largest available element no greater than
    /// `targetElement` is applied repeatedly to reach it.
    /// - Parameters:
    ///   - galoisElements: Galois elements available in the evaluation key.
    ///   - degree: Polynomial degree; must be a power of two.
    ///   - logStep: Expansion step, in `1...log2(degree)`.
    /// - Returns: The Galois element, and how many times to apply it to reach `targetElement`.
    /// - Throws: `HeError.missingGaloisKey` if no usable element exists, or `HeError.invalidGaloisElement` if
    ///   repeatedly applying the selected element does not reach `targetElement`.
    /// - Warning: Runtime depends on the Galois elements, which are public evaluation key configuration. Do not
    ///   use this with secret inputs.
    @inlinable
    package static func expansionGaloisElement(
        from galoisElements: [Int],
        degree: Int,
        logStep: Int) throws -> (galoisElement: Int, applyGaloisCount: Int)
    {
        let targetElement = 1 << (degree.log2 - logStep + 1) + 1
        // `galoisElements` may come from an untrusted evaluation key, so skip invalid elements rather
        // than trapping on them below.
        guard let galoisElement = galoisElements.filter({ element in
            element.isValidGaloisElement(for: degree) && element <= targetElement }).max()
        else {
            throw HeError.missingGaloisKey
        }
        // Applying the automorphism `2^squaringCount` times raises `galoisElement` to that power, which
        // is `squaringCount` repeated squarings. Reducing mod `2 * degree`, a power of two, is a mask,
        // and wrapping multiplication is exact under it because `2 * degree` divides `2^Int.bitWidth`.
        let squaringCount = (targetElement - 1).log2 - (galoisElement - 1).log2
        let mask = 2 * degree - 1
        let currentElement = (0..<squaringCount).reduce(galoisElement) { element, _ in
            (element &* element) & mask
        }
        guard currentElement == targetElement else {
            throw HeError.invalidGaloisElement(galoisElement)
        }
        return (galoisElement, 1 << squaringCount)
    }

    /// Convert one encrypted polynomial `c` to two encrypted polynomials, `p` and `q`.
    ///
    /// It is guaranteed that:
    /// (1) `p[k*t] = c[k*t]*2` for all `k` where `t = 2^logStep`.
    /// (2) `q[k*t] = c[k*t+offset]*2` for all `k` where `t = 2^logStep` and `offset = 2^{logStep-1}`.
    /// Other coefficients of `p` and `q` are all some linear combination of `c`'s coefficients whose indices are not
    /// multiples of `2^{logStep-1}`.
    /// Therefore, it is recommended to make sure `c` only has non-zero coefficients on positions that are multiples of
    /// `2^{logStep-1}` to avoid unintelligent results.
    /// The algorithm is to first apply a transformation to convert `f(x)` to `f(x^{degree/2^{logStep-1}})`, which flips
    /// the sign of the coefficients at `(2^{logStep}*i + 2^{logStep-1})`-th positions and keeps the coefficients at
    /// `2^{logStep}*i`-th positions. Other coefficients become permutation of original coefficients that are not at
    /// multiples-of-`2^{logStep-1}` positions. After that, sum/subtraction helps cancel coefficients at
    /// `2^{logStep}*i`-th  or `(2^{logStep}*i + 2^{logStep-1})`-th positions. As the last step, shifting by multiplying
    /// the polynomial with `x^-{2^{logStep-1}}` helps compensate for the offset of `2^{logStep-1})`.
    @inlinable
    package static func expandCiphertextForOneStep(
        _ ciphertext: CanonicalCiphertext,
        logStep: Int,
        using evaluationKey: EvaluationKey<Scheme>) throws -> (CanonicalCiphertext, CanonicalCiphertext)
    {
        let degree = ciphertext.degree
        precondition(logStep <= degree.log2)
        let shiftingPower = 1 << (logStep - 1)
        var c1 = ciphertext

        let (galoisElement, applyGaloisCount) = try expansionGaloisElement(
            from: evaluationKey.config.galoisElements,
            degree: degree,
            logStep: logStep)
        for _ in 0..<applyGaloisCount {
            try c1.applyGalois(element: galoisElement, using: evaluationKey)
        }

        var difference = try (ciphertext - c1).convertToCoeffFormat()
        try difference.multiplyInversePowerOfX(power: shiftingPower)
        return try (ciphertext + c1, difference.convertToCanonicalFormat())
    }

    /// Expand one ciphertext into given number of encrypted constant polynomials.
    ///
    /// The input ciphertext is expected to have zero-coefficient except at multiple-of-2^{logStep-1} positions
    /// Each time, the input ciphertext is expanded to two ciphertexts, containing the even/odd non-zero coefficients,
    /// respectively. These two ciphertexts are used to generate ceil(outputCount/2) and floor(outputCount/2)
    /// ciphertexts, respectively. When only 1 ciphertext is needed to be generated, no further expansion is needed.
    /// If outputCount is a power of two, then every resulting ciphertext will come from same number of expansion where
    /// each expansion will multiply the coefficients by 2.
    /// However when outputCount is not power of two, some of them may experience one less expansion. To make them have
    /// the same blow-up factor, we add the ciphertext to itself when returning.
    @inlinable
    package static func expandCiphertext(
        _ ciphertext: CanonicalCiphertext,
        outputCount: Int,
        logStep: Int,
        expectedHeight: Int,
        using evaluationKey: EvaluationKey<Scheme>) throws -> [CanonicalCiphertext]
    {
        precondition(outputCount >= 0 && outputCount <= ciphertext.degree)
        if outputCount == 1 {
            if logStep > expectedHeight {
                return [ciphertext]
            }
            return try [ciphertext + ciphertext]
        }
        let secondHalfCount = outputCount >> 1
        let firstHalfCount = outputCount - secondHalfCount

        let (p0, p1) = try expandCiphertextForOneStep(
            ciphertext,
            logStep: logStep,
            using: evaluationKey)
        let firstHalf = try expandCiphertext(
            p0,
            outputCount: firstHalfCount,
            logStep: logStep + 1,
            expectedHeight: expectedHeight,
            using: evaluationKey)
        let secondHalf = try expandCiphertext(
            p1,
            outputCount: secondHalfCount,
            logStep: logStep + 1,
            expectedHeight: expectedHeight,
            using: evaluationKey)
        return zip(firstHalf.prefix(secondHalfCount), secondHalf).flatMap { [$0, $1] } + firstHalf
            .suffix(firstHalfCount - secondHalfCount)
    }

    /// Expand a ciphertext array into given number of encrypted constant polynomials.
    @inlinable
    package static func expandCiphertexts(
        _ ciphertexts: [CanonicalCiphertext],
        outputCount: Int,
        using evaluationKey: EvaluationKey<Scheme>) throws -> [CanonicalCiphertext]
    {
        // The ciphertexts may be deserialized from an untrusted query, so validate their count
        // against `outputCount` by throwing rather than trapping.
        if ciphertexts.isEmpty, outputCount == 0 {
            return []
        }
        guard let degree = ciphertexts.first?.degree else {
            throw PirError.validationError(
                "Expanding to \(outputCount) ciphertexts requires a non-empty input")
        }
        guard (ciphertexts.count - 1) * degree < outputCount, ciphertexts.count * degree >= outputCount else {
            let expected = outputCount.dividingCeil(degree, variableTime: true)
            throw PirError.validationError("""
                Expanding to \(outputCount) ciphertexts requires \(expected) input ciphertexts \
                of degree \(degree), got \(ciphertexts.count)
                """)
        }
        var remainingOutputs = outputCount
        return try ciphertexts.flatMap { ciphertext in
            let outputToGenerate = min(remainingOutputs, ciphertext.degree)
            remainingOutputs -= outputToGenerate
            return try expandCiphertext(
                ciphertext,
                outputCount: outputToGenerate,
                logStep: 1,
                expectedHeight: outputToGenerate.ceilLog2,
                using: evaluationKey)
        }
    }

    /// Convert the MulPir indices into a plaintext.
    ///
    /// The MulPir indices are the indices of non-zero results after expansion
    @inlinable
    package static func compressInputsForOneCiphertext(totalInputCount: Int, nonZeroInputs: [Int],
                                                       context: Context<Scheme>) throws -> Plaintext<Scheme, Coeff>
    {
        precondition(totalInputCount <= context.degree)
        var rawData: [Scheme.Scalar] = Array(repeating: 0, count: context.degree)

        let inputCountCeilLog = totalInputCount.ceilLog2
        let inverseInputCountCeilLog = try Scheme.Scalar(2).powMod(
            exponent: Scheme.Scalar(inputCountCeilLog),
            modulus: context.plaintextModulus,
            variableTime: true).inverseMod(modulus: context.plaintextModulus, variableTime: true)

        for index in nonZeroInputs {
            rawData[index] = inverseInputCountCeilLog
        }
        return try context.encode(values: rawData, format: .coefficient)
    }

    /// Generate the ciphertext based on the given non-zero positions.
    @inlinable
    package static func compressInputs(
        totalInputCount: Int,
        nonZeroInputs: [Int],
        context: Context<Scheme>,
        using secretKey: SecretKey<Scheme>) throws -> [CanonicalCiphertext]
    {
        var remainingInputs = totalInputCount
        var processedInputCount = 0
        var plaintexts: [Plaintext<Scheme, Coeff>] = []

        while remainingInputs > 0 {
            let numberOfInputsToProcess = min(remainingInputs, context.degree)
            let inputs = nonZeroInputs.filter { x in
                (processedInputCount..<(processedInputCount + numberOfInputsToProcess)).contains(x)
            }.map { $0 - processedInputCount }
            try plaintexts.append(compressInputsForOneCiphertext(
                totalInputCount: numberOfInputsToProcess,
                nonZeroInputs: inputs,
                context: context))
            processedInputCount += numberOfInputsToProcess
            remainingInputs -= numberOfInputsToProcess
        }
        return try plaintexts.map { plaintext in try plaintext.encrypt(using: secretKey) }
    }

    static func encodeDatabase<Scalar: ScalarType>(database: [[UInt8]], plaintextModulus: Scalar) throws -> [[Scalar]] {
        try database.map { entry in
            try CoefficientPacking.bytesToCoefficients(bytes: entry,
                                                       bitsPerCoeff: plaintextModulus.log2,
                                                       decode: false)
        }
    }
}
