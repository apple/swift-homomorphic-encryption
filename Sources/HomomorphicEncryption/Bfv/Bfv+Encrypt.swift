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

import ModularArithmetic

extension Bfv {
    @usableFromInline
    enum PlaintextTranslateOp {
        case Add
        case Subtract
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func zeroCiphertextCoeff(context: Context<Self>, moduliCount: Int?) throws -> CoeffCiphertext {
        let moduliCount = moduliCount ?? context.ciphertextContext.moduli.count
        let zeroPoly = try PolyRq<Scalar, Coeff>.zero(
            context: context.ciphertextContext
                .getContext(moduliCount: moduliCount))
        let polys = [PolyRq<Scalar, Coeff>](repeating: zeroPoly, count: Bfv.freshCiphertextPolyCount)
        return Bfv.CoeffCiphertext(context: context, polys: polys, correctionFactor: 1)
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func zeroCiphertextEval(context: Context<Self>, moduliCount: Int?) throws -> EvalCiphertext {
        let moduliCount = moduliCount ?? context.ciphertextContext.moduli.count
        let zeroPoly = try PolyRq<Scalar, Eval>.zero(
            context: context.ciphertextContext
                .getContext(moduliCount: moduliCount))
        let polys = [PolyRq<Scalar, Eval>](repeating: zeroPoly, count: Bfv.freshCiphertextPolyCount)
        return Bfv.EvalCiphertext(context: context, polys: polys, correctionFactor: 1)
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func isTransparentCoeff(ciphertext: CoeffCiphertext) -> Bool {
        // Decryption multiplies all the polynomials except the first with powers of the secret key.
        // So the ciphertext is transparent if all polynomials except the first are zeros.
        ciphertext.polys[1...].allSatisfy { poly in
            poly.isZero(variableTime: true)
        }
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func isTransparentEval(ciphertext: EvalCiphertext) -> Bool {
        // Decryption multiplies all the polynomials except the first with powers of the secret key.
        // So the ciphertext is transparent if all polynomials except the first are zeros.
        ciphertext.polys[1...].allSatisfy { poly in poly.isZero(variableTime: true) }
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func encrypt(_ plaintext: Plaintext<Self, Coeff>,
                               using secretKey: SecretKey<Bfv<T>>) throws -> CanonicalCiphertext
    {
        var ciphertext = try encryptZero(for: plaintext.context, using: secretKey)
        try Self.addAssign(&ciphertext, plaintext)
        return ciphertext
    }

    @inlinable
    static func plaintextTranslate(
        ciphertext: inout CoeffCiphertext,
        plaintext: CoeffPlaintext,
        op: PlaintextTranslateOp) throws
    {
        guard ciphertext.correctionFactor == 1 else {
            throw HeError.invalidCorrectionFactor(Int(ciphertext.correctionFactor))
        }
        try validateEquality(of: ciphertext.context, and: plaintext.context)
        let rnsTool = ciphertext.context.getRnsTool(moduliCount: ciphertext.moduli.count)

        let plaintextIndices = plaintext.poly.polyIndices(rnsIndex: 0)
        var adjust = plaintext
        // swiftlint:disable:next closure_body_length
        plaintext.poly.data.data.withUnsafeBufferPointer { plaintextData in
            adjust.poly.data.data.withUnsafeMutableBufferPointer { adjustPtr in
                let t = rnsTool.t.modulus
                if T.DoubleWidth(t.multipliedFullWidth(by: t)) <= T.max {
                    // Prefer single-word division, since it's faster
                    for index in plaintextIndices {
                        var adjustCoeff = rnsTool.qModT &* plaintextData[index]
                        adjustCoeff &+= rnsTool.tThreshold
                        adjustPtr[index] = adjustCoeff.dividingFloor(by: rnsTool.t)
                    }
                } else {
                    let tThreshold = Scalar.DoubleWidth(rnsTool.tThreshold)
                    for index in plaintextIndices {
                        var adjustCoeff = Scalar
                            .DoubleWidth(rnsTool.qModT.multipliedFullWidth(by: plaintextData[index]))
                        adjustCoeff &+= tThreshold
                        adjustPtr[index] = adjustCoeff.dividingFloor(by: rnsTool.t).low
                    }
                }
            }

            var c0 = ciphertext.polys[0]
            let c1 = ciphertext.polys[1] // used for polynomial index computation only

            switch op {
            case PlaintextTranslateOp.Add:
                c0.data.data.withUnsafeMutableBufferPointer { c0Ptr in
                    for (rnsIndex, rnsDelta) in rnsTool.qDivT.enumerated() {
                        for (plainIndex, cipherIndex) in c1.polyIndices(rnsIndex: rnsIndex).enumerated() {
                            let plainTimesDelta = rnsDelta.multiplyMod(plaintextData[plainIndex])
                            let roundQTimesMt = plainTimesDelta.addMod(
                                adjust[plainIndex],
                                modulus: rnsDelta.modulus)
                            c0Ptr[cipherIndex] = c0Ptr[cipherIndex].addMod(roundQTimesMt, modulus: rnsDelta.modulus)
                        }
                    }
                }
            case PlaintextTranslateOp.Subtract:
                c0.data.data.withUnsafeMutableBufferPointer { c0Ptr in
                    for (rnsIndex, rnsDelta) in rnsTool.qDivT.enumerated() {
                        for (plainIndex, cipherIndex) in c1.polyIndices(rnsIndex: rnsIndex).enumerated() {
                            let plainTimesDelta = rnsDelta.multiplyMod(plaintextData[plainIndex])
                            let roundQTimesMt = plainTimesDelta.addMod(
                                adjust[plainIndex],
                                modulus: rnsDelta.modulus)
                            c0Ptr[cipherIndex] = c0Ptr[cipherIndex].subtractMod(
                                roundQTimesMt,
                                modulus: rnsDelta.modulus)
                        }
                    }
                }
            }
            ciphertext.polys[0] = c0
        }
    }

    @inlinable
    static func encryptZero(for context: Context<Bfv<T>>,
                            using secretKey: SecretKey<Bfv<T>>) throws -> CanonicalCiphertext
    {
        let ciphertextContext = context.ciphertextContext
        return try encryptZero(for: context, using: secretKey, with: ciphertextContext)
    }

    @inlinable
    static func encryptZero(for context: Context<Bfv<T>>,
                            using secretKey: SecretKey<Bfv<T>>,
                            with ciphertextContext: PolyContext<T>) throws -> CanonicalCiphertext
    {
        let seed = [UInt8](randomByteCount: NistAes128Ctr.SeedCount)
        var aRng = try NistAes128Ctr(seed: seed)
        // NTT is a linear transformation, so we can sample in Eval form directly
        let a = PolyRq<Scalar, Eval>.random(context: ciphertextContext, using: &aRng)

        // Sample the error from the system CSPRNG, not a seeded DRBG: we might transmit
        // the seed for `a`, so reusing it would leak the error; and a DRBG's buffered
        // state is not zeroized, so it must not carry secret material.
        var errRng = SystemRandomNumberGenerator()
        var errorPoly = PolyRq<Scalar, Coeff>.zero(context: ciphertextContext)

        errorPoly.randomizeCenteredBinomialDistribution(
            standardDeviation: context.encryptionParameters.errorStdDev.toDouble,
            using: &errRng)
        // `e` is secret; erase it on every exit path.
        defer { errorPoly.zeroize() }

        var c0Coeff = a
        PolyRq<T, Eval>.mulAssign(&c0Coeff, secretPoly: secretKey.poly)
        // The buffer holding the noiseless `a*s` becomes the public ciphertext in place;
        // the explicit `consume` prevents an implicit copy that would leave `a*s`
        // unscrubbed.
        var c0 = try (consume c0Coeff).inverseNtt()
        c0 += errorPoly

        let aCoeff = try a.inverseNtt()
        return CanonicalCiphertext(
            context: context,
            polys: [-c0, aCoeff],
            correctionFactor: 1,
            seed: seed)
    }
}
