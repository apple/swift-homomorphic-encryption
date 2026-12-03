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

import Foundation
import ModularArithmetic

extension Bfv {
    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func decryptCoeff(_ ciphertext: CoeffCiphertext,
                                    using secretKey: SecretKey<Bfv<T>>) throws -> CoeffPlaintext
    {
        try decryptEval(ciphertext.forwardNtt(), using: secretKey)
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func decryptEval(_ ciphertext: EvalCiphertext,
                                   using secretKey: SecretKey<Bfv<T>>) throws -> CoeffPlaintext
    {
        let t = ciphertext.context.plaintextModulus
        // `dotProduct` holds `Delta*m + e`; erase it on every exit path.
        var dotProduct = try Self.dotProduct(ciphertext: ciphertext, with: secretKey)
        defer { dotProduct.zeroize() }
        let scalingFactor = try ciphertext.correctionFactor.inverseMod(modulus: t, variableTime: true)
        let rnsTool = ciphertext.context.getRnsTool(moduliCount: dotProduct.moduli.count)
        let plaintext = try rnsTool.scaleAndRound(secretPoly: dotProduct, scalingFactor: scalingFactor)

        return CoeffPlaintext(context: ciphertext.context, poly: plaintext)
    }

    // - Warning: The noise budget value **must not** be forwarded to any other party. Sharing it acts as an oracle
    // that can be used to recover the secret key.

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func noiseBudgetEval(
        of ciphertext: EvalCiphertext,
        using secretKey: SecretKey<Bfv<T>>,
        variableTime: Bool) throws -> Double
    {
        // See Definition 1 of
        // https://www.microsoft.com/en-us/research/wp-content/uploads/2017/06/sealmanual_v2.2.pdf.
        // More precisely, we should use Theorem 1 from https://eprint.iacr.org/2016/510.pdf, but it's more complicated
        // and unlikely to make a difference in practice, especially as the noise budget in itself is just a rough
        // proxy for correct decryption. For example, with `q=131249, t=17`, a ciphertext has noise budget 0.67181 with
        // Definition 1, but noise budget 0.66854 with Theorem 1.
        var vTimesT = try Self.dotProduct(ciphertext: ciphertext, with: secretKey)
        // `vTimesT` holds `t * (Delta*m + e)`, an oracle for the secret key; erase it on
        // every exit path.
        defer { vTimesT.zeroize() }
        vTimesT *= Array(repeating: ciphertext.context.plaintextModulus, count: vTimesT.moduli.count)
        let rnsTool = ciphertext.context.getRnsTool(moduliCount: vTimesT.moduli.count)

        func computeNoiseBudget<U: FixedWidthInteger & UnsignedInteger>(of _: PolyRq<T, Coeff>,
                                                                        _: U.Type) throws -> Double
        {
            // `vTimesTComposed` is the CRT-composed noise (an oracle for the secret key);
            // erase it on every exit path.
            var vTimesTComposed: [U] = try rnsTool.crtCompose(poly: vTimesT)
            defer { vTimesTComposed.zeroize() }
            let q: U = vTimesT.moduli.product()
            let qDiv2 = (q &+ 1) &>> 1
            let noiseInfinityNorm = Double(vTimesTComposed.map { coeff in
                if coeff > qDiv2 {
                    q &- coeff
                } else {
                    coeff
                }
            }.max() ?? U(0))
            guard noiseInfinityNorm != 0 else {
                return Double.infinity
            }
            let qDouble = vTimesT.moduli.map { Double($0) }.reduce(1.0) { $0 * $1 }
            return log2(qDouble / (2 * noiseInfinityNorm))
        }

        // The composed value type must be wide enough for every intermediate value in the CRT composition. The
        // required width is computed with exact integer arithmetic, since a `Double` product rounds to the
        // significand's width and saturates to infinity for wide products.
        let crtMinBitWidth = rnsTool.crtComposeMinIntermediateBitWidth()
        switch crtMinBitWidth {
        case ...T.bitWidth:
            return try computeNoiseBudget(of: vTimesT, T.self)
        case ...T.DoubleWidth.bitWidth:
            precondition(variableTime)
            return try computeNoiseBudget(of: vTimesT, T.DoubleWidth.self)
        case ...QuadWidth<T>.bitWidth:
            precondition(variableTime)
            return try computeNoiseBudget(of: vTimesT, QuadWidth<T>.self)
        case ...OctoWidth<T>.bitWidth:
            precondition(variableTime)
            return try computeNoiseBudget(of: vTimesT, OctoWidth<T>.self)
        case ...Width16<T>.bitWidth:
            precondition(variableTime)
            return try computeNoiseBudget(of: vTimesT, Width16<T>.self)
        case ...Width32<T>.bitWidth:
            precondition(variableTime)
            return try computeNoiseBudget(of: vTimesT, Width32<T>.self)
        default:
            preconditionFailure("CRT composition requires \(crtMinBitWidth) bits")
        }
    }

    // - Warning: The noise budget value **must not** be forwarded to any other party. Sharing it acts as an oracle
    // that can be used to recover the secret key.

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func noiseBudgetCoeff(of ciphertext: CoeffCiphertext,
                                        using secretKey: SecretKey<Bfv<T>>, variableTime: Bool) throws -> Double
    {
        try noiseBudgetEval(of: ciphertext.convertToEvalFormat(), using: secretKey, variableTime: variableTime)
    }

    @inlinable
    static func dotProduct(ciphertext: EvalCiphertext,
                           with secretKey: SecretKey<Bfv<T>>) throws -> PolyRq<T, Coeff>
    {
        let s0 = secretKey.poly
        var dotProduct = ciphertext.polys[0]
        // `secretKeyPower` holds successive powers of the secret key; erase the final
        // power on every exit path.
        var secretKeyPower = s0
        defer { secretKeyPower.zeroize() }
        for (polyIndex, ci) in ciphertext.polys[1...].enumerated() {
            var ci = ci
            PolyRq<T, Eval>.mulAssign(&ci, secretPoly: secretKeyPower)
            dotProduct += ci
            if polyIndex != ciphertext.polys.indices.last {
                secretKeyPower *= s0
            }
        }
        return try dotProduct.inverseNtt()
    }
}
