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
    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func generateSecretKey(context: Context<Self>) throws -> SecretKey<Bfv<T>> {
        var s = PolyRq<Scalar, Coeff>.zero(context: context.secretKeyContext)
        // Sample the secret key from the system CSPRNG, not a seeded DRBG: a DRBG's
        // buffered state is not zeroized, so it must not carry secret material.
        var rng = SystemRandomNumberGenerator()
        s.randomizeTernary(using: &rng)

        return try SecretKey(poly: s.forwardNtt())
    }

    @inlinable
    // swiftlint:disable:next missing_docs attributes
    public static func generateEvaluationKey(
        context: Context<Bfv<T>>,
        config: EvaluationKeyConfig,
        using secretKey: borrowing SecretKey<Bfv<T>>) throws -> EvaluationKey<Bfv<T>>
    {
        guard context.supportsEvaluationKey else {
            throw HeError.unsupportedHeOperation()
        }
        var galoisKeys: [Int: KeySwitchKey<Self>] = [:]
        for element in config.galoisElements where !galoisKeys.keys.contains(element) {
            let switchedKey = try secretKey.poly.applyGalois(element: element)
            galoisKeys[element] = try generateKeySwitchKey(
                context: context,
                currentKey: switchedKey,
                targetKey: secretKey)
        }
        var galoisKey: GaloisKey<Self>?
        if !galoisKeys.isEmpty {
            galoisKey = GaloisKey(keys: galoisKeys)
        }
        var relinearizationKey: RelinearizationKey<Self>?
        if config.hasRelinearizationKey {
            relinearizationKey = try Self.generateRelinearizationKey(context: context, secretKey: secretKey)
        }
        return try EvaluationKey(galoisKey: galoisKey, relinearizationKey: relinearizationKey)
    }

    @inlinable
    static func generateRelinearizationKey(context: Context<Self>,
                                           secretKey: borrowing SecretKey<Self>) throws
        -> RelinearizationKey<Self>
    {
        let s2 = secretKey.poly * secretKey.poly
        let keySwitchingKey = try generateKeySwitchKey(context: context, currentKey: s2, targetKey: secretKey)
        return RelinearizationKey(keySwitchKey: keySwitchingKey)
    }

    @inlinable
    static func generateKeySwitchKey(context: Context<Bfv<T>>,
                                     currentKey: consuming PolyRq<T, Eval>,
                                     targetKey: borrowing SecretKey<Bfv<T>>) throws -> KeySwitchKey<Bfv<T>>
    {
        // `currentKey` holds `s^2` or `s(X^k)`; erase it on every exit path, including a
        // throw from the guard below, or from encryptZero or forwardNtt inside the loop.
        defer { currentKey.zeroize() }
        guard let keyModulus = context.coefficientModuli.last else {
            throw HeError.invalidEncryptionParameters(context.encryptionParameters)
        }
        let ciphertextContext = context.ciphertextContext
        let degree = context.degree
        var ciphers: [Ciphertext<Bfv<T>, Eval>] = []
        ciphers.reserveCapacity(ciphertextContext.moduli.count)
        for (rowIndex, modulus) in ciphertextContext.reduceModuli.enumerated() {
            let keySwitchKeyCoeff = try Bfv<T>.encryptZero(
                for: context,
                using: targetKey,
                with: context.keySwitchingContexts[targetKey.moduli.count - 2])
            var keySwitchKey = try keySwitchKeyCoeff.forwardNtt()

            let modulusProduct = MultiplyConstantModulus(
                multiplicand: modulus.reduce(keyModulus),
                modulus: modulus.modulus,
                variableTime: true)
            for columnIndex in 0..<degree {
                let prod = modulusProduct.multiplyMod(currentKey.data[rowIndex, columnIndex])
                keySwitchKey.polys[0].data[rowIndex, columnIndex] = keySwitchKey.polys[0].data[rowIndex, columnIndex]
                    .addMod(prod, modulus: modulus.modulus)
            }
            ciphers.append(keySwitchKey)
        }

        return KeySwitchKey(context: context, ciphers: ciphers)
    }

    /// Computes the key-switching update of a target polynomial.
    ///
    /// We use hybrid key-switching from Appendix B.2.3 of <https://eprint.iacr.org/2021/204.pdf>, with:
    /// * `alpha = 1`, i.e., a single key-switching modulus
    /// * The HPS trick from Appendix B.2.1.
    ///
    /// To switch the key of 2-polynomial ciphertext `[c0, c1]` from secret key `sA` to another secret key `sB`, we need
    /// to set `c0 := c0 + c1 * ksk.p0`, and `c1 := c1 * ksk.p1`, where `ksk.p0` is the 0'th polynomial in the
    /// key-switching key.
    /// This function computes `c1 * ksk.p0` and `c1 * ksk.p1`.
    /// - Parameters:
    ///   - context: Context for HE computation
    ///   - target: The polynomial to perform key-switching on. The paper calls this `D_{Q_i}(a)`.
    ///   - keySwitchingKey: keySwitchingKey. The paper calls this `P_{Q_i}(a)`
    /// - Returns: The key-switching update for a 2-polynomial ciphertext.
    /// - Throws: Error upon failure to compute key-switching update.
    /// - seealso: ``Bfv/generateEvaluationKey(context:config:using:)``.
    @inlinable
    static func computeKeySwitchingUpdate(
        context: Context<Bfv<T>>,
        target: PolyRq<Scalar, CanonicalCiphertextFormat>,
        keySwitchingKey: KeySwitchKey<Self>) throws -> [PolyRq<Scalar, CanonicalCiphertextFormat>]
    {
        let polys = try keySwitchingProduct(
            context: context,
            target: target.convertToCoeffFormat(),
            keySwitchingKey: keySwitchingKey)
        // Moved, so the inverse NTT transforms the polys in place.
        let ciphertextProd: EvalCiphertext = Ciphertext(context: context, polys: consume polys, correctionFactor: 1)
        var canonicalProd = try ciphertextProd.convertToCanonicalFormat()
        // Drop the special modulus
        try canonicalProd.modSwitchDown()
        return canonicalProd.polys
    }
}
