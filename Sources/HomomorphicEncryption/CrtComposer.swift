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

/// Performs Chinese remainder theorem (CRT) composition of coefficients.
@usableFromInline
package struct CrtComposer<T: ScalarType>: Sendable {
    /// Context for the CRT moduli `q_i`.
    @usableFromInline let polyContext: PolyContext<T>

    /// i'th entry stores `(q_i / q) % q_i`.
    @usableFromInline let inversePuncturedProducts: [MultiplyConstantModulus<T>]

    /// Creates a new ``CrtComposer``.
    /// - Parameter polyContext: Context for the CRT moduli.
    /// - Throws: Error upon failure to create a new ``CrtComposer``.
    @inlinable
    package init(polyContext: PolyContext<T>) throws {
        self.polyContext = polyContext
        self.inversePuncturedProducts = try polyContext.reduceModuli.map { qi in
            var puncturedProduct = T(1)
            for qj in polyContext.moduli where qj != qi.modulus {
                let prod = puncturedProduct.multipliedFullWidth(by: qj)
                puncturedProduct = qi.reduce(T.DoubleWidth(prod))
            }
            let inversePuncturedProduct = try puncturedProduct.inverseMod(
                modulus: qi.modulus,
                variableTime: true)
            return MultiplyConstantModulus(
                multiplicand: inversePuncturedProduct,
                modulus: qi.modulus,
                variableTime: true)
        }
    }

    /// Returns the minimum bit width of an unsigned integer type able to hold every intermediate value during a
    /// `crtCompose` call.
    ///
    /// Composition accumulates with `addMod`, whose intermediate sum reaches `2 * q - 2`, for `q` the product of
    /// ``polyContext``'s moduli. So the composed value type `V` must satisfy `q < V.max / 2`, which holds exactly when
    /// `V.bitWidth` is at least the returned bit width.
    /// - Returns: The minimum bit width.
    @inlinable
    package func composeMinIntermediateBitWidth() -> Int {
        // The bound is derived from the context's exact `q`, rather than from a `Double` product, which rounds to the
        // significand's width and saturates to infinity for wide products. A `q` too large for `Width32` exceeds every
        // supported composed value type.
        guard let q = polyContext.modulus else {
            preconditionFailure("modulus too large")
        }
        // `V` must satisfy `q < V.max / 2`, i.e. `q < 2^(V.bitWidth - 1) - 1`. So `q.significantBitCount + 1` bits
        // suffice, unless `q` is all ones, i.e. `q == 2^q.significantBitCount - 1`, which needs one more bit.
        let qBits = q.significantBitCount
        let qIsAllOnes = q.nonzeroBitCount == qBits
        return qBits + (qIsAllOnes ? 2 : 1)
    }

    /// Performs Chinese remainder theorem (CRT) composition on a list of
    /// coefficients.
    ///
    /// The composition yields a polynomial with coefficients in `[0, q - 1]`.
    /// - Parameter data:Data to compose. Each column must contain a
    /// coefficient's residues mod each modulus.
    /// - Returns: The composed coefficients. `V` must have at least
    /// `composeMinIntermediateBitWidth()` bits.
    /// - Throws: `HeError` upon failure to compose the polynomial.
    /// - Warning: `V`'s operations must be constant time to prevent leaking
    /// `poly` through timing.
    @inlinable
    package func compose<V: FixedWidthInteger & UnsignedInteger>(data: Array2d<T>) throws -> [V] {
        precondition(data.rowCount == polyContext.moduli.count)
        // Traps if `q` does not fit in `V`.
        let q: V = polyContext.moduli.product()
        // The `addMod` below sums two values in `[0, q)`, so `V` must hold `2 * q - 2` and satisfy the bound in
        // `subtractIfExceeds`, whose difference mask is otherwise wrong. `addMod` only asserts this, so the check is
        // load-bearing in release builds. It uses exact integer arithmetic, since `Double` arithmetic rounds, and
        // saturates to infinity for wide `V`, making the check vacuous.
        precondition(q < V.max / 2, "CRT modulus too large for composed value type")
        let puncturedProducts = polyContext.moduli.map { qi in q / V(qi) }

        var products: [V] = Array(repeating: 0, count: data.columnCount)
        for row in 0..<data.rowCount {
            let puncturedProduct = puncturedProducts[row]
            let inversePuncturedProduct = inversePuncturedProducts[row]
            for column in 0..<data.columnCount {
                let tmp = V(inversePuncturedProduct.multiplyMod(data[
                    row,
                    column
                ]))
                let addend = tmp &* puncturedProduct
                products[column] = products[column].addMod(addend, modulus: q)
            }
        }
        return products
    }

    /// Performs Chinese remainder theorem (CRT) composition on a polynomial's
    /// coefficients.
    ///
    /// The composition yields a polynomial with coefficients in `[0, q)`.
    /// - Parameter poly: Polynomial whose coefficients to compose. Must have the
    /// same context as ``polyContext``.
    /// - Returns: The composed coefficients. `V` must have at least
    /// `composeMinIntermediateBitWidth()` bits.
    /// - Throws: `HeError` upon failure to compose the polynomial.
    /// - Warning: `V`'s operations must be constant time to prevent leaking
    /// `poly` through timing.
    @inlinable
    package func compose<V: FixedWidthInteger & UnsignedInteger>(poly: PolyRq<T, Coeff>) throws -> [V] {
        try compose(data: poly.data)
    }
}
