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

/// Stores pre-computed data for efficient modular operations.
/// - Warning: The operations may leak the modulus through timing or other side channels. So this struct should only be
/// used for public moduli.
public struct Modulus<T: CoreScalarType>: Equatable, Sendable {
    /// The maximum valid modulus value.
    public static var max: T {
        ReduceModulus.max
    }

    /// Single-word modular reduction.
    @usableFromInline let singleWordModulus: ReduceModulus<T>
    /// Double-word modular reduction.
    @usableFromInline let doubleWordModulus: ReduceModulus<T>
    /// Modular multiplication reduction.
    @usableFromInline let reduceProductModulus: ReduceModulus<T>
    /// `ceil(2^k / modulus) - 2^(2 * T.bitWidth)` for
    /// `k = 2 * T.bitWidth + ceil(log2(modulus)`.
    public let divisionModulus: DivisionModulus<T>
    /// The modulus, `p`.
    public let modulus: T

    @inlinable
    public init(
        modulus: T,
        singleWordModulus: ReduceModulus<T>,
        doubleWordModulus: ReduceModulus<T>,
        reduceProductModulus: ReduceModulus<T>,
        divisionModulus: DivisionModulus<T>)
    {
        self.modulus = modulus
        self.singleWordModulus = singleWordModulus
        self.doubleWordModulus = doubleWordModulus
        self.reduceProductModulus = reduceProductModulus
        self.divisionModulus = divisionModulus
    }

    /// Performs modular reduction with modulus `p`.
    /// - Parameter x: Value to reduce.
    /// - Returns: `x mod p` in `[0, p).`
    @inlinable
    public func reduce(_ x: T) -> T {
        singleWordModulus.reduce(x)
    }

    /// Performs modular reduction with modulus `p`, leaving the result lazily reduced.
    /// - Parameter x: Value to reduce.
    /// - Returns: A value congruent to `x` modulo `p`, in `[0, 2 * p)`.
    @inlinable
    package func reduceLazy(_ x: T) -> T {
        singleWordModulus.reduceLazy(x)
    }

    /// Performs modular reduction with modulus `p`.
    /// - Parameter x: Value to reduce.
    /// - Returns: `x mod p` in `[0, p).`
    @inlinable
    public func reduce(_ x: T.SignedScalar) -> T {
        singleWordModulus.reduce(x)
    }

    /// Performs modular reduction with modulus `p`.
    /// - Parameter x: Value to reduce.
    /// - Returns: `x mod p` in `[0, p).`
    @inlinable
    public func reduce(_ x: T.DoubleWidth) -> T {
        doubleWordModulus.reduce(x)
    }

    /// Performs modular reduction of a product with modulus `p`.
    /// - Parameter x: Must be in `[0, p^2)`.
    /// - Returns: `x mod p` in `[0, p).`
    @inlinable
    public func reduceProduct(_ x: T.DoubleWidth) -> T {
        reduceProductModulus.reduceProduct(x)
    }

    /// Performs modular multiplication with modulus `p`.
    /// - Parameters:
    ///   - x: Must be `< p`.
    ///   - y: Must be `< p`.
    /// - Returns: `x * y mod p`.
    @inlinable
    public func multiplyMod(_ x: T, _ y: T) -> T {
        assert(x < modulus)
        assert(y < modulus)
        let product = x.multipliedFullWidth(by: y)
        return reduceProduct(T.DoubleWidth(product))
    }

    /// Computes a division by the modulus and flooring.
    /// - Parameter dividend: Number to divide.
    /// - Returns: `dividend / modulus`, rounded down to the next integer.
    @inlinable
    public func dividingFloor(dividend: T.DoubleWidth) -> T.DoubleWidth {
        divisionModulus.dividingFloor(dividend: dividend)
    }

    /// Computes a division by the modulus and flooring.
    /// - Parameter dividend: Number to divide.
    /// - Returns: `dividend / modulus`, rounded down to the next integer.
    @inlinable
    public func dividingFloor(dividend: T) -> T {
        divisionModulus.dividingFloor(dividend: dividend)
    }
}

/// Precomputation for constant-time division by a modulus.
public struct DivisionModulus<T: CoreScalarType>: Equatable, Sendable {
    // See <https://en.wikipedia.org/wiki/Division_algorithm#Division_by_a_constant>

    public let modulus: T

    /// `ceil(2^k / modulus) - 2^(T.bitWidth)` for
    /// `k = T.bitWidth + ceil(log2(modulus)`.
    public let singleFactor: T

    /// Low word of ``doubleFactor``.
    /// `doubleFactor` is stored as two scalar words rather than a single `T.DoubleWidth`, and reconstructed from them
    /// with a shift and an or. See ``ReduceModulus/factorLow``.
    @usableFromInline let doubleFactorLow: T
    /// High word of ``doubleFactor``.
    @usableFromInline let doubleFactorHigh: T

    /// `ceil(2^k / modulus) - 2^(2 * T.bitWidth)` for
    /// `k = 2 * T.bitWidth + ceil(log2(modulus)`.
    @inlinable public var doubleFactor: T.DoubleWidth {
        T.DoubleWidth((high: doubleFactorHigh, low: doubleFactorLow.magnitude))
    }

    /// Initializes a ``DivisionModulus``.
    @inlinable
    public init(modulus: T, singleFactor: T, doubleFactor: T.DoubleWidth) {
        self.modulus = modulus
        self.singleFactor = singleFactor
        self.doubleFactorHigh = doubleFactor.high
        self.doubleFactorLow = doubleFactor.low
    }

    /// Computes a division by the modulus and flooring.
    /// - Parameter dividend: Number to divide.
    /// - Returns: `dividend / modulus`, rounded down to the next integer.
    @inlinable
    public func dividingFloor(dividend: T.DoubleWidth) -> T.DoubleWidth {
        // For `T.BitWidth = 64`, we have pre-computed
        // `factor = ceil(2^k / p) - 2^128`, for `k = 128 + ceil(log2(p))`.
        // Now, we compute
        // `floor(x / p) = (((x - b) >> 1) + b) >> (ceil(log2(p)) - 1)`
        // where `b = (x * factor) >> 128`
        let b = doubleFactor.multipliedFullWidth(by: dividend).high
        let numerator = ((dividend &- b) &>> 1) &+ b
        let shift = modulus.ceilLog2 &- 1
        return numerator.shiftRight(by: shift)
    }

    /// Computes a division by the modulus and flooring.
    /// - Parameter dividend: Number to divide.
    /// - Returns: `dividend / modulus`, rounded down to the next integer.
    @inlinable
    func dividingFloor(dividend: T) -> T {
        // For `T.BitWidth = 64`, we have pre-computed
        // `factor = ceil(2^k / p) - 2^64`, for `k = 64 + ceil(log2(p))`.
        // Now, we compute
        // `floor(x / p) = (((x - b) >> 1) + b) >> (ceil(log2(p)) - 1)`
        // where `b = (x * factor) >> 64`
        let b = singleFactor.multipliedFullWidth(by: dividend).high
        let numerator = ((dividend &- b) &>> 1) &+ b
        let shift = modulus.ceilLog2 &- 1
        return numerator &>> shift
    }
}

/// Pre-computed factor for fast modular reduction.
public struct ReduceModulus<T: CoreScalarType>: Equatable, Sendable {
    public enum InputBound {
        case SingleWord
        case DoubleWord
        case ModulusSquared
    }

    /// The maximum valid modulus value.
    @usableFromInline static var max: T {
        // Constrained by `reduceProduct` and `reduce(_ x: T.SignedScalar)`
        (T(1) << (T.bitWidth - 2)) - 1
    }

    /// Power used in computed Barrett factor.
    @usableFromInline let shift: Int
    /// Low word of the Barrett factor.
    /// The Barrett factor is stored as two scalar words rather than a single `T.DoubleWidth`, and reconstructed from
    /// them with a register shift and or, so storing it this way costs nothing.
    @usableFromInline let factorLow: T
    /// High word of the Barrett factor. See ``factorLow``.
    @usableFromInline let factorHigh: T
    /// Barrett factor.
    @inlinable public var factor: T.DoubleWidth {
        T.DoubleWidth((high: factorHigh, low: factorLow.magnitude))
    }

    /// The modulus, `p`.
    public let modulus: T
    /// `modulus.previousPowerOfTwo`.
    @usableFromInline let modulusPreviousPowerOfTwo: T
    /// `round(2^{log2(p) - 1) * 2^{T.bitWidth} / p)`.
    @usableFromInline let signedFactor: T.SignedScalar

    /// Performs pre-computation for fast modular reduction.
    /// - Parameters:
    ///   - modulus: modulus for modular operations; leaked through timing.
    ///   - bound: Upper bound on modular reduction inputs.
    ///   - variableTime: Must be `true`, indicating `modulus` is leaked through timing.
    /// - Warning: Leaks `modulus` through timing.`
    @inlinable
    public init(modulus: T, bound: InputBound, variableTime: Bool) {
        precondition(variableTime)
        precondition(modulus <= Self.max)
        self.modulus = modulus
        self.modulusPreviousPowerOfTwo = modulus.previousPowerOfTwo
        let factor: T.DoubleWidth
        switch bound {
        case .SingleWord:
            self.shift = T.bitWidth
            // floor(2^T.bitwidth / p)
            factor = T.DoubleWidth((high: 1, low: 0)) / T.DoubleWidth(modulus)
            if modulus.isPowerOfTwo {
                // This should actually be `T.SignedScalar.max + 1`, but this works too.
                // See `reduce(_ x: T.SignedScalar)` for more information.
                self.signedFactor = T.SignedScalar.max
            } else {
                // We compute `round(2^{log2(p) - 1} * 2^{T.bitWidth} / p)` by noting
                // `2^{log2(p)} = q.previousPowerOfTwo`, and `round(x/p) = floor(x + floor(p/2) / p)`.
                let numerator = T.DoubleWidth(
                    (high: modulus.previousPowerOfTwo >> 1, low: T.Magnitude(modulus) >> 1))
                // Guaranteed to fit into single word, since `2^{log2(p) - 1) / p < 1/2` for `p` not a power of 2,
                // which implies `signedFactor < 2^{T.bitWidth} / 2`
                self.signedFactor = T.SignedScalar((numerator / T.DoubleWidth(modulus)).low)
            }

        case .DoubleWord:
            self.shift = 2 * T.bitWidth
            factor =
                if modulus.isPowerOfTwo {
                    T.DoubleWidth(1) << (shift - modulus.log2)
                } else {
                    // floor(2^{2 * t} / p) == floor((2^{2 * t} - 1) / p) for p not a power of two
                    T.DoubleWidth.max / T.DoubleWidth(modulus)
                }
            self.signedFactor = 0 // Unused

        case .ModulusSquared:
            let reduceModulusAlpha = T.bitWidth - 1
            self.shift = modulus.significantBitCount + reduceModulusAlpha
            // We want `floor(2^shift / p)`, which is `2^{T.bitWidth}` for `p` a power of two, and hence would not fit
            // into a single word. Using `floor((2^shift - 1) / p)` instead yields `2^{T.bitWidth} - 1` in that case,
            // and is unchanged for `p` not a power of two. See `reduceProduct` for why the off-by-one is harmless.
            let numerator = (T.DoubleWidth(1) << shift) &- 1
            factor = numerator / T.DoubleWidth(modulus)
            assert(factor.high == 0)
            self.signedFactor = 0 // Unused
        }
        self.factorHigh = factor.high
        self.factorLow = factor.low
    }

    /// Returns `x mod p` using T.bitWidth-bit Barrett reduction.
    /// Proof of correctness:
    ///   Let `t = T.bitWidth`
    ///   * Let `b = floor(2^t / p)`.
    ///   * Let `q = floor(x * b / 2^t)`.
    ///   * We want to show `0 <= x - q * p < 2p`
    ///   * First, by definition of `b`, `0 <= 2^t / p - b < 1`. (1)
    ///   * Second, by definition of `q`, `0 <= x * b / 2^t - q < 1`. (2)
    ///   * Multiplying (1) by `x * p / 2^t` yields
    ///    `0 <= x - x * b * p / 2^t < x * p / 2^t`. (3)
    ///   * Multiplying (2) by `p` yields `0 <= x * p * b / 2^t - q * p < p` (4).
    ///   * Adding (3) and (4) yields `0 <= x - q * p < x * p / 2^t + p < 2 * p`.
    /// Note, the bound on `p < 2^t / 2` comes from `2 * p < 2^t`.
    @inlinable
    public func reduce(_ x: T) -> T {
        reduceLazy(x).subtractIfExceeds(modulus)
    }

    /// Returns a value congruent to `x` modulo `p`, in `[0, 2p)`: ``reduce(_:)`` without its final conditional
    /// subtraction.
    @inlinable
    package func reduceLazy(_ x: T) -> T {
        assert(shift == T.bitWidth)
        let qHat = x.multiplyHigh(factorLow)
        return x &- qHat &* modulus
    }

    /// Returns `x mod p` in `[0, p)` for signed integer `x`.
    ///
    /// Requires the modulus `p` to satisfy `p < 2^{T.bitWidth - 2}`.
    /// See Algorithm 5 from <https://eprint.iacr.org/2018/039.pdf>.
    /// The proof of Lemma 4 still goes through for odd moduli `q < 2^{T.bitWidth - 2}`, by using the bound
    /// `floor(2^k \beta / q) >= 2^k \beta / q - 1`, rather than
    /// `floor(2^k \beta / q) >= 2^k \beta / q - 1/2`.
    /// For a `q` a power of two, the `signedFactor` is off by one (`2^{T.bitWidth} - 1` instead of `2^{T.bitWidth}`),
    /// so we provide a quick proof of correctness in this case.
    /// Using notation from the proof of Lemma 4 of <https://eprint.iacr.org/2018/039.pdf>, and assuming `a >= 0`,
    /// we have `2^k = q / 2`, so `v = floor(2^k β / q) = β / 2`. Since we are using `v - 1` instead of `v`, we have
    /// `r = a - q * floor(a * (v - 1) / (2^k β))`. Using `floor(x) >= x - 1`, we have
    ///  `<= a - q * (a * (v - 1) / (2^k β)) + q`. Using  `v = β / 2` and `2^k = q / 2`, we have
    ///   `= a - q * (a β / 2 - a) / (β q / 2) + q`
    ///   `= a - a + q a / (β q / 2) + q`
    ///   `= a / (β / 2) + q`
    ///   `< 1 + q` for `a < β / 2`.
    /// Since we use `v - 1` instead of `v`, the result can only be larger than as Algorithm 5 is written.
    /// Hence, the lower bound `r > -1` from the proof of Lemma 4 still holds.
    /// Since `r < q + 1`, `r > -1`, and `r` is integral, we have `r in [0, q]`.
    /// The final `subtractIfExceeds` ensures `r in [0, q - 1]`.
    ///
    /// The proof follows analagously for `a < 0`.
    ///
    /// - Parameter x: Value to reduce.
    /// - Returns: `x mod p` in `[0, p)`.
    @inlinable
    public func reduce(_ x: T.SignedScalar) -> T {
        assert(shift == T.bitWidth)
        var t = x.multiplyHigh(signedFactor) >> (modulus.log2 - 1)
        t = t &* T.SignedScalar(modulus)
        return T(x &- t).subtractIfExceeds(modulus)
    }

    /// Returns `x mod p`.
    ///
    /// Requires modulus `p < 2^{T.bitWidth - 1}`.
    /// Useful when `x >= p^2`, otherwise use ``ReduceModulus/reduceProduct(_:)``.
    /// Proof of correctness:
    ///   Let `t = T.bitWidth`
    ///     Let `b = floor(2^{2 * t} / p)`
    ///     Let `q = floor(x * b / 2^{2 * t}})`
    ///     We want to show `0 <= x - q * p < 2p`.
    ///     First, by definition of `b`, `0 <= 2^{2 * t} / p - b < 1`      (1)
    ///     Second, by definition of `q`, `0 <= x * b / 2^{2 * t} - q < 1` (2)
    ///     Multiplying (1) by `x * p / 2^{2 * t}` yields
    ///     `0 <= x - x * b * p / 2^{2 * t}} < x * p / 2^{2 * t}`        (3)
    ///     Multiplying (2) by `p` yields
    ///     `0 <= x * p * b / 2^{2 * t}} - q * p < p`                    (4)
    ///     Adding (3) and (4) yields
    ///     `0 <= x - q * p < x * p / 2^{2 * t} + p < 2 * p`.
    ///
    /// Note, the bound on `p < 2^{t - 1}` comes from `2 * p < 2^t`
    @inlinable
    public func reduce(_ x: T.DoubleWidth) -> T {
        assert(shift == x.bitWidth)
        let qHat = x.multipliedFullWidth(by: factor)
        let qP = qHat.high &* T.DoubleWidth(modulus)
        let z = x &- qP
        return z.low.subtractIfExceeds(modulus)
    }

    /// Performs modular reduction of a product with modulus `p`.
    /// - Parameter x: Must be in `[0, p^2)`.
    /// - Returns: `x mod p` for `p`.
    ///
    /// Details:
    /// - "Dhem, J. F. "Modified version of the Barrett algorithm." Technical report, Technical report (1994).
    /// - See also Algorithm 2 from
    ///   "Knezevic, Miroslav, Frederik Vercauteren, and Ingrid Verbauwhede.
    ///   "Speeding up Barrett and Montgomery modular multiplications."
    ///   IEEE Transactions on Compute 2 (2009).
    ///   Available at
    /// https://web.archive.org/web/20170830020846/http://homes.esat.kuleuven.be/~fvercaut/papers/bar_mont.pdf
    ///
    ///                  /         / |   x    |  \          / | 2^(n+alpha) | \ \
    ///                  |   floor | |--------|  |  * floor | |-------------| | |
    ///                  |         \ |2^n+beta| /           \ |      p      | / |
    /// x mod p = floor  |------------------------------------------------------|
    ///                  \            2^{alpha - beta}                         /
    /// where `x = (x_{n + gamma - 1, ...., x_0)_2``, and modulus `p = (p_{n - 1}, ..., p_0)_2`, `p_{n-1} != 0`, and
    /// `gamma <= n`.
    ///
    /// We use `beta = -2` and `alpha = T.bitWidth - 1`, which requires just a single conditional subtraction for all
    /// `p <= ReduceModulus/max`. Concretely, let `t = T.bitWidth`, and write
    /// * `factor = 2^{n + alpha} / p - e_1` for `0 <= e_1 <= 1`, where `e_1 <= 1`, rather than `e_1 < 1`, accounts for
    ///   the off-by-one factor for `p` a power of two.
    /// * `xShift = floor(x / 2^{n - 2}) = (x - r) / 2^{n - 2}` for `0 <= r <= 2^{n - 2} - 1`.
    /// * `qHat = floor(xShift * factor / 2^{alpha - beta}) = xShift * factor / 2^{t + 1} - e_2` for `0 <= e_2 < 1`.
    ///
    /// Substituting the first two into the third yields
    /// `qHat = (x - r) / p - xShift * e_1 / 2^{t + 1} - e_2`, so
    /// `x / p - qHat = r / p + xShift * e_1 / 2^{t + 1} + e_2`, where
    /// * `r / p <= (2^{n - 2} - 1) / 2^{n - 1} < 1 / 2`, using `p >= 2^{n - 1}`.
    /// * `xShift * e_1 / 2^{t + 1} < 2^{n + 2} / 2^{t + 1} <= 1 / 2`, using `x < p^2 < 2^{2 * n}` and `n <= t - 2`.
    /// * `e_2 < 1`.
    ///
    /// Hence `0 <= x / p - qHat < 2`, i.e. `0 <= x - qHat * p < 2 * p`, so a single conditional subtraction suffices.
    /// Note, `n <= t - 2` follows from `p <= ReduceModulus/max`, and also ensures `xShift < 2^t` fits into a single
    /// word.
    @inlinable
    public func reduceProduct(_ x: T.DoubleWidth) -> T {
        assert(x < T.DoubleWidth(modulus.multipliedFullWidth(by: modulus)))
        let n = modulus.significantBitCount
        let reduceModulusBeta = -2
        let nPlusBeta = n &+ reduceModulusBeta
        let xShift = x.shiftRight(by: nPlusBeta)
        assert(xShift <= T.max)
        assert(xShift.high == 0)
        // Divide by `2^{alpha - beta} = 2^{T.bitWidth + 1}`.
        let qHat = xShift.low.multipliedFullWidth(by: factorLow).high &>> 1
        let z = x.low &- qHat &* modulus
        return z.subtractIfExceeds(modulus)
    }

    /// Performs modular multiplication with modulus `p`.
    /// - Parameters:
    ///   - x: Must be `< p`.
    ///   - y: Must be `< p`.
    /// - Returns: `x * y mod p`.
    @inlinable
    public func multiplyMod(_ x: T, _ y: T) -> T {
        assert(x < modulus)
        assert(y < modulus)
        let product = x.multipliedFullWidth(by: y)
        return reduceProduct(T.DoubleWidth(product))
    }
}

/// A modulus for multiplication with a constant.
public struct MultiplyConstantModulus<T: CoreScalarType>: Equatable, Sendable {
    public let multiplicand: T
    public let modulus: T
    public let factor: T
    // Barrett factor.

    @inlinable
    public init(multiplicand: T, modulus: T, factor: T) {
        self.multiplicand = multiplicand
        self.modulus = modulus
        self.factor = factor
    }

    @inlinable
    public init(multiplicand: T, divisionModulus: DivisionModulus<T>) {
        // multiplicand << T.bitWidth
        let dividend = T.DoubleWidth((high: multiplicand, low: 0))
        self.init(
            multiplicand: multiplicand,
            modulus: divisionModulus.modulus,
            factor: divisionModulus.dividingFloor(dividend: dividend).low)
    }

    /// Performs modular multiplication by ``multiplicand``, leaving the result lazily reduced.
    ///
    /// - Parameter rhs: Any value. This does not require `rhs < modulus`.
    /// - Returns: A value congruent to `rhs * multiplicand` modulo ``modulus``, in `[0, 2 * modulus)`
    /// rather than fully reduced.
    @inlinable
    public func multiplyModLazy(_ rhs: T) -> T {
        let q = rhs.multiplyHigh(factor)
        let prod = rhs &* multiplicand
        let qModulus = q &* modulus
        // We know prod - q * modulus < 2 * modulus.
        // Since modulus < 2^63, it suffices to compute only the low 64 bits of the result
        let result = prod &- qModulus
        assert(result < (modulus << 1))
        return result
    }

    @inlinable
    public func multiplyMod(_ rhs: T) -> T {
        multiplyModLazy(rhs).subtractIfExceeds(modulus)
    }
}

/// A modulus for multiplication by an array of constants.
public struct MultiplyConstantArrayModulus<T: CoreScalarType>: Equatable, Sendable {
    /// Array of numbers to be used as multiplicands.
    public let multiplicands: [T]
    /// Array of Barrett factors.
    public let factors: [T]
    /// Associated modulus.
    public let modulus: T

    @inlinable
    public init(multiplicands: [T], factors: [T], modulus: T) {
        self.multiplicands = multiplicands
        self.factors = factors
        self.modulus = modulus
    }

    @inlinable
    public subscript(index: Int) -> MultiplyConstantModulus<T> {
        let factorSpan = factors.span
        let multiplicandsSpan = multiplicands.span
        return MultiplyConstantModulus(
            multiplicand: multiplicandsSpan[index],
            modulus: modulus,
            factor: factorSpan[index])
    }
}
