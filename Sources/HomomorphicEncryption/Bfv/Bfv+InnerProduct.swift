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
public import ModularArithmetic

// The BFV ciphertext-plaintext inner product, summed limb by limb.

/// Validates that a BFV ciphertext and plaintext can be multiplied:
/// - Equal contexts;
/// - Same moduli count.
@inlinable
func validateBfvPlaintextProduct<Scalar: ScalarType>(
    _ ciphertext: Ciphertext<Bfv<Scalar>, Eval>,
    _ plaintext: Plaintext<Bfv<Scalar>, Eval>) throws
{
    try Bfv<Scalar>.validateEquality(of: ciphertext.context, and: plaintext.context)
    guard ciphertext.moduli.count == plaintext.moduli.count else {
        throw HeError.incompatibleCiphertextAndPlaintext(ciphertext: ciphertext, plaintext: plaintext)
    }
}

/// Terms whose products `addLazyProducts(to:_:at:ciphertexts:terms:limb:)` sums per pass (to fit in registers).
///
/// The pass body in `addLazyProducts` is unrolled for exactly this many terms; a test pins the value.
@usableFromInline let lazyProductTermsPerPass = 4

/// Terms added per `addLazyProducts(to:_:at:ciphertexts:terms:limb:)` call.
@usableFromInline let lazyProductTermsPerGroup = 2 * lazyProductTermsPerPass

/// One ciphertext-plaintext product: the ciphertext's row and the plaintext's data.
@usableFromInline
struct BfvLazyProductTerm<Scalar: ScalarType & Sendable>: Sendable {
    @usableFromInline let row: Int
    @usableFromInline let rhs: [Scalar]

    @inlinable
    init(row: Int, rhs: [Scalar]) {
        self.row = row
        self.rhs = rhs
    }
}

/// Adds the products of `terms` to the lazy sums for one RNS modulus.
///
/// The sums are not reduced. The caller reduces them, for example with `reduceLazyProducts(_:modulus:in:)`, before
/// they can overflow.
///
/// - Parameters:
///   - accumulator0: Lazy sums for the products' poly 0.
///   - accumulator1: Lazy sums for the products' poly 1.
///   - sumBounds: The entries of the accumulators to add to. Has the same count as `limb`.
///   - ciphertexts: The ciphertexts that each term's `row` indexes into.
///   - terms: The ciphertext-plaintext products to add.
///   - limb: The positions in each poly's data, and in each plaintext's data, that belong to the RNS modulus. This is a
///     range of positions, `rnsIndex * degree..<(rnsIndex + 1) * degree`, not an RNS index.
@inlinable
// swiftlint:disable:next function_parameter_count attributes
func addLazyProducts<Scalar: ScalarType>(
    to accumulator0: inout [Scalar.DoubleWidth],
    _ accumulator1: inout [Scalar.DoubleWidth],
    at sumBounds: Range<Int>,
    ciphertexts: [Ciphertext<Bfv<Scalar>, Eval>],
    terms: ArraySlice<BfvLazyProductTerm<Scalar>>,
    limb: Range<Int>)
{
    var accumulatorSpan0 = accumulator0.mutableSpan
    var accumulatorSpan1 = accumulator1.mutableSpan
    var sums0 = accumulatorSpan0._mutatingExtracting(sumBounds)
    var sums1 = accumulatorSpan1._mutatingExtracting(sumBounds)
    // The operands cut to `limb` and the sums cut to `sumBounds` share one index.
    let indices = sums0.indices
    for group in terms.chunks(ofCount: lazyProductTermsPerPass) {
        guard group.count == lazyProductTermsPerPass else {
            for term in group {
                let (data0, data1) = (
                    ciphertexts[term.row].polys[0].data.data,
                    ciphertexts[term.row].polys[1].data.data)
                let lhs0 = data0.span.extracting(limb)
                let lhs1 = data1.span.extracting(limb)
                let rhs = term.rhs.span.extracting(limb)
                for index in indices {
                    let rhsValue = rhs[index]
                    sums0[index] &+= lhs0[index].multipliedDoubleWidth(by: rhsValue)
                    sums1[index] &+= lhs1[index].multipliedDoubleWidth(by: rhsValue)
                }
            }
            continue
        }
        let first = group.startIndex
        let (term0, term1, term2, term3) = (group[first], group[first + 1], group[first + 2], group[first + 3])
        let (poly0Data0, poly0Data1) = (
            ciphertexts[term0.row].polys[0].data.data,
            ciphertexts[term1.row].polys[0].data.data)
        let (poly0Data2, poly0Data3) = (
            ciphertexts[term2.row].polys[0].data.data,
            ciphertexts[term3.row].polys[0].data.data)
        let (poly1Data0, poly1Data1) = (
            ciphertexts[term0.row].polys[1].data.data,
            ciphertexts[term1.row].polys[1].data.data)
        let (poly1Data2, poly1Data3) = (
            ciphertexts[term2.row].polys[1].data.data,
            ciphertexts[term3.row].polys[1].data.data)
        let (poly0Term0, poly0Term1) = (poly0Data0.span.extracting(limb), poly0Data1.span.extracting(limb))
        let (poly0Term2, poly0Term3) = (poly0Data2.span.extracting(limb), poly0Data3.span.extracting(limb))
        let (poly1Term0, poly1Term1) = (poly1Data0.span.extracting(limb), poly1Data1.span.extracting(limb))
        let (poly1Term2, poly1Term3) = (poly1Data2.span.extracting(limb), poly1Data3.span.extracting(limb))
        let (plaintext0, plaintext1) = (term0.rhs.span.extracting(limb), term1.rhs.span.extracting(limb))
        let (plaintext2, plaintext3) = (term2.rhs.span.extracting(limb), term3.rhs.span.extracting(limb))
        for index in indices {
            let (rhs0, rhs1, rhs2, rhs3) = (plaintext0[index], plaintext1[index], plaintext2[index], plaintext3[index])
            sums0[index] &+= poly0Term0[index].multipliedDoubleWidth(by: rhs0)
                &+ poly0Term1[index].multipliedDoubleWidth(by: rhs1)
                &+ poly0Term2[index].multipliedDoubleWidth(by: rhs2)
                &+ poly0Term3[index].multipliedDoubleWidth(by: rhs3)
            sums1[index] &+= poly1Term0[index].multipliedDoubleWidth(by: rhs0)
                &+ poly1Term1[index].multipliedDoubleWidth(by: rhs1)
                &+ poly1Term2[index].multipliedDoubleWidth(by: rhs2)
                &+ poly1Term3[index].multipliedDoubleWidth(by: rhs3)
        }
    }
}

/// Reduces each lazy sum in `accumulator[bounds]` (all of it if `nil`) modulo `modulus` (in place).
@inlinable
func reduceLazyProducts<Scalar: ScalarType>(
    _ accumulator: inout [Scalar.DoubleWidth],
    modulus: Modulus<Scalar>,
    in bounds: Range<Int>? = nil)
{
    var accumulatorSpan = accumulator.mutableSpan
    var sums = accumulatorSpan._mutatingExtracting(bounds ?? accumulatorSpan.indices)
    for index in sums.indices {
        sums[index] = Scalar.DoubleWidth(modulus.reduce(sums[index]))
    }
}

/// Writes the lazy sums `accumulator[sums]`, reduced modulo `modulus`, to `output[start...]`, and zeroes them.
@inlinable
func reduceLazyProductsAndResetAccumulator<Scalar: ScalarType>(
    _ accumulator: inout [Scalar.DoubleWidth],
    at sums: Range<Int>,
    into output: inout [Scalar],
    at start: Int,
    modulus: Modulus<Scalar>)
{
    var accumulatorSpan = accumulator.mutableSpan
    var sumsSpan = accumulatorSpan._mutatingExtracting(sums)
    var outputSpan = output.mutableSpan
    // Cut the output to the accumulator's positions (one RNS modulus' limb), so both spans share one index.
    var limbSpan = outputSpan._mutatingExtracting(start..<(start + sumsSpan.count))
    for offset in sumsSpan.indices {
        limbSpan[offset] = modulus.reduce(sumsSpan[offset])
        sumsSpan[offset] = 0
    }
}

/// Whether every `ciphertexts[rows]` has two polys with the context and shape of `reference`'s.
@inlinable
func bfvCanSumLazyProducts<Scalar: ScalarType>(
    ciphertexts: [Ciphertext<Bfv<Scalar>, Eval>],
    rows: Range<Int>,
    reference: Ciphertext<Bfv<Scalar>, Eval>) -> Bool
{
    guard reference.polys.count == Bfv<Scalar>.freshCiphertextPolyCount else {
        return false
    }
    let (polyContext0, polyContext1) = (reference.polys[0].context, reference.polys[1].context)
    let (rowCount, columnCount) = (reference.polys[0].data.rowCount, reference.polys[0].data.columnCount)
    guard polyContext1 === polyContext0 || polyContext1 == polyContext0 else {
        return false
    }
    // Index the ciphertexts and compare contexts by identity first, to avoid retains.
    return rows.allSatisfy { row in
        ciphertexts[row].polys.count == Bfv<Scalar>.freshCiphertextPolyCount
            && (ciphertexts[row].context === reference.context || ciphertexts[row].context == reference.context)
            && (ciphertexts[row].polys[0].context === polyContext0 || ciphertexts[row].polys[0].context == polyContext0)
            && (ciphertexts[row].polys[1].context === polyContext1 || ciphertexts[row].polys[1].context == polyContext1)
            && ciphertexts[row].polys.indices.allSatisfy { polyIndex in
                ciphertexts[row].polys[polyIndex].data.rowCount == rowCount
                    && ciphertexts[row].polys[polyIndex].data.columnCount == columnCount
            }
    }
}

/// The terms pairing `rows` with the non-nil `plaintexts` in order, each plaintext validated against `reference`.
@inlinable
func bfvLazyProductTerms<Scalar: ScalarType>(
    rows: Range<Int>,
    plaintexts: some Collection<Plaintext<Bfv<Scalar>, Eval>?>,
    reference: Ciphertext<Bfv<Scalar>, Eval>) throws -> [BfvLazyProductTerm<Scalar>]
{
    let (rowCount, columnCount) = (reference.polys[0].data.rowCount, reference.polys[0].data.columnCount)
    // The context objects last validated: only a plaintext with new ones takes the full checks.
    var validatedContext = reference.context
    var validatedPolyContext = reference.polys[0].context
    var terms: [BfvLazyProductTerm<Scalar>] = []
    terms.reserveCapacity(rows.count)
    var plaintextIndex = plaintexts.startIndex
    for row in rows {
        defer { plaintexts.formIndex(after: &plaintextIndex) }
        guard let rhs = plaintexts[plaintextIndex]?.poly.data.data else {
            continue
        }
        // Read the plaintext's fields through the subscript, not a bound copy.
        let needsValidation = plaintexts[plaintextIndex]?.context !== validatedContext ||
            plaintexts[plaintextIndex]?.poly.context !== validatedPolyContext ||
            plaintexts[plaintextIndex]?.poly.data.rowCount != rowCount ||
            plaintexts[plaintextIndex]?.poly.data.columnCount != columnCount
        if needsValidation, let plaintext = plaintexts[plaintextIndex] {
            try validateBfvPlaintextProduct(reference, plaintext)
            // Thrown, not trapped: the plaintexts may come from a database processed apart from the query.
            for poly in reference.polys.prefix(Bfv<Scalar>.freshCiphertextPolyCount) {
                guard poly.context == plaintext.poly.context else {
                    throw HeError.polyContextMismatch(got: plaintext.poly.context, expected: poly.context)
                }
                let (plaintextRows, plaintextColumns) = (plaintext.poly.data.rowCount, plaintext.poly.data.columnCount)
                guard poly.data.rowCount == plaintextRows, poly.data.columnCount == plaintextColumns else {
                    throw HeError.incompatibleCiphertextAndPlaintext(
                        "Plaintext poly of \(plaintextRows) x \(plaintextColumns), " +
                            "expected \(poly.data.rowCount) x \(poly.data.columnCount)")
                }
            }
            validatedContext = plaintext.context
            validatedPolyContext = plaintext.poly.context
        }
        terms.append(BfvLazyProductTerm(row: row, rhs: rhs))
    }
    return terms
}

/// Sums `terms`' products limb by limb into one array per poly, laid out like the polys' data, reduced to `[0, q)`.
@inlinable
func bfvSumLazyProducts<Scalar: ScalarType>(
    _ terms: [BfvLazyProductTerm<Scalar>],
    ciphertexts: [Ciphertext<Bfv<Scalar>, Eval>],
    context: PolyContext<Scalar>) -> (sums0: [Scalar.DoubleWidth], sums1: [Scalar.DoubleWidth])
{
    let degree = context.degree
    var sums0 = [Scalar.DoubleWidth](repeating: 0, count: context.moduli.count * degree)
    var sums1 = sums0
    let maxProductCount = context.maxLazyProductAccumulationCount()
    let groupSize = Swift.min(lazyProductTermsPerGroup, maxProductCount)
    for (rnsIndex, modulus) in context.reduceModuli.enumerated() {
        let limb = rnsIndex * degree..<(rnsIndex + 1) * degree
        var pendingCount = 0
        for group in terms.chunks(ofCount: groupSize) {
            if pendingCount + group.count > maxProductCount {
                reduceLazyProducts(&sums0, modulus: modulus, in: limb)
                reduceLazyProducts(&sums1, modulus: modulus, in: limb)
                pendingCount = 0
            }
            pendingCount += group.count
            addLazyProducts(to: &sums0, &sums1, at: limb, ciphertexts: ciphertexts, terms: group, limb: limb)
        }
        reduceLazyProducts(&sums0, modulus: modulus, in: limb)
        reduceLazyProducts(&sums1, modulus: modulus, in: limb)
    }
    return (sums0, sums1)
}

/// Stores reduced sums laid out like the polys' data into a 2-poly ciphertext.
@inlinable
func bfvStoreReducedSums<Scalar: ScalarType>(
    _ sums: (sums0: [Scalar.DoubleWidth], sums1: [Scalar.DoubleWidth]),
    in result: inout Ciphertext<Bfv<Scalar>, Eval>)
{
    func store(_ polySums: [Scalar.DoubleWidth], inPoly polyIndex: Int) {
        let sumSpan = polySums.span
        var resultSpan = result.polys[polyIndex].data.data.mutableSpan
        for index in sumSpan.indices {
            resultSpan[index] = Scalar(truncatingIfNeeded: sumSpan[index])
        }
    }
    // One call per poly: looping over `[sums.sums0, sums.sums1]` would build that array, retaining both.
    store(sums.sums0, inPoly: 0)
    store(sums.sums1, inPoly: 1)
    // Every polynomial is overwritten, so the copied seed no longer applies.
    result.clearSeed()
}

// MARK: - Collection extensions for inner product

extension Collection {
    /// Computes an inner product between self and a collection of (optional) plaintexts in ``Eval`` format.
    ///
    /// The inner product encrypts `sum_{i, rhs[i] != nil} self[i] * rhs[i]`. `rhs[i]`
    /// may be `nil`, which denotes a zero plaintext.
    /// - Parameters:
    ///   - rhs: Plaintexts. Must not be empty and have `count` matching `self.count`.
    ///     `nil` plaintexts indicate zero plaintexts which can be ignored in the computation.
    /// - Returns: A ciphertext encrypting the inner product.
    /// - Throws: Error upon failure to compute inner product.
    /// - seealso: ``HeScheme/innerProductAsync(ciphertexts:plaintexts:)-8mpp1`` for an async version of this API.
    @inlinable
    func bfvInnerProduct<Scalar: ScalarType>(
        with rhs: some Collection<Plaintext<Bfv<Scalar>, Eval>?>) throws -> Element
        where Element == Ciphertext<Bfv<Scalar>, Eval>
    {
        guard let firstCiphertext = first else {
            preconditionFailure("Empty ciphertexts in inner product")
        }

        func lazyMultiply(
            _ ciphertext: Element,
            _ plaintext: Plaintext<Bfv<Scalar>, Eval>,
            to accumulator: inout [Array2d<Scalar.DoubleWidth>]) throws
        {
            // Computes accumulator += ciphertext * plaintext
            try validateBfvPlaintextProduct(ciphertext, plaintext)
            for (polyIndex, ciphertextPoly) in ciphertext.polys.enumerated() {
                PolyRq.addingLazyProduct(ciphertextPoly, plaintext.poly, to: &accumulator[polyIndex])
            }
        }

        precondition(rhs.count == count)
        precondition(allSatisfy { $0.polys.count == firstCiphertext.polys.count },
                     "All ciphertexts must have the same polynomial count")
        let poly = firstCiphertext.polys[0]
        let ciphertexts = Array(self)
        if bfvCanSumLazyProducts(ciphertexts: ciphertexts, rows: ciphertexts.indices, reference: firstCiphertext) {
            let terms = try bfvLazyProductTerms(rows: ciphertexts.indices, plaintexts: rhs, reference: firstCiphertext)
            var result = firstCiphertext
            var sums = bfvSumLazyProducts(terms, ciphertexts: ciphertexts, context: poly.context)
            // The sums hold products with plaintext data: erase them once stored.
            defer {
                sums.sums0.zeroize()
                sums.sums1.zeroize()
            }
            bfvStoreReducedSums(sums, in: &result)
            return result
        }
        let maxProductCount = poly.context.maxLazyProductAccumulationCount()
        var accumulator = Array(
            repeating: Array2d(data: Array(repeating: Scalar.DoubleWidth(0), count: poly.data.count),
                               rowCount: poly.moduli.count, columnCount: poly.degree),
            count: firstCiphertext.polys.count)
        // The accumulator holds products with plaintext data, also when `lazyMultiply` throws.
        defer { accumulator.zeroize() }
        var reduceCount = 0
        for (ciphertext, plaintext) in zip(self, rhs) {
            guard let plaintext else { continue }
            try lazyMultiply(ciphertext, plaintext, to: &accumulator)
            reduceCount += 1
            if reduceCount >= maxProductCount {
                reduceCount = 0
                Bfv<Scalar>.reduceInPlace(accumulator: &accumulator, polyContext: firstCiphertext.polyContext())
            }
        }
        var result = firstCiphertext
        Bfv<Scalar>.reduceToCiphertext(accumulator: accumulator, result: &result)
        return result
    }

    /// Computes `columnCount` column-fused inner products, the `c`-th with `rhs[c * count..<(c + 1) * count]`.
    ///
    /// Each column gains at most one row group's terms per group, so 1 pending count per limb bounds every column's
    /// lazy sums, and at the bound all columns' sums are reduced.
    @inlinable
    func bfvInnerProducts<Scalar: ScalarType>(
        with rhs: some Collection<Plaintext<Bfv<Scalar>, Eval>?>,
        columnCount: Int) throws -> [Element]
        where Element == Ciphertext<Bfv<Scalar>, Eval>
    {
        let ciphertexts = Array(self)
        let rowCount = ciphertexts.count
        // Also rejects empty ciphertexts, so `ciphertexts[0]` exists below.
        try validateInnerProductColumns(rowCount: rowCount, plaintextCount: rhs.count, columnCount: columnCount)
        let first = ciphertexts[0]
        let firstContext = first.polys[0].context
        guard ciphertexts.indices.allSatisfy({ row in
            ciphertexts[row].polys.count == first.polys.count
                && ciphertexts[row].polys.indices.allSatisfy { ciphertexts[row].polys[$0].context == firstContext }
        }) else {
            throw HeError.incompatibleCiphertexts("All ciphertexts must have the same polynomial count and context")
        }
        guard bfvCanSumLazyProducts(ciphertexts: ciphertexts, rows: ciphertexts.indices, reference: first) else {
            return try rhs.chunks(ofCount: rowCount).map { rhsChunk in
                try ciphertexts.bfvInnerProduct(with: rhsChunk)
            }
        }
        let terms = try rhs.chunks(ofCount: rowCount).map { rhsChunk in
            try bfvLazyProductTerms(
                rows: ciphertexts.indices,
                plaintexts: rhsChunk,
                reference: first)
        }

        let poly = first.polys[0]
        let degree = poly.degree
        let maxProductCount = poly.context.maxLazyProductAccumulationCount()
        let groupSize = Swift.min(lazyProductTermsPerGroup, maxProductCount)
        let maxTermCount = terms.map(\.count).max() ?? 0
        var accumulator0 = [Scalar.DoubleWidth](repeating: 0, count: columnCount * degree)
        var accumulator1 = [Scalar.DoubleWidth](repeating: 0, count: columnCount * degree)
        // The accumulators hold products with plaintext data.
        defer {
            accumulator0.zeroize()
            accumulator1.zeroize()
        }

        // The lazy sums hold products with plaintext data. Nothing below throws, and each column's final reduction of a
        // limb zeroes the sums it reads, so they are erased (a column without terms never accumulates).
        let polyCount = Bfv<Scalar>.freshCiphertextPolyCount
        var outputs = (0..<polyCount * columnCount).map { _ in [Scalar](repeating: 0, count: poly.data.count) }
        for (rnsIndex, modulus) in poly.polyContext().reduceModuli.enumerated() {
            let limb = rnsIndex * degree..<(rnsIndex + 1) * degree
            // One count bounds every column's sums. They start at zero: allocated so, then zeroed by the previous
            // limb's final reduction.
            var pendingCount = 0
            for groupRows in (0..<maxTermCount).chunks(ofCount: groupSize) {
                if pendingCount + groupRows.count > maxProductCount {
                    reduceLazyProducts(&accumulator0, modulus: modulus)
                    reduceLazyProducts(&accumulator1, modulus: modulus)
                    pendingCount = 0
                }
                pendingCount += groupRows.count
                for column in 0..<columnCount where groupRows.lowerBound < terms[column].count {
                    let sums = column * degree..<(column + 1) * degree
                    let group = terms[column][groupRows.clamped(to: terms[column].indices)]
                    addLazyProducts(
                        to: &accumulator0,
                        &accumulator1,
                        at: sums,
                        ciphertexts: ciphertexts,
                        terms: group,
                        limb: limb)
                }
            }
            for column in 0..<columnCount where !terms[column].isEmpty {
                let sums = column * degree..<(column + 1) * degree
                let output0 = polyCount * column
                let output1 = output0 + 1
                reduceLazyProductsAndResetAccumulator(
                    &accumulator0,
                    at: sums,
                    into: &outputs[output0],
                    at: limb.lowerBound,
                    modulus: modulus)
                reduceLazyProductsAndResetAccumulator(
                    &accumulator1,
                    at: sums,
                    into: &outputs[output1],
                    at: limb.lowerBound,
                    modulus: modulus)
            }
        }
        return (0..<columnCount).map { column in
            var result = first
            result.polys = (0..<polyCount).map { polyIndex in
                let output = polyCount * column + polyIndex
                return PolyRq(
                    context: first.polys[polyIndex].context,
                    data: Array2d(
                        data: outputs[output],
                        rowCount: poly.moduli.count,
                        columnCount: degree))
            }
            result.clearSeed()
            return result
        }
    }
}

/// Checks the shape of a column-wise inner product: `columnCount` columns, each of `rowCount` plaintexts.
@inlinable
func validateInnerProductColumns(rowCount: Int, plaintextCount: Int, columnCount: Int) throws {
    guard rowCount > 0 else {
        throw HeError.invalidCiphertext("Empty ciphertexts in inner product")
    }
    guard columnCount > 0 else {
        throw HeError.incompatibleCiphertextAndPlaintext("Column count \(columnCount), expected positive")
    }
    // Checked: a huge `columnCount` must not trap on the product.
    let (expectedCount, overflow) = rowCount.multipliedReportingOverflow(by: columnCount)
    guard !overflow, plaintextCount == expectedCount else {
        throw HeError.incompatibleCiphertextAndPlaintext(
            "\(plaintextCount) plaintexts, expected \(columnCount) x \(rowCount)")
    }
}
