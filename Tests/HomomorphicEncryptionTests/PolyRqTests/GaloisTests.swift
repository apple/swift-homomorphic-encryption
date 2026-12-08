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

import _TestUtilities
@testable import HomomorphicEncryption
import Testing

@Suite
struct GaloisTests {
    private func getTestPolyWithElement3Degree4Moduli1<T>() throws -> (PolyRq<T, Coeff>, PolyRq<T, Coeff>) {
        let degree = 4
        let moduli: [T] = [17]
        let plaintextPolyContext = try PolyContext(degree: degree, moduli: moduli)
        let data: Array2d<T> = Array2d(data: [0, 1, 2, 3], rowCount: 1, columnCount: 4)
        let expectedAata: Array2d<T> = Array2d(data: [0, 3, 15, 1], rowCount: 1, columnCount: 4)
        let poly = PolyRq<T, Coeff>(context: plaintextPolyContext, data: data)
        let expectedPoly = PolyRq<T, Coeff>(context: plaintextPolyContext, data: expectedAata)
        return (poly, expectedPoly)
    }

    private func getTestPolyWithElement3Degree8Moduli1<T>() throws -> (PolyRq<T, Coeff>, PolyRq<T, Coeff>) {
        let degree = 8
        let moduli: [T] = [17]
        let plaintextPolyContext = try PolyContext(degree: degree, moduli: moduli)
        let data: Array2d<T> = Array2d(data: [0, 1, 2, 3, 4, 5, 6, 7], rowCount: 1, columnCount: 8)
        let expectedAata: Array2d<T> = Array2d(data: [0, 14, 6, 1, 13, 7, 2, 12], rowCount: 1, columnCount: 8)
        let poly = PolyRq<T, Coeff>(context: plaintextPolyContext, data: data)
        let expectedPoly = PolyRq<T, Coeff>(context: plaintextPolyContext, data: expectedAata)
        return (poly, expectedPoly)
    }

    private func getTestPolyWithElement3Degree8Moduli2<T>() throws -> (PolyRq<T, Coeff>, PolyRq<T, Coeff>) {
        let degree = 8
        let moduli: [T] = [17, 97]
        let plaintextPolyContext = try PolyContext(degree: degree, moduli: moduli)
        let data: Array2d<T> = Array2d(
            data: [0, 1, 2, 3, 4, 5, 6, 7, 7, 6, 5, 4, 3, 2, 1, 0],
            rowCount: 2,
            columnCount: 8)
        let expectedAata: Array2d<T> = Array2d(
            data: [0, 14, 6, 1, 13, 7, 2, 12, 7, 93, 1, 6, 94, 0, 5, 95],
            rowCount: 2,
            columnCount: 8)
        let poly = PolyRq<T, Coeff>(context: plaintextPolyContext, data: data)
        let expectedPoly = PolyRq<T, Coeff>(context: plaintextPolyContext, data: expectedAata)
        return (poly, expectedPoly)
    }

    private func applyGaloisTestHelper<T>(_: T.Type, getFunc: () throws -> (
        PolyRq<T, Coeff>,
        PolyRq<T, Coeff>)) throws
    {
        let (poly, expectedPoly) = try getFunc()
        #expect(poly.applyGalois(element: 3) == expectedPoly)
        #expect(try poly.forwardNtt().applyGalois(element: 3).inverseNtt() == expectedPoly)
        for index in 1..<poly.degree {
            let element = index * 2 + 1
            #expect(try poly.applyGalois(element: element).forwardNtt()
                == poly.forwardNtt().applyGalois(element: element))
        }

        let forwardElement = GaloisElement.swappingRows(degree: poly.degree)
        #expect(poly.applyGalois(element: forwardElement).applyGalois(element: forwardElement) == poly)
        #expect(try poly.forwardNtt().applyGalois(element: forwardElement).applyGalois(element: forwardElement)
            == poly.forwardNtt())

        for step in 1..<(poly.degree >> 1) {
            let inverseStep = (poly.degree >> 1) - step
            let forwardElement = try GaloisElement.rotatingColumns(by: step, degree: poly.degree)
            let backwardElement = try GaloisElement.rotatingColumns(by: inverseStep, degree: poly.degree)
            #expect(poly.applyGalois(element: forwardElement).applyGalois(element: backwardElement) == poly)

            #expect(try poly.forwardNtt().applyGalois(element: forwardElement).applyGalois(element: backwardElement)
                == poly.forwardNtt())
        }
    }

    private func testApplyGaloisForType(type: (some ScalarType).Type) throws {
        try applyGaloisTestHelper(type, getFunc: getTestPolyWithElement3Degree4Moduli1)
        try applyGaloisTestHelper(type, getFunc: getTestPolyWithElement3Degree8Moduli1)
        try applyGaloisTestHelper(type, getFunc: getTestPolyWithElement3Degree8Moduli2)
    }

    @Test
    func applyGalois() throws {
        try testApplyGaloisForType(type: UInt32.self)
        try testApplyGaloisForType(type: UInt64.self)
    }

    /// The UInt32 Galois kernel, where it runs, matches the UInt64 Swift loop on the same moduli and coefficients:
    /// every Galois element at small degrees, and at the largest degree the rotation, row-swap and query-expansion
    /// elements, over one to three rows that include 0 and `q - 1`.
    @Test
    func kernelMatchesSwift() throws {
        // Every power of two from the kernel's lane count to the largest degree whose elements are all cheap to check,
        // then 4096.
        let exhaustiveDegree = 64
        let degrees = (galoisKernelLaneCount.log2...exhaustiveDegree.log2).map { 1 << $0 } + [4096]
        // A small, a benchmark-sized and the largest modulus size the UInt32 contexts take.
        let modulusBitCounts = [17, 28, 30]
        // One generator across all cases, so each case draws fresh values. Fixed so failures reproduce; the value is
        // arbitrary.
        let seed: UInt64 = 1
        var rng = SeededTestRng(seed: seed)
        for degree in degrees {
            let allModuli = try UInt32.generatePrimes(
                significantBitCounts: modulusBitCounts,
                preferringSmall: false,
                nttDegree: degree)
            let elements = degree <= exhaustiveDegree
                // Every valid element: odd, above 1 (the identity is not a Galois element here) and below 2 * degree.
                ? Array(stride(from: 3, to: 2 * degree, by: 2))
                : [3, 5, GaloisElement.swappingRows(degree: degree)] + (0..<degree.log2).map { (degree >> $0) + 1 }
            for rowCount in 1...allModuli.count {
                let moduli = Array(allModuli.prefix(rowCount))
                let values = moduli.flatMap { modulus in
                    (0..<degree).map { index -> UInt32 in
                        let pseudoRandom = UInt32.random(in: 0..<modulus, using: &rng)
                        // Every fourth coefficient is 0 (whose negation must stay 0) and the next is `q - 1`.
                        return switch index % 4 {
                        case 0: 0
                        case 1: modulus - 1
                        default: pseudoRandom
                        }
                    }
                }
                let poly32 = try PolyRq<UInt32, Coeff>(
                    context: PolyContext(degree: degree, moduli: moduli),
                    data: Array2d(data: values, rowCount: rowCount, columnCount: degree))
                let poly64 = try PolyRq<UInt64, Coeff>(
                    context: PolyContext(degree: degree, moduli: moduli.map(UInt64.init)),
                    data: Array2d(data: values.map(UInt64.init), rowCount: rowCount, columnCount: degree))
                for element in elements {
                    #expect(poly32.applyGalois(element: element).data.data.map(UInt64.init)
                        == poly64.applyGalois(element: element).data.data, "degree \(degree), element \(element)")
                }
            }
        }
    }

    /// The kernel runs for UInt32 from its lane count on every architecture; UInt64 and smaller degrees keep the Swift
    /// loop.
    @Test
    func kernelApplies() {
        #expect(PolyRq<UInt32, Coeff>.galoisKernelApplies(degree: galoisKernelLaneCount))
        #expect(galoisKernelLaneCount == SIMD4<UInt32>.scalarCount)
        #expect(!PolyRq<UInt32, Coeff>.galoisKernelApplies(degree: galoisKernelLaneCount / 2))
        #expect(!PolyRq<UInt64, Coeff>.galoisKernelApplies(degree: 4096))
    }

    /// The kernel's entry point refuses a polynomial it does not take, rather than reinterpreting UInt64 data as
    /// UInt32 and returning wrong coefficients.
    @Test
    func kernelRefusesUInt64() throws {
        // The largest 28-bit prime that is 1 mod 2 * 4, so an NTT-friendly modulus for the kernel's lane count.
        let modulus: UInt64 = 268_435_361
        let context = try PolyContext(degree: galoisKernelLaneCount, moduli: [modulus])
        #expect(PolyRq<UInt64, Coeff>.zero(context: context).applyGaloisOnKernel(inverseElement: 1) == nil)
        #expect(try PolyRq<UInt32, Coeff>.zero(context: PolyContext(degree: galoisKernelLaneCount, moduli: [
            UInt32(modulus),
        ])).applyGaloisOnKernel(inverseElement: 1) != nil)
    }

    /// The kernel refuses shapes it cannot index in bounds, so `applyGalois(element:)` falls back to the Swift loop.
    @Test
    func kernelRefusesShapes() {
        let moduli: [UInt32] = [268_435_361]
        let degree = galoisKernelLaneCount
        #expect(applyGaloisCoeffSimd([UInt32](repeating: 0, count: degree), degree: degree, inverseElement: 1,
                                     moduli: moduli) != nil)
        // Degree below the lane count, not a power of two, and an input count that does not match.
        #expect(applyGaloisCoeffSimd([0, 0], degree: 2, inverseElement: 1, moduli: moduli) == nil)
        #expect(applyGaloisCoeffSimd([UInt32](repeating: 0, count: 6), degree: 6, inverseElement: 1,
                                     moduli: moduli) == nil)
        #expect(applyGaloisCoeffSimd([UInt32](repeating: 0, count: degree - 1), degree: degree, inverseElement: 1,
                                     moduli: moduli) == nil)
        #expect(applyGaloisCoeffSimd([], degree: .max / 2 + 1, inverseElement: 1, moduli: moduli + moduli) == nil)
    }

    @Test
    func galoisElementsToSteps() throws {
        let galoisElements = [2, 3, 9, 11]
        let degree = 8
        let result = GaloisElement.stepsFor(elements: galoisElements, degree: degree)
        let expected = [2: nil, 3: 3, 9: 2, 11: 1]
        #expect(result == expected)

        // roundtrip
        for degree in [16, 32, 1024] {
            let steps = 1..<degree / 2
            var elementToStep: [Int: Int] = [:]
            for step in steps {
                try elementToStep[GaloisElement.rotatingColumns(by: step, degree: degree)] = step
            }

            let result = GaloisElement.stepsFor(elements: Array(elementToStep.keys), degree: degree)
            #expect(result == elementToStep)
        }
    }

    @Test
    func planMultiStepSmall() throws {
        let degree = 32

        do {
            // No plan found.
            let supportedSteps = [2, 4, 8]
            for step in [1, 3, 5, 7, 9, 11, 13, 15] {
                let plan = try GaloisElement.planMultiStep(supportedSteps: supportedSteps, step: step, degree: degree)
                #expect(plan == nil)
            }
        }

        do {
            // Positive steps are always cheaper.
            let supportedSteps = [1, 4, 8]
            let transformNegative: (Int) -> Int = { step in
                (degree >> 1) - step
            }
            let negativeSteps = supportedSteps.map { step in
                transformNegative(step)
            }

            let knownAnswers = [
                (1, [1: 1]),
                (2, [1: 2]),
                (3, [1: 3]),
                (4, [4: 1]),
                (4, [4: 1]),
                (5, [4: 1, 1: 1]),
                (6, [4: 1, 1: 2]),
                (7, [4: 1, 1: 3]),
                (8, [8: 1]),
                (9, [8: 1, 1: 1]),
                (10, [8: 1, 1: 2]),
                (11, [8: 1, 1: 3]),
                (12, [8: 1, 4: 1]),
                (13, [8: 1, 4: 1, 1: 1]),
                (14, [8: 1, 4: 1, 1: 2]),
                (15, [8: 1, 4: 1, 1: 3]),
            ]

            for (step, counts) in knownAnswers {
                var result = try GaloisElement.planMultiStep(supportedSteps: supportedSteps, step: step, degree: degree)
                #expect(result == counts)

                // Negative steps yields same plan, just with negative rotations.
                let negativeStep = transformNegative(step)
                let negativeStepCounts = Dictionary(uniqueKeysWithValues: counts.map { step, count in
                    (transformNegative(step), count)
                })

                result = try GaloisElement.planMultiStep(
                    supportedSteps: negativeSteps,
                    step: negativeStep,
                    degree: degree)
                #expect(result == negativeStepCounts)
            }
        }

        do {
            // Positive or negative steps may be cheaper.
            let supportedSteps = [1, 2, 6, 12, 15]
            let knownAnswers = [
                (4, [2: 2]), // Positive steps are cheaper.
                (11, [12: 1, 15: 1]), // Negative steps are cheaper.
            ]

            for (step, counts) in knownAnswers {
                let result = try GaloisElement.planMultiStep(supportedSteps: supportedSteps, step: step, degree: degree)
                #expect(result == counts)
            }
        }
    }

    @Test
    func multiStepBig() throws {
        let degree = 8192
        let transformPositive: (Int) -> Int = { step in
            var step = step
            if step < 0 {
                step += degree / 2
            }
            return step
        }
        let steps = [1, transformPositive(-1), transformPositive(-16), transformPositive(-256)]
        let knownAnswers = [
            (transformPositive(-15), [transformPositive(-16): 1, 1: 1]),
            (transformPositive(-191), [transformPositive(-16): 11,
                                       transformPositive(-1): 15]),
            (transformPositive(-192), [transformPositive(-16): 12]),
        ]
        for (step, counts) in knownAnswers {
            let result = try GaloisElement.planMultiStep(supportedSteps: steps, step: step, degree: degree)
            #expect(result == counts)
        }
    }
}
