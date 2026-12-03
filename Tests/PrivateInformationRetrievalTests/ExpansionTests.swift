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
import HomomorphicEncryption
import PrivateInformationRetrieval
import Testing

@Suite
struct ExpansionTests {
    @Test(arguments: PirKeyCompressionStrategy.allCases)
    func expandCiphertextForOneStepTest(keyCompression: PirKeyCompressionStrategy) throws {
        try PirTestUtils.ExpansionTests.expandCiphertextForOneStep(scheme: NoOpScheme.self, keyCompression)
        try PirTestUtils.ExpansionTests.expandCiphertextForOneStep(scheme: Bfv<UInt32>.self, keyCompression)
        try PirTestUtils.ExpansionTests.expandCiphertextForOneStep(scheme: Bfv<UInt64>.self, keyCompression)
    }

    @Test
    func oneCiphertextRoundtrip() throws {
        try PirTestUtils.ExpansionTests.oneCiphertextRoundtrip(scheme: NoOpScheme.self)
        try PirTestUtils.ExpansionTests.oneCiphertextRoundtrip(scheme: Bfv<UInt32>.self)
        try PirTestUtils.ExpansionTests.oneCiphertextRoundtrip(scheme: Bfv<UInt64>.self)
    }

    @Test
    func multipleCiphertextsRoundtrip() throws {
        try PirTestUtils.ExpansionTests.multipleCiphertextsRoundtrip(scheme: NoOpScheme.self)
        try PirTestUtils.ExpansionTests.multipleCiphertextsRoundtrip(scheme: Bfv<UInt32>.self)
        try PirTestUtils.ExpansionTests.multipleCiphertextsRoundtrip(scheme: Bfv<UInt64>.self)
    }

    @Test(arguments: PirKeyCompressionStrategy.allCases)
    func expansionGaloisElementReachesTarget(keyCompression: PirKeyCompressionStrategy) throws {
        typealias Util = PirUtil<Bfv<UInt64>>
        for degree in [32, 4096] {
            let galoisElements = MulPir<Bfv<UInt64>>.evaluationKeyConfig(
                expandedQueryCount: degree,
                degree: degree,
                keyCompression: keyCompression).galoisElements
            for logStep in 1...degree.log2 {
                let targetElement = 1 << (degree.log2 - logStep + 1) + 1
                let (galoisElement, applyGaloisCount) = try Util.expansionGaloisElement(
                    from: galoisElements,
                    degree: degree,
                    logStep: logStep)
                let reached = UInt64(galoisElement).powMod(
                    exponent: UInt64(applyGaloisCount),
                    modulus: UInt64(2 * degree),
                    variableTime: true)
                #expect(reached == UInt64(targetElement))
            }
        }
    }

    @Test
    func expansionGaloisElementRejectsUnusableElements() {
        typealias Util = PirUtil<Bfv<UInt64>>
        let degree = 32
        #expect(throws: HeError.missingGaloisKey) {
            try Util.expansionGaloisElement(from: [], degree: degree, logStep: 1)
        }
        // Invalid elements are skipped rather than trapped on, leaving nothing usable.
        #expect(throws: HeError.missingGaloisKey) {
            try Util.expansionGaloisElement(from: [-3, 0, 1, 4], degree: degree, logStep: 1)
        }
        // 3 is a valid Galois element, but the application count derived from it lands on
        // `3^16 = 1 mod 64`, not on the target `degree + 1 = 33`.
        #expect(throws: HeError.invalidGaloisElement(3)) {
            try Util.expansionGaloisElement(from: [3], degree: degree, logStep: 1)
        }
    }
}
