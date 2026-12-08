// Copyright 2026 Apple Inc. and the Swift Homomorphic Encryption project authors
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
import ModularArithmetic
import Testing

struct PlaintextConversionTests {
    /// Lifting every value mod `t` to the ciphertext moduli matches the reference select, which adds `tIncrement` to
    /// values at or above `tThreshold`, and converting back recovers every value.
    private static func checkLift<Scalar: ScalarType>(_: Scalar.Type) throws {
        let context: Context<Bfv<Scalar>> = try TestUtils.getTestContext()
        let degree = context.degree
        let t = context.plaintextModulus
        let rnsTool = context.getRnsTool(moduliCount: context.ciphertextContext.moduli.count)
        // Every residue mod t, `degree` at a time, so the boundaries around `tThreshold` are all reached.
        for start in stride(from: 0, to: Int(t), by: degree) {
            let values = (0..<degree).map { Scalar((start + $0) % Int(t)) }
            let plaintext = Plaintext<Bfv<Scalar>, Coeff>(
                context: context,
                poly: PolyRq(
                    context: context.plaintextContext,
                    data: Array2d(data: values, rowCount: 1, columnCount: degree)))
            let eval = try plaintext.convertToEvalFormat()
            let lifted = try eval.poly.inverseNtt()
            for (rnsIndex, tIncrement) in rnsTool.tIncrement.enumerated() {
                let expected = values.map { value in
                    Scalar.constantTimeSelect(
                        if: value.constantTimeLessThan(rnsTool.tThreshold),
                        then: value,
                        else: value &+ tIncrement)
                }
                #expect(Array(lifted.poly(rnsIndex: rnsIndex)) == expected, "row \(rnsIndex), start \(start)")
            }
            #expect(try eval.convertToCoeffFormat() == plaintext, "start \(start), \(Scalar.self)")
        }
    }

    @Test
    func liftMatchesReferenceAndRoundTrips() throws {
        try Self.checkLift(UInt32.self)
        try Self.checkLift(UInt64.self)
    }
}
