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

import Foundation
@testable import HomomorphicEncryption
import Testing

struct ZeroizableTests {
    @Test(arguments: [
        [UInt64](1...8),
        [UInt64](repeating: .max, count: 16),
    ])
    func arrayZeroize(input: [UInt64]) {
        var array = input
        array.zeroize()
        #expect(array == [UInt64](repeating: 0, count: input.count))
    }

    @Test
    func dataZeroize() {
        var data = Data([1, 2, 3, 4, 5])
        data.zeroize()
        #expect(data == Data(repeating: 0, count: 5))
    }

    @Test
    func arrayOfZeroizablesZeroize() {
        var arrays = [Array2d(data: [UInt32](1...6), rowCount: 2, columnCount: 3),
                      Array2d(data: [UInt32](repeating: .max, count: 6), rowCount: 2, columnCount: 3)]
        arrays.zeroize()
        #expect(arrays.allSatisfy { $0.data == [UInt32](repeating: 0, count: 6) })
        var nested: [[UInt64]] = [[1, 2], [.max, 3, 4]]
        nested.zeroize()
        #expect(nested == [[0, 0], [0, 0, 0]])
    }
}
