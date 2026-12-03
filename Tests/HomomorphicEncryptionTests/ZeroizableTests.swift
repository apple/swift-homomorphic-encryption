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
}
