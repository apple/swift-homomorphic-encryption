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

public import Foundation

/// A value whose backing storage can be securely erased in place.
///
/// Conforming types scrub with `memset_s`-backed ``zeroize(_:_:)`` rather than plain
/// reassignment, which the compiler may copy or optimize away. Combine with `defer`
/// to erase a secret-carrying local on every exit path from its scope.
/// - Warning: Erasure scrubs only storage uniquely referenced by the value. If the
/// storage is shared via copy-on-write, only a private clone is zeroed.
@usableFromInline
package protocol Zeroizable {
    /// Overwrites the value's backing storage with zeros.
    mutating func zeroize()
}

extension Array2d: Zeroizable {}

extension PolyRq: Zeroizable {}

extension Array: Zeroizable where Element: FixedWidthInteger {
    /// Overwrites the array's elements with zeros.
    ///
    /// Scrubs the `count` live elements. Capacity beyond `count` holds no data that was
    /// ever written for a freshly built array; storage that was shrunk (for example via
    /// `removeLast`) retains stale bytes in unused capacity and must be erased before
    /// shrinking rather than here.
    @inlinable
    package mutating func zeroize() {
        withUnsafeMutableBytes { pointer in
            guard let baseAddress = pointer.baseAddress else {
                return
            }
            HomomorphicEncryption.zeroize(baseAddress, pointer.count)
        }
    }
}

extension Array where Element: Zeroizable {
    /// Overwrites each element's backing storage with zeros.
    ///
    /// Not a ``Zeroizable`` conformance, which would conflict with the one for integer elements above.
    @inlinable
    package mutating func zeroize() {
        for index in indices {
            self[index].zeroize()
        }
    }
}

extension Data: Zeroizable {
    /// Overwrites the data's bytes with zeros.
    ///
    /// Uses `memset_s`-backed ``zeroize(_:_:)`` rather than `resetBytes(in:)`, whose
    /// underlying `memset` the compiler may optimize away.
    @inlinable
    package mutating func zeroize() {
        withUnsafeMutableBytes { pointer in
            guard let baseAddress = pointer.baseAddress else {
                return
            }
            HomomorphicEncryption.zeroize(baseAddress, pointer.count)
        }
    }
}
