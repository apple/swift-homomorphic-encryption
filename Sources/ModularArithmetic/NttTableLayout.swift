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

// The layout of the Swift NTT's twiddle tables that the SIMD NTT kernels read: the NEON kernel in
// HomomorphicEncryption and the AVX2 kernel in NttAvx2 both depend on this module. Package-visible, so not adopter
// API.

/// Where each stage's twiddles start in the Swift NTT's tables: the forward `rootOfUnityPowers` and the reordered
/// `inverseRootOfUnityPowers`. A stage's distance is how far apart the coefficients its butterflies pair are. Usable
/// from inlinable code, since the inlinable Swift NTT and `NttContext` initializer read it too.
@usableFromInline
package enum NttTableLayout {
    /// Returns where the forward stage of `distance` starts: `degree / (2 * distance)`.
    ///
    /// - Parameters:
    ///   - degree: The polynomial degree.
    ///   - distance: The stage's distance, a power of two below the degree.
    /// - Returns: The index of the stage's first twiddle.
    @inlinable
    @inline(always)
    package static func forwardOffset(degree: Int, distance: Int) -> Int {
        degree / (2 * distance)
    }

    /// Returns where the inverse stage of `distance` starts: after the unused entry 0 and the stages of smaller
    /// distance, `1 + degree - degree / distance`.
    ///
    /// - Parameters:
    ///   - degree: The polynomial degree.
    ///   - distance: The stage's distance, a power of two below the degree.
    /// - Returns: The index of the stage's first twiddle.
    @inlinable
    @inline(always)
    package static func inverseOffset(degree: Int, distance: Int) -> Int {
        // n/2 + n/4 + ... + n/d twiddles precede this stage, a geometric sum of n - n/d.
        1 + degree - degree / distance
    }
}
