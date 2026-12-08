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

// The SIMD NTT kernel's AVX2 build (the opt-in `SimdNtt` trait, x86_64): the CPU check, the tail tables, and the entry
// points into the `NttAvx2` module, which holds the kernel itself.

#if SimdNtt && arch(x86_64)
import CUtil
import ModularArithmetic
import NttAvx2

/// The SIMD NTT kernel's AVX2 build, which `SelectedSimdNttKernel` picks on x86_64 with the `SimdNtt` trait.
@usableFromInline
enum Avx2NttKernel: SimdNttKernel {
    /// The kernel's tail tables: the twiddles of its last two stages, deinterleaved for its 8x8 blocks.
    @usableFromInline
    struct Tables: Sendable {
        @usableFromInline let forward: [UInt32]
        @usableFromInline let inverse: [UInt32]

        @inlinable
        init(forward: [UInt32], inverse: [UInt32]) {
            self.forward = forward
            self.inverse = inverse
        }
    }

    @inlinable static var isBuilt: Bool {
        true
    }

    /// Whether this CPU runs the AVX2 kernel: CPUID reports AVX2, and XCR0 shows the OS saves the YMM state.
    ///
    /// Checked here, not in the `NttAvx2` module, which is compiled for AVX2 throughout. An OS can leave the YMM state
    /// off while CPUID still reports AVX2, so CPUID alone is not enough.
    @usableFromInline static let cpuSupportsKernel: Bool = c_cpu_supports_avx2()

    @usableFromInline static let minimumDegree = avx2NttMinimumDegree

    @usableFromInline static let modulusLimit = avx2NttModulusLimit

    @inlinable
    static func makeTables<Scalar: ScalarType>(
        roots: MultiplyConstantArrayModulus<Scalar>,
        inverseRoots: MultiplyConstantArrayModulus<Scalar>) throws -> Tables
    {
        try Tables(
            forward: tailTable(kernelTwiddles(roots), inverse: false),
            inverse: tailTable(kernelTwiddles(inverseRoots), inverse: true))
    }

    /// Builds the tail table for `roots`: the twiddles of the last two stages (the first two of the inverse),
    /// deinterleaved for the transposed blocks as `Avx2NttLayout` lays them out.
    ///
    /// Built here rather than in the `NttAvx2` module, which is compiled for AVX2 throughout: the standard-library
    /// specializations this needs would be weak symbols there, which the linker may merge with the copies the rest of
    /// the program runs on any CPU.
    /// - Parameters:
    ///   - roots: The forward (`inverse` false) or reordered inverse root-of-unity powers and their factors, a power of
    ///     two from `avx2NttMinimumDegree` of each.
    ///   - inverse: Whether `roots` are the inverse transform's.
    /// - Returns: `avx2NttTailCount(degree:)` entries.
    @usableFromInline
    static func tailTable(_ roots: MultiplyConstantArrayModulus<UInt32>, inverse: Bool) -> [UInt32] {
        typealias Layout = Avx2NttLayout
        let degree = roots.multiplicands.count
        let base2 = inverse
            ? NttTableLayout.inverseOffset(degree: degree, distance: 2)
            : NttTableLayout.forwardOffset(degree: degree, distance: 2)
        let base1 = inverse
            ? NttTableLayout.inverseOffset(degree: degree, distance: 1)
            : NttTableLayout.forwardOffset(degree: degree, distance: 1)
        // Lane j of vector v holds group `groupsPerLane * j + v`: 2 groups per lane at distance 2, 4 at distance 1.
        let halves = Layout.distance2GroupCount / Layout.laneCount
        let parts = Layout.distance1GroupCount / Layout.laneCount
        let lanes = 0..<Layout.laneCount
        return (0..<(degree / Layout.blockCoefficientCount)).flatMap { block in
            let distance2 = (0..<halves).flatMap { half in
                lanes.map { lane in base2 + Layout.distance2GroupCount * block + halves * lane + half }
            }
            let distance1 = (0..<parts).flatMap { part in
                lanes.map { lane in base1 + Layout.distance1GroupCount * block + parts * lane + part }
            }
            // In the order of `Avx2NttLayout`'s tail offsets.
            return distance2.map { roots.multiplicands[$0] } + distance2.map { roots.factors[$0] }
                + distance1.map { roots.multiplicands[$0] } + distance1.map { roots.factors[$0] }
        }
    }

    /// Runs the forward transform, out of line: `NttAvx2`'s functions are package-visible, so inlinable code reaches
    /// them through this.
    ///
    /// - Parameters:
    ///   - data: The bytes of `degree` coefficients mod `roots.modulus`.
    ///   - degree: The polynomial degree.
    ///   - roots: The Swift NTT's root-of-unity powers and their factors.
    ///   - tables: The tail tables of `roots`, from `makeTables(roots:inverseRoots:)`.
    /// - Returns: Whether the kernel ran.
    @usableFromInline
    static func forward(
        _ data: inout MutableRawSpan,
        degree: Int,
        roots: MultiplyConstantArrayModulus<UInt32>,
        tables: Tables) -> Bool
    {
        forwardNttAvx2(&data, degree: degree, roots: roots, tail: tables.forward.span.bytes)
    }

    /// Runs the inverse transform, out of line as `forward` is.
    ///
    /// - Parameters:
    ///   - data: The bytes of `degree` coefficients mod `inverseRoots.modulus`.
    ///   - degree: The polynomial degree.
    ///   - inverseRoots: The Swift NTT's reordered inverse root-of-unity powers and their factors.
    ///   - tables: The tail tables of `inverseRoots`, from `makeTables(roots:inverseRoots:)`.
    ///   - inverseDegree: Multiplication by the inverse of the degree.
    ///   - inverseDegreeRoot: Multiplication by `(degree * w^degree)^-1`, for `w` the root of unity.
    /// - Returns: Whether the kernel ran.
    @usableFromInline
    // swiftlint:disable:next function_parameter_count attributes
    static func inverse(
        _ data: inout MutableRawSpan,
        degree: Int,
        inverseRoots: MultiplyConstantArrayModulus<UInt32>,
        tables: Tables,
        inverseDegree: MultiplyConstantModulus<UInt32>,
        inverseDegreeRoot: MultiplyConstantModulus<UInt32>) -> Bool
    {
        inverseNttAvx2(&data, degree: degree, inverseRoots: inverseRoots, tail: tables.inverse.span.bytes,
                       inverseDegree: inverseDegree, inverseDegreeRoot: inverseDegreeRoot)
    }
}
#endif
