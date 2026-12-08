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

// The SIMD NTT kernels, in Swift over intrinsics: NEON in every arm64 build (`NeonNttKernel`), and with the opt-in
// `SimdNtt` trait AVX2 on x86_64 CPUs with AVX2 (`Avx2NttKernel`, over the `NttAvx2` module). `SelectedSimdNttKernel`
// picks this build's kernel, the one build condition here; each kernel's file holds only the build guard that compiles
// it in. The Swift NTT calls `NttContext.forwardNttOnSimdKernel` and its inverse when `NttContext.runsOnSimdKernel`
// holds.

public import ModularArithmetic

/// A build of the SIMD NTT kernel, which `SelectedSimdNttKernel` picks for this build.
@usableFromInline
protocol SimdNttKernel {
    /// Tables the kernel reads beyond the NTT's twiddles, built once per context.
    associatedtype Tables: Sendable

    /// Whether the kernel is compiled in.
    ///
    /// Each kernel returns a literal from an inlinable property, so a build without a kernel folds
    /// `NttContext.runsOnSimdKernel` to `false` and drops the kernel branch from the Swift NTT.
    static var isBuilt: Bool { get }

    /// Whether this CPU runs the kernel.
    static var cpuSupportsKernel: Bool { get }

    /// Smallest degree the kernel takes.
    static var minimumDegree: Int { get }

    /// Bound on the moduli the kernel takes, itself excluded.
    static var modulusLimit: UInt64 { get }

    /// Builds the kernel's tables from a context's twiddles.
    ///
    /// - Parameters:
    ///   - roots: The forward transform's twiddles.
    ///   - inverseRoots: The inverse transform's twiddles.
    /// - Returns: The tables `forward` and `inverse` take.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` unless the kernel is built, `Scalar` is `UInt32` and
    ///   the degree is at least `minimumDegree`, which `NttContext.simdKernelApplies(degree:modulus:)` guarantees.
    static func makeTables<Scalar: ScalarType>(
        roots: MultiplyConstantArrayModulus<Scalar>,
        inverseRoots: MultiplyConstantArrayModulus<Scalar>) throws -> Tables

    /// Runs the forward NTT of `data` in place, inputs and outputs in `[0, q)`.
    ///
    /// - Parameters:
    ///   - data: The bytes of `degree` UInt32 coefficients mod `roots.modulus`.
    ///   - degree: The polynomial degree.
    ///   - roots: The Swift NTT's root-of-unity powers and their factors.
    ///   - tables: The kernel's tables, from `makeTables(roots:inverseRoots:)`.
    /// - Returns: `false`, leaving `data` untouched, unless the kernel takes the degree, modulus and tables, and `data`
    ///   holds `degree` coefficients.
    static func forward(
        _ data: inout MutableRawSpan,
        degree: Int,
        roots: MultiplyConstantArrayModulus<UInt32>,
        tables: Tables) -> Bool

    /// Runs the inverse NTT of `data` in place, including the scaling by the inverse of the degree, inputs and outputs
    /// in `[0, q)`.
    ///
    /// - Parameters:
    ///   - data: The bytes of `degree` UInt32 coefficients mod `inverseRoots.modulus`.
    ///   - degree: The polynomial degree.
    ///   - inverseRoots: The Swift NTT's reordered inverse root-of-unity powers and their factors.
    ///   - tables: The kernel's tables, from `makeTables(roots:inverseRoots:)`.
    ///   - inverseDegree: Multiplication by the inverse of the degree.
    ///   - inverseDegreeRoot: Multiplication by `(degree * w^degree)^-1`, for `w` the root of unity.
    /// - Returns: `false`, leaving `data` untouched, unless the kernel takes the degree, modulus and tables, both
    ///   scalings are mod the tables' modulus, and `data` holds `degree` coefficients.
    static func inverse( // swiftlint:disable:this function_parameter_count
        _ data: inout MutableRawSpan,
        degree: Int,
        inverseRoots: MultiplyConstantArrayModulus<UInt32>,
        tables: Tables,
        inverseDegree: MultiplyConstantModulus<UInt32>,
        inverseDegreeRoot: MultiplyConstantModulus<UInt32>) -> Bool
}

extension SimdNttKernel {
    /// Returns `roots` as the kernel reads them: UInt32 twiddles, of a degree the kernel takes.
    ///
    /// - Parameter roots: A context's twiddles.
    /// - Returns: The same twiddles, as UInt32 ones.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` unless `Scalar` is `UInt32` and the degree is at
    ///   least `minimumDegree`.
    @inlinable
    static func kernelTwiddles<Scalar: ScalarType>(
        _ roots: MultiplyConstantArrayModulus<Scalar>) throws -> MultiplyConstantArrayModulus<UInt32>
    {
        let degree = roots.multiplicands.count
        guard let twiddles = roots as? MultiplyConstantArrayModulus<UInt32>, degree >= minimumDegree else {
            throw HeError.unsupportedHeOperation(
                description: "SIMD NTT tables need UInt32, n >= \(minimumDegree): \(Scalar.self), \(degree)")
        }
        return twiddles
    }
}

#if arch(arm64)
@usableFromInline typealias SelectedSimdNttKernel = NeonNttKernel
#elseif SimdNtt && arch(x86_64)
@usableFromInline typealias SelectedSimdNttKernel = Avx2NttKernel
#else
@usableFromInline typealias SelectedSimdNttKernel = UnavailableNttKernel
#endif

/// No SIMD NTT kernel: x86_64 builds without the `SimdNtt` trait, and architectures without a kernel. Every transform
/// runs the Swift NTT.
///
/// Compiled into every build, not only those that select it, so its conformance and tests build everywhere.
@usableFromInline
enum UnavailableNttKernel: SimdNttKernel {
    /// No tables.
    @usableFromInline
    struct Tables: Sendable {
        @inlinable
        init() {}
    }

    /// Thrown for any use of the kernel.
    @usableFromInline static let notBuiltError = HeError.unsupportedHeOperation(
        description: "SIMD NTT kernel not built (arm64, or x86_64 with the SimdNtt trait)")

    @inlinable static var isBuilt: Bool {
        false
    }

    @inlinable static var cpuSupportsKernel: Bool {
        false
    }

    /// No kernel takes any degree. This only gives the tests a degree: the largest kernel minimum, AVX2's
    /// 64-coefficient blocks, so a degree from it suits every kernel.
    @usableFromInline static let minimumDegree = 64

    /// No kernel takes any modulus. This only gives the tests a bound: the one both kernels share.
    @usableFromInline static let modulusLimit: UInt64 = 1 << 30

    @inlinable
    static func makeTables<Scalar: ScalarType>(
        roots _: MultiplyConstantArrayModulus<Scalar>,
        inverseRoots _: MultiplyConstantArrayModulus<Scalar>) throws -> Tables
    {
        throw notBuiltError
    }

    @inlinable
    static func forward(
        _: inout MutableRawSpan,
        degree _: Int,
        roots _: MultiplyConstantArrayModulus<UInt32>,
        tables _: Tables) -> Bool
    {
        false
    }

    @inlinable
    // swiftlint:disable:next function_parameter_count attributes
    static func inverse(
        _: inout MutableRawSpan,
        degree _: Int,
        inverseRoots _: MultiplyConstantArrayModulus<UInt32>,
        tables _: Tables,
        inverseDegree _: MultiplyConstantModulus<UInt32>,
        inverseDegreeRoot _: MultiplyConstantModulus<UInt32>) -> Bool
    {
        false
    }
}

extension NttContext {
    /// Whether this context runs its NTT on the SIMD kernel: constant `false` unless the kernel is built in and
    /// applies to `T`, so the Swift NTT of a build without it does not read `usesSimdKernel`.
    @inlinable var runsOnSimdKernel: Bool {
        SelectedSimdNttKernel.isBuilt && T.self == UInt32.self && usesSimdKernel
    }

    /// Whether the SIMD kernel takes transforms of `degree` mod `modulus`: built in, on a CPU that runs it; UInt32
    /// moduli below its `modulusLimit`; degrees from its `minimumDegree`. Otherwise the transform runs the Swift NTT.
    ///
    /// - Parameters:
    ///   - degree: The polynomial degree.
    ///   - modulus: The transform's modulus.
    /// - Returns: Whether the kernel takes the transform.
    @inlinable
    static func simdKernelApplies(degree: Int, modulus: T) -> Bool {
        SelectedSimdNttKernel.isBuilt && SelectedSimdNttKernel.cpuSupportsKernel && T.self == UInt32.self
            && UInt64(modulus) < SelectedSimdNttKernel.modulusLimit && degree >= SelectedSimdNttKernel.minimumDegree
    }

    /// Returns the SIMD kernel's tables for this context.
    ///
    /// - Parameters:
    ///   - modulus: The context's modulus, for the error message.
    ///   - degree: The polynomial degree, for the error message.
    /// - Returns: The tables `SelectedSimdNttKernel` takes.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` if the kernel is not built in or does not apply to
    ///   this context.
    @inlinable
    func simdKernelTables(modulus: T, degree: Int) throws -> SelectedSimdNttKernel.Tables {
        guard SelectedSimdNttKernel.isBuilt else {
            throw UnavailableNttKernel.notBuiltError
        }
        guard let simdTables else {
            throw HeError.unsupportedHeOperation(
                description: "SIMD NTT kernel does not apply to \(T.self) degree \(degree), q \(modulus)")
        }
        return simdTables
    }

    /// Runs the forward NTT of `dataPtr` on the SIMD kernel.
    ///
    /// Requires `validateTransformArguments(degree:modulus:)`, which the caller runs on every path.
    /// - Parameters:
    ///   - dataPtr: `degree` coefficients mod `modulus`, transformed in place.
    ///   - modulus: The context's modulus.
    ///   - degree: The polynomial degree.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` if the kernel is not built in, does not apply to this
    ///   context, or rejects the degree, modulus or tables.
    @inlinable
    func forwardNttOnSimdKernel(dataPtr: UnsafeMutablePointer<T>, modulus: T, degree: Int) throws {
        let tables = try simdKernelTables(modulus: modulus, degree: degree)
        // The tables exist only for UInt32 contexts, so this cast succeeds; in the UInt32 specialization it folds away.
        guard let roots = rootOfUnityPowers as? MultiplyConstantArrayModulus<UInt32> else {
            throw HeError.unsupportedHeOperation(description: "SIMD NTT kernel needs UInt32, not \(T.self)")
        }
        // The pointer comes from the Swift NTT's pointer-based entry point; the span covers the `degree` coefficients
        // it holds.
        var data = UnsafeMutableRawBufferPointer(start: dataPtr, count: degree * MemoryLayout<T>.stride).mutableBytes
        guard SelectedSimdNttKernel.forward(&data, degree: degree, roots: roots, tables: tables) else {
            throw HeError.unsupportedHeOperation(
                description: "SIMD NTT kernel rejects degree \(degree), q \(modulus) or its tables")
        }
    }

    /// Runs the inverse NTT of `dataPtr` on the SIMD kernel, including the scaling by the inverse of the degree.
    ///
    /// Requires `validateTransformArguments(degree:modulus:)`, which the caller runs on every path.
    /// - Parameters:
    ///   - dataPtr: `degree` coefficients mod `modulus`, transformed in place.
    ///   - modulus: The context's modulus.
    ///   - degree: The polynomial degree.
    /// - Throws: ``HeError/unsupportedHeOperation(description:)`` if the kernel is not built in, does not apply to this
    ///   context, or rejects the degree, modulus or tables.
    @inlinable
    func inverseNttOnSimdKernel(dataPtr: UnsafeMutablePointer<T>, modulus: T, degree: Int) throws {
        let tables = try simdKernelTables(modulus: modulus, degree: degree)
        // The tables exist only for UInt32 contexts, so these casts succeed; in the UInt32 specialization they fold
        // away.
        guard let roots = inverseRootOfUnityPowers as? MultiplyConstantArrayModulus<UInt32>,
              let scale = inverseDegree as? MultiplyConstantModulus<UInt32>,
              let rootScale = inverseDegreeRootOfUnity as? MultiplyConstantModulus<UInt32>
        else {
            throw HeError.unsupportedHeOperation(description: "SIMD NTT kernel needs UInt32, not \(T.self)")
        }
        // The pointer comes from the Swift NTT's pointer-based entry point; the span covers the `degree` coefficients
        // it holds.
        var data = UnsafeMutableRawBufferPointer(start: dataPtr, count: degree * MemoryLayout<T>.stride).mutableBytes
        guard SelectedSimdNttKernel.inverse(&data, degree: degree, inverseRoots: roots, tables: tables,
                                            inverseDegree: scale, inverseDegreeRoot: rootScale)
        else {
            throw HeError.unsupportedHeOperation(
                description: "SIMD NTT kernel rejects degree \(degree), q \(modulus) or its tables")
        }
    }
}
