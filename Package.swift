// swift-tools-version: 6.3
// Remember to update CI if changing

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

import Foundation
import PackageDescription

// MARK: - Environment flags

/// The values an on/off environment variable accepts, compared ignoring case. Static so each set is built once.
enum FlagValues {
    static let enabled: Set = ["1", "true", "on"]
    static let disabled: Set = ["0", "false", "off"]
}

/// The value of the environment variable `name` without surrounding whitespace, or `nil` if it is unset or empty.
func environmentValue(_ name: String) -> String? {
    guard let value = ProcessInfo.processInfo.environment[name]?.trimmingCharacters(in: .whitespacesAndNewlines),
          !value.isEmpty
    else {
        return nil
    }
    return value
}

/// Whether the on/off environment variable `name` is on. Unset or empty counts as off, so `NAME= swift build`
/// disables the flag. Any value outside `FlagValues` stops the manifest from loading: a manifest cannot throw, and
/// silently guessing would build a different package than the caller asked for.
func isEnabled(_ name: String) -> Bool {
    guard let value = environmentValue(name) else {
        return false
    }
    if FlagValues.enabled.contains(value.lowercased()) {
        return true
    }
    if FlagValues.disabled.contains(value.lowercased()) {
        return false
    }
    let accepted = (FlagValues.enabled.sorted() + FlagValues.disabled.sorted()).joined(separator: ", ")
    fatalError("\(name)=\(value) is not recognized; use one of \(accepted) (any case), or leave it unset.")
}

// MARK: - Swift settings

/// Settings for every library. There is no `-cross-module-optimization` here: to specialize across modules, mark hot
/// generic code `@inlinable`/`@usableFromInline`, which is the supported way for a library and the repo's convention.
/// Release builds also get SwiftPM's default conservative cross-module optimization without any flag.
let librarySettings: [SwiftSetting] = [.enableUpcomingFeature("InternalImportsByDefault")]

/// Full cross-module optimization, for release builds of executables, tests and benchmarks.
let crossModuleOptimization: SwiftSetting = .unsafeFlags(
    ["-cross-module-optimization"],
    .when(configuration: .release))

let executableSettings: [SwiftSetting] = librarySettings + [crossModuleOptimization]

let benchmarkSettings: [SwiftSetting] = executableSettings

/// Name of the trait that builds the core CPU libraries with `-Ounchecked`, for the NTT, PolyRq and RnsTool hot
/// paths. Enable with `swift build --traits UncheckedOptimizations`.
///
/// This is deliberately a trait rather than an environment variable carrying arbitrary flags: the flags and the
/// targets they reach are fixed together here.
let uncheckedOptimizationsTrait = "UncheckedOptimizations"

let optimizationSettings: [SwiftSetting] = [
    .unsafeFlags(["-Ounchecked"], .when(traits: [uncheckedOptimizationsTrait])),
]

/// The NTT for 32-bit moduli below 2^30 runs on a SIMD kernel of the NTT core: NEON on arm64 from degree 16 in every
/// build, and with this opt-in trait AVX2 (the `NttAvx2` target) on x86_64 CPUs with AVX2 from degree 64. The AVX2
/// kernel needs the unsafe flag in `nttAvx2Settings`, so it stays behind the trait. Other targets run the NTT core as
/// portable Swift.
let simdNttTrait = "SimdNtt"

/// With the trait, `NttAvx2` is compiled for AVX2 throughout. Swift has no per-function target attribute in the
/// supported compilers, so the clang target feature its intrinsics need is set for the whole module, and callers check
/// the CPU before calling into it.
///
/// SwiftPM cannot condition a setting on the architecture, so the flag reaches arm64 builds too. It therefore goes to
/// clang's frontend as a target feature rather than as `-mavx2`, which clang refuses outright for arm64 targets. On
/// arm64, with the trait, LLVM prints that `+avx2` is not a recognized feature and ignores it; the module's sources are
/// empty there. `-O` compiles the module optimized in debug builds too: unoptimized, it would emit the standard
/// library's SIMD operators it calls as weak symbols compiled for AVX2, which the linker may merge with the copies the
/// rest of the program runs on any CPU. The swift driver takes the last optimization level it is passed, so the target
/// lists these settings before `optimizationSettings`, whose `-Ounchecked` still applies with both traits.
let nttAvx2Settings: [SwiftSetting] = [
    .unsafeFlags(
        ["-O", "-Xcc", "-Xclang", "-Xcc", "-target-feature", "-Xcc", "-Xclang", "-Xcc", "+avx2"],
        .when(traits: [simdNttTrait])),
]

// MARK: - Products of package dependencies

let algorithms: Target.Dependency = .product(name: "Algorithms", package: "swift-algorithms")
let argumentParser: Target.Dependency = .product(name: "ArgumentParser", package: "swift-argument-parser")
let asyncAlgorithms: Target.Dependency = .product(name: "AsyncAlgorithms", package: "swift-async-algorithms")
let benchmark: Target.Dependency = .product(name: "Benchmark", package: "benchmark")
let collections: Target.Dependency = .product(name: "Collections", package: "swift-collections")
let crypto: Target.Dependency = .product(name: "Crypto", package: "swift-crypto")
let cryptoExtras: Target.Dependency = .product(name: "_CryptoExtras", package: "swift-crypto")
let logging: Target.Dependency = .product(name: "Logging", package: "swift-log")
let numerics: Target.Dependency = .product(name: "Numerics", package: "swift-numerics")
let swiftProtobuf: Target.Dependency = .product(name: "SwiftProtobuf", package: "swift-protobuf")

// MARK: - Target and product helpers

/// Library products, each exposing the target of the same name.
func libraryProducts(_ names: [String]) -> [Product] {
    names.map { .library(name: $0, targets: [$0]) }
}

/// Executable products, each exposing the target of the same name.
func executableProducts(_ names: [String]) -> [Product] {
    names.map { .executable(name: $0, targets: [$0]) }
}

/// A test target, built with `executableSettings` unless `swiftSettings` says otherwise.
func testTarget(
    _ name: String,
    dependencies: [Target.Dependency],
    path: String? = nil,
    swiftSettings: [SwiftSetting] = executableSettings) -> Target
{
    .testTarget(name: name, dependencies: dependencies, path: path, swiftSettings: swiftSettings)
}

/// A benchmark executable, which depends on `Benchmark` and runs under its plugin.
func benchmarkTarget(
    _ name: String,
    dependencies: [Target.Dependency],
    path: String,
    swiftSettings: [SwiftSetting] = benchmarkSettings) -> Target
{
    .executableTarget(
        name: name,
        dependencies: [benchmark] + dependencies,
        path: path,
        swiftSettings: swiftSettings,
        plugins: [.plugin(name: "BenchmarkPlugin", package: "benchmark")])
}

let package = Package(
    name: "swift-homomorphic-encryption",
    products: libraryProducts([
        "ModularArithmetic",
        "HomomorphicEncryption",
        "HomomorphicEncryptionProtobuf",
        "_HomomorphicEncryptionExtras",
        "PrivateInformationRetrieval",
        "PrivateNearestNeighborSearch",
        "MemoryMapping",
        "ApplicationProtobuf",
        "_TestUtilities",
    ]) + executableProducts([
        "MMapTool",
        "PIRGenerateDatabase",
        "PIRProcessDatabase",
        "PIRShardDatabase",
        "PNNSGenerateDatabase",
        "PNNSProcessDatabase",
        "SimplePIRProcessDatabase",
    ]),
    traits: [
        .trait(
            name: uncheckedOptimizationsTrait,
            description: """
                Build the core libraries with -Ounchecked, dropping overflow and bounds checks on the \
                NTT, PolyRq and RnsTool hot paths.
                """),
        .trait(
            name: simdNttTrait,
            description: """
                Run the NTT for 32-bit moduli below 2^30 on the AVX2 kernel of the NTT core on x86_64 CPUs with AVX2 \
                from degree 64. arm64 runs the NEON kernel from degree 16 with or without the trait. Other targets, \
                CPUs and degrees run the NTT core as portable Swift.
                """),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-algorithms", from: "1.2.0"),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.2.0"),
        .package(url: "https://github.com/apple/swift-async-algorithms.git", from: "1.0.2"),
        .package(url: "https://github.com/apple/swift-collections.git", from: "1.3.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "3.10.0"..<"6.0.0"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-numerics", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-protobuf", from: "1.38.0"), // Keep version in sync with README
    ],
    targets: [
        .target(
            name: "ModularArithmetic",
            swiftSettings: librarySettings + optimizationSettings),
        // The NTT core, generic over the module that specializes it, in a module of its own below `NttAvx2` so that
        // module can specialize it for AVX2.
        .target(
            name: "NttCore",
            dependencies: ["ModularArithmetic"],
            swiftSettings: librarySettings + optimizationSettings),
        .target(
            name: "CUtil",
            dependencies: [],
            publicHeadersPath: "."),
        .target(
            name: "NttAvx2",
            dependencies: ["NttCore"],
            // Order matters: `optimizationSettings` (`-Ounchecked`) must follow `nttAvx2Settings` (`-O`); see
            // `nttAvx2Settings`.
            swiftSettings: librarySettings + nttAvx2Settings + optimizationSettings),
        .target(
            name: "HomomorphicEncryption",
            dependencies: [
                algorithms,
                asyncAlgorithms,
                crypto,
                cryptoExtras,
                numerics,
                "CUtil",
                "ModularArithmetic",
                "NttAvx2",
                "NttCore",
            ],
            exclude: ["HomomorphicEncryption.docc"],
            swiftSettings: librarySettings + optimizationSettings),
        .target(
            name: "HomomorphicEncryptionProtobuf",
            dependencies: ["HomomorphicEncryption", swiftProtobuf],
            exclude: ["generated/README.md", "HomomorphicEncryptionProtobuf.docc"],
            swiftSettings: librarySettings),
        .target(
            name: "_HomomorphicEncryptionExtras",
            dependencies: ["HomomorphicEncryption"],
            swiftSettings: librarySettings),
        .target(
            name: "PrivateInformationRetrieval",
            dependencies: [
                "HomomorphicEncryption",
                "ModularArithmetic",
                algorithms,
                asyncAlgorithms,
                collections,
                crypto,
                cryptoExtras,
                numerics,
            ],
            exclude: ["PrivateInformationRetrieval.docc"],
            swiftSettings: librarySettings + optimizationSettings),
        .target(
            name: "PrivateNearestNeighborSearch",
            dependencies: [
                "HomomorphicEncryption",
                "ModularArithmetic",
                "_HomomorphicEncryptionExtras",
                algorithms,
                asyncAlgorithms,
                numerics,
            ],
            exclude: ["PrivateNearestNeighborSearch.docc"],
            swiftSettings: librarySettings + optimizationSettings),
        .target(
            name: "MemoryMapping",
            swiftSettings: librarySettings),
        .target(
            name: "ApplicationProtobuf",
            dependencies: [
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "PrivateInformationRetrieval",
                "PrivateNearestNeighborSearch",
                crypto,
                cryptoExtras,
                swiftProtobuf,
            ],
            exclude: ["ApplicationProtobuf.docc", "generated/README.md", "protobuf_module_mappings.txtpb"],
            swiftSettings: librarySettings),
        .target(
            name: "_TestUtilities",
            dependencies: [
                "HomomorphicEncryption",
                "ModularArithmetic",
                "PrivateInformationRetrieval",
                "PrivateNearestNeighborSearch",
                "_HomomorphicEncryptionExtras",
                cryptoExtras,
                numerics,
            ],
            swiftSettings: librarySettings),
        .executableTarget(
            name: "MMapTool",
            dependencies: ["ApplicationProtobuf", "MemoryMapping", argumentParser],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PIRGenerateDatabase",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "PrivateInformationRetrieval",
                argumentParser,
            ],
            exclude: ["PIRGenerateDatabase.docc"],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PIRProcessDatabase",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "PrivateInformationRetrieval",
                argumentParser,
                crypto,
                logging,
            ],
            exclude: ["PIRProcessDatabase.docc"],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PIRShardDatabase",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "PrivateInformationRetrieval",
                argumentParser,
            ],
            exclude: ["PIRShardDatabase.docc"],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PNNSGenerateDatabase",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "PrivateNearestNeighborSearch",
                argumentParser,
            ],
            exclude: ["PNNSGenerateDatabase.docc"],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PNNSProcessDatabase",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "PrivateNearestNeighborSearch",
                argumentParser,
                logging,
            ],
            exclude: ["PNNSProcessDatabase.docc"],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "SimplePIRProcessDatabase",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "PrivateInformationRetrieval",
                argumentParser,
                crypto,
                logging,
            ],
            swiftSettings: executableSettings),
        testTarget(
            "HomomorphicEncryptionTests",
            dependencies: [
                "CUtil",
                "HomomorphicEncryption",
                "ModularArithmetic",
                "NttAvx2",
                "NttCore",
                "PrivateInformationRetrieval",
                "_TestUtilities",
                numerics,
            ]),
        testTarget(
            "HomomorphicEncryptionExtrasTests",
            dependencies: ["HomomorphicEncryption", "_HomomorphicEncryptionExtras"]),
        testTarget(
            "HomomorphicEncryptionProtobufTests",
            dependencies: ["HomomorphicEncryption", "HomomorphicEncryptionProtobuf", "_TestUtilities"]),
        testTarget(
            "PIRGenerateDatabaseTests",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryptionProtobuf",
                "PIRGenerateDatabase",
                "_TestUtilities",
                argumentParser,
            ]),
        testTarget(
            "PIRProcessDatabaseTests",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "PIRProcessDatabase",
                "PrivateInformationRetrieval",
                "_TestUtilities",
                argumentParser,
            ]),
        testTarget(
            "SimplePIRProcessDatabaseTests",
            dependencies: ["HomomorphicEncryption", "PrivateInformationRetrieval", "SimplePIRProcessDatabase"]),
        testTarget(
            "PrivateInformationRetrievalTests",
            dependencies: [
                "HomomorphicEncryption",
                "ModularArithmetic",
                "PrivateInformationRetrieval",
                "_TestUtilities",
                algorithms,
                crypto,
                cryptoExtras,
            ]),
        testTarget(
            "PrivateNearestNeighborSearchTests",
            dependencies: ["HomomorphicEncryption", "PrivateNearestNeighborSearch", "_TestUtilities"]),
        testTarget(
            "MemoryMappingTests",
            dependencies: ["MemoryMapping"]),
        testTarget(
            "ApplicationProtobufTests",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "PrivateInformationRetrieval",
                "PrivateNearestNeighborSearch",
                "_TestUtilities",
                crypto,
                cryptoExtras,
                swiftProtobuf,
            ]),
    ])

// MARK: - Benchmarks

if isEnabled("SWIFT_HOMOMORPHIC_ENCRYPTION_ENABLE_BENCHMARKING") {
    print("Enabling benchmarking")
    package.dependencies += [
        // 1.43.0 makes setup closures `@Sendable` and `Benchmark.Configuration` `Sendable`, which the benchmark
        // helpers rely on.
        .package(url: "https://github.com/ordo-one/benchmark", .upToNextMajor(from: "1.43.0")),
    ]
    package.products += libraryProducts(["_BenchmarkUtilities"])
    package.targets += [
        .target(
            name: "_BenchmarkUtilities",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "PrivateInformationRetrieval",
                "PrivateNearestNeighborSearch",
                benchmark,
            ],
            swiftSettings: benchmarkSettings),
        benchmarkTarget(
            "PolyBenchmark",
            dependencies: ["HomomorphicEncryption"],
            path: "Benchmarks/PolyBenchmark"),
        benchmarkTarget(
            "RlweBenchmark",
            dependencies: ["HomomorphicEncryption"],
            path: "Benchmarks/RlweBenchmark"),
        benchmarkTarget(
            "PIRBenchmark",
            dependencies: ["HomomorphicEncryption", "PrivateInformationRetrieval", "_BenchmarkUtilities"],
            path: "Benchmarks/PrivateInformationRetrievalBenchmark"),
        benchmarkTarget(
            "PNNSBenchmark",
            dependencies: ["HomomorphicEncryption", "_BenchmarkUtilities"],
            path: "Benchmarks/PrivateNearestNeighborSearchBenchmark"),
        benchmarkTarget(
            "SerializationBenchmark",
            dependencies: ["HomomorphicEncryption", "PrivateInformationRetrieval", "_BenchmarkUtilities"],
            path: "Benchmarks/SerializationBenchmark"),
    ]
}

// MARK: - DoCC plugin

// Swift Package Index sets SPI_GENERATE_DOCS when it builds documentation, so it gets swift-docc-plugin too
// (https://github.com/SwiftPackageIndex/SwiftPackageIndex-Server/issues/2336).
if isEnabled("SWIFT_HOMOMORPHIC_ENCRYPTION_ENABLE_DOCCPLUGIN") || isEnabled("SPI_GENERATE_DOCS") {
    package.dependencies += [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.1.0"),
    ]
}

// Minimum OS versions, constrained by Span support. SwiftPM ignores them on other platforms.
package.platforms = [
    .macOS("26.0"),
]
