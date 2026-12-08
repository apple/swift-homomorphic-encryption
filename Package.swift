// swift-tools-version: 6.3
// The swift-tools-version declares the minimum version of Swift required to build this package.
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

let librarySettings: [SwiftSetting] = []

let executableSettings: [SwiftSetting] =
    librarySettings +
    [.unsafeFlags(["-cross-module-optimization"], .when(configuration: .release))]

let benchmarkSettings: [SwiftSetting] = [.unsafeFlags(["-cross-module-optimization"], .when(configuration: .release))]

/// The NTT for 32-bit moduli below 2^30 runs on a SIMD kernel, in Swift over intrinsics: NEON on arm64 from degree 16
/// in every build, and with this opt-in trait AVX2 (the `NttAvx2` target) on x86_64 CPUs with AVX2 from degree 64. The
/// AVX2 kernel needs the unsafe flag in `nttAvx2Settings`, so it stays behind the trait. Other targets keep the Swift
/// NTT.
let simdNttTrait = "SimdNtt"

/// With the trait, `NttAvx2` is compiled for AVX2 throughout. Swift has no per-function target attribute in the
/// supported compilers, so the clang target feature its intrinsics need is set for the whole module, and callers check
/// the CPU before calling into it.
///
/// SwiftPM cannot condition a setting on the architecture, so the flag reaches arm64 builds too. It therefore goes to
/// clang's frontend as a target feature rather than as `-mavx2`, which clang refuses outright for arm64 targets. On
/// arm64, with the trait, LLVM prints that `+avx2` is not a recognized feature and ignores it; the module's sources are
/// empty there.
let nttAvx2Settings: [SwiftSetting] = [
    .unsafeFlags(
        ["-Xcc", "-Xclang", "-Xcc", "-target-feature", "-Xcc", "-Xclang", "-Xcc", "+avx2"],
        .when(traits: [simdNttTrait])),
]

let package = Package(
    name: "swift-homomorphic-encryption",
    products: [
        // Products define the executables and libraries a package produces, making them visible to other packages.
        .library(
            name: "ModularArithmetic",
            targets: ["ModularArithmetic"]),
        .library(
            name: "HomomorphicEncryption",
            targets: ["HomomorphicEncryption"]),
        .library(
            name: "HomomorphicEncryptionProtobuf",
            targets: ["HomomorphicEncryptionProtobuf"]),
        .library(
            name: "PrivateInformationRetrieval",
            targets: ["PrivateInformationRetrieval"]),
        .library(
            name: "PrivateInformationRetrievalProtobuf",
            targets: ["PrivateInformationRetrievalProtobuf"]),
        .library(
            name: "PrivateNearestNeighborSearch",
            targets: ["PrivateNearestNeighborSearch"]),
        .library(
            name: "PrivateNearestNeighborSearchProtobuf",
            targets: ["PrivateNearestNeighborSearchProtobuf"]),
        .library(name: "ApplicationProtobuf", targets: ["ApplicationProtobuf"]),
        .library(name: "_TestUtilities", targets: ["_TestUtilities"]),
        .executable(name: "PIRGenerateDatabase", targets: ["PIRGenerateDatabase"]),
        .executable(name: "PIRProcessDatabase", targets: ["PIRProcessDatabase"]),
        .executable(name: "PIRShardDatabase", targets: ["PIRShardDatabase"]),
        .executable(name: "PNNSGenerateDatabase", targets: ["PNNSGenerateDatabase"]),
        .executable(name: "PNNSProcessDatabase", targets: ["PNNSProcessDatabase"]),
    ],
    traits: [
        .trait(
            name: simdNttTrait,
            description: """
                Run the NTT for 32-bit moduli below 2^30 on the AVX2 kernel, in Swift over intrinsics, on x86_64 CPUs \
                with AVX2 from degree 64. arm64 runs the NEON kernel from degree 16 with or without the trait. Other \
                targets, CPUs and degrees keep the Swift NTT.
                """),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-algorithms", from: "1.2.0"),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.2.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.10.0"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-numerics", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-protobuf", from: "1.31.1"), // Keep version in sync with README
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.1.0"),
    ],
    targets: [
        // Targets are the basic building blocks of a package, defining a module or a test suite.
        // Targets can depend on other targets in this package and products from dependencies.
        .target(
            name: "ModularArithmetic",
            dependencies: [],
            swiftSettings: librarySettings),
        .target(
            name: "CUtil",
            dependencies: [],
            path: "Sources/CUtil",
            sources: ["cpu_features.c", "zeroize.c"],
            publicHeadersPath: "."),
        .target(
            name: "NttAvx2",
            dependencies: ["ModularArithmetic"],
            swiftSettings: librarySettings + nttAvx2Settings),
        .target(
            name: "HomomorphicEncryption",
            dependencies: [
                .product(name: "Algorithms", package: "swift-algorithms"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                "CUtil",
                "ModularArithmetic",
                "NttAvx2",
            ],
            swiftSettings: librarySettings),
        .target(
            name: "HomomorphicEncryptionProtobuf",
            dependencies: ["HomomorphicEncryption",
                           .product(name: "SwiftProtobuf", package: "swift-protobuf")],
            exclude: ["generated/README.md"],
            swiftSettings: librarySettings),
        .target(
            name: "PrivateInformationRetrieval",
            dependencies: ["HomomorphicEncryption",
                           .product(name: "Numerics", package: "swift-numerics")],
            swiftSettings: librarySettings),
        .target(
            name: "PrivateInformationRetrievalProtobuf",
            dependencies: ["PrivateInformationRetrieval",
                           "HomomorphicEncryption",
                           "HomomorphicEncryptionProtobuf",
                           .product(name: "SwiftProtobuf", package: "swift-protobuf")],
            exclude: ["generated/README.md", "protobuf_module_mappings.txtpb"],
            swiftSettings: librarySettings),
        .target(
            name: "PrivateNearestNeighborSearch",
            dependencies: [
                .product(name: "Algorithms", package: "swift-algorithms"),
                "HomomorphicEncryption",
            ],
            swiftSettings: librarySettings),
        .target(
            name: "PrivateNearestNeighborSearchProtobuf",
            dependencies: ["PrivateNearestNeighborSearch",
                           "HomomorphicEncryption",
                           "HomomorphicEncryptionProtobuf",
                           .product(name: "SwiftProtobuf", package: "swift-protobuf")],
            exclude: ["generated/README.md", "protobuf_module_mappings.txtpb"],
            swiftSettings: librarySettings),
        .target(
            name: "ApplicationProtobuf",
            dependencies: ["HomomorphicEncryptionProtobuf",
                           "PrivateInformationRetrieval",
                           "PrivateNearestNeighborSearch",
                           .product(name: "SwiftProtobuf", package: "swift-protobuf")],
            exclude: ["generated/README.md", "protobuf_module_mappings.txtpb"],
            swiftSettings: librarySettings),
        .target(
            name: "_TestUtilities",
            dependencies: [
                "HomomorphicEncryption",
                "PrivateInformationRetrieval",
                "PrivateNearestNeighborSearch",
                .product(name: "Numerics", package: "swift-numerics"),
            ],
            path: "Sources/TestUtilities",
            swiftSettings: librarySettings),
        .executableTarget(
            name: "PIRGenerateDatabase",
            dependencies: [
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
                "HomomorphicEncryption",
                "PrivateInformationRetrievalProtobuf",
            ],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PIRProcessDatabase",
            dependencies: [
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
                "HomomorphicEncryptionProtobuf",
                "PrivateInformationRetrievalProtobuf",
                "HomomorphicEncryption",
                .product(name: "Logging", package: "swift-log"),
            ],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PIRShardDatabase",
            dependencies: [
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
                "HomomorphicEncryption",
                "PrivateInformationRetrievalProtobuf",
            ],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PNNSGenerateDatabase",
            dependencies: [
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
                "HomomorphicEncryption",
                "PrivateNearestNeighborSearchProtobuf",
            ],
            swiftSettings: executableSettings),
        .executableTarget(
            name: "PNNSProcessDatabase",
            dependencies: [
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
                "HomomorphicEncryptionProtobuf",
                "PrivateNearestNeighborSearchProtobuf",
                "HomomorphicEncryption",
                .product(name: "Logging", package: "swift-log"),
            ],
            swiftSettings: executableSettings),
        .testTarget(
            name: "HomomorphicEncryptionTests",
            dependencies: [
                "HomomorphicEncryption", "_TestUtilities",
                .product(name: "Numerics", package: "swift-numerics"),
            ], swiftSettings: executableSettings),
        .testTarget(
            name: "HomomorphicEncryptionProtobufTests",
            dependencies: [
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "_TestUtilities",
            ], swiftSettings: executableSettings),
        .testTarget(
            name: "PIRGenerateDatabaseTests",
            dependencies: ["PIRGenerateDatabase",
                           "_TestUtilities",
                           .product(name: "Numerics", package: "swift-numerics")], swiftSettings: executableSettings),
        .testTarget(
            name: "PIRProcessDatabaseTests",
            dependencies: ["PIRProcessDatabase",
                           "_TestUtilities",
                           .product(name: "Numerics", package: "swift-numerics")], swiftSettings: executableSettings),
        .testTarget(
            name: "PrivateInformationRetrievalTests",
            dependencies: [
                "PrivateInformationRetrieval", "_TestUtilities",
                .product(name: "Numerics", package: "swift-numerics"),
            ], swiftSettings: executableSettings),
        .testTarget(
            name: "PrivateInformationRetrievalProtobufTests",
            dependencies: [
                "PrivateInformationRetrieval",
                "PrivateInformationRetrievalProtobuf",
                "_TestUtilities",
            ], swiftSettings: executableSettings),
        .testTarget(
            name: "PrivateNearestNeighborSearchTests",
            dependencies: [
                "PrivateNearestNeighborSearch", "HomomorphicEncryption", "_TestUtilities",
            ], swiftSettings: executableSettings),
        .testTarget(
            name: "PrivateNearestNeighborSearchProtobufTests",
            dependencies: [
                "PrivateNearestNeighborSearch",
                "PrivateNearestNeighborSearchProtobuf",
            ], swiftSettings: executableSettings),
        .testTarget(
            name: "ApplicationProtobufTests",
            dependencies: [
                "ApplicationProtobuf",
                "HomomorphicEncryptionProtobuf",
                "PrivateNearestNeighborSearch",
                "PrivateInformationRetrieval",
                "_TestUtilities",
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ], swiftSettings: executableSettings),
    ])

// MARK: - Benchmarks

var enableBenchmarking: Bool {
    let benchmarkFlags = "SWIFT_HOMOMORPHIC_ENCRYPTION_ENABLE_BENCHMARKING"
    if let flag = ProcessInfo.processInfo.environment[benchmarkFlags], flag == "1" {
        return true
    }
    return false
}

if enableBenchmarking {
    print("Enabling benchmarking")
    package.dependencies += [
        .package(url: "https://github.com/ordo-one/benchmark", .upToNextMajor(from: "1.4.0")),
    ]
    package.products += [.library(name: "_BenchmarkUtilities", targets: ["_BenchmarkUtilities"])]
    package.targets += [
        .target(
            name: "_BenchmarkUtilities",
            dependencies: [
                .product(name: "Benchmark", package: "benchmark"),
                "HomomorphicEncryption",
                "HomomorphicEncryptionProtobuf",
                "PrivateInformationRetrieval",
                "PrivateInformationRetrievalProtobuf",
                "PrivateNearestNeighborSearch",
                "PrivateNearestNeighborSearchProtobuf",
            ],
            path: "Sources/BenchmarkUtilities",
            swiftSettings: benchmarkSettings),
        .executableTarget(
            name: "PolyBenchmark",
            dependencies: [
                .product(name: "Benchmark", package: "benchmark"),
                "HomomorphicEncryption",
            ],
            path: "Benchmarks/PolyBenchmark",
            swiftSettings: benchmarkSettings,
            plugins: [
                .plugin(name: "BenchmarkPlugin", package: "benchmark"),
            ]),
        .executableTarget(
            name: "RlweBenchmark",
            dependencies: [
                .product(name: "Benchmark", package: "benchmark"),
                "HomomorphicEncryption",
            ],
            path: "Benchmarks/RlweBenchmark",
            swiftSettings: benchmarkSettings,
            plugins: [
                .plugin(name: "BenchmarkPlugin", package: "benchmark"),
            ]),
        .executableTarget(
            name: "PIRBenchmark",
            dependencies: [
                .product(name: "Benchmark", package: "benchmark"),
                "HomomorphicEncryption",
                "_BenchmarkUtilities",
            ],
            path: "Benchmarks/PrivateInformationRetrievalBenchmark",
            swiftSettings: benchmarkSettings,
            plugins: [
                .plugin(name: "BenchmarkPlugin", package: "benchmark"),
            ]),
        .executableTarget(
            name: "PNNSBenchmark",
            dependencies: [
                .product(name: "Benchmark", package: "benchmark"),
                "HomomorphicEncryption",
                "_BenchmarkUtilities",
            ],
            path: "Benchmarks/PrivateNearestNeighborSearchBenchmark",
            swiftSettings: benchmarkSettings,
            plugins: [
                .plugin(name: "BenchmarkPlugin", package: "benchmark"),
            ]),
        .executableTarget(
            name: "SerializationBenchmark",
            dependencies: [
                .product(name: "Benchmark", package: "benchmark"),
                "HomomorphicEncryption",
                "PrivateInformationRetrieval",
                "_BenchmarkUtilities",
            ],
            path: "Benchmarks/SerializationBenchmark",
            swiftSettings: benchmarkSettings,
            plugins: [
                .plugin(name: "BenchmarkPlugin", package: "benchmark"),
            ]),
    ]
}

// Set the minimum macOS version for the package
#if canImport(Darwin)
package.platforms = [
    .macOS(.v26), // Constrained by use of Span
]
#endif
