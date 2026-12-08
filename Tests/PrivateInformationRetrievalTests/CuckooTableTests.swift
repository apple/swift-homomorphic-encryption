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
@testable import PrivateInformationRetrieval
import Testing

@Suite
struct CuckooTableTests {
    /// FNV-1a over every serialized bucket, each followed by a separator, and the bucket count.
    private static func fingerprint(_ table: CuckooTable) throws -> String {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for bucket in try table.serializeBuckets() {
            for byte in bucket + [0xFF] {
                hash = (hash ^ UInt64(byte)) &* 0x0000_0100_0000_01B3
            }
        }
        return "\(table.buckets.count):\(String(hash, radix: 16))"
    }

    /// Tables for a mixed-size database under configurations that force evictions, expansions, and slot limits.
    private static func fingerprints() throws -> [String] {
        var result: [String] = []
        for seed in UInt64(0)..<2 {
            var rng = TestRng(counter: seed)
            let database = PirTestUtils.randomKeywordPirDatabase(rowCount: 300, valueSize: 1, using: &rng)
                + PirTestUtils.randomKeywordPirDatabase(rowCount: 30, valueSize: 21, using: &rng)
            for multipleTables in [false, true] {
                let configs = try [
                    CuckooTableConfig(
                        hashFunctionCount: 2, maxEvictionCount: 100,
                        maxSerializedBucketSize: HashBucket.serializedSize(singleValueSize: 21),
                        bucketCount: .allowExpansion(expansionFactor: 1.1, targetLoadFactor: 0.9),
                        multipleTables: multipleTables),
                    CuckooTableConfig(
                        hashFunctionCount: 3, maxEvictionCount: 5,
                        maxSerializedBucketSize: HashBucket.serializedSize(values: database.prefix(3).map(\.value)),
                        bucketCount: .allowExpansion(expansionFactor: 1.01, targetLoadFactor: 0.99),
                        multipleTables: multipleTables),
                    CuckooTableConfig(
                        hashFunctionCount: 2, maxEvictionCount: 100, maxSerializedBucketSize: 5000,
                        bucketCount: .allowExpansion(expansionFactor: 1.1, targetLoadFactor: 0.9),
                        multipleTables: multipleTables, slotCount: 7),
                ]
                for config in configs {
                    let table = try CuckooTable(config: config, database: database, using: TestRng(counter: seed))
                    try result.append(fingerprint(table))
                }
            }
        }
        return result
    }

    @Test
    func cuckooTableEntries() throws {
        let valueSize = 100
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(
            rowCount: 1000,
            valueSize: valueSize)
        let config = try PirTestUtils.testCuckooTableConfig(maxSerializedBucketSize: 4 * valueSize)

        let cuckooTable = try CuckooTable(config: config, database: testDatabase)
        #expect(cuckooTable.entryCount == testDatabase.count)

        for entry in testDatabase {
            let indices = HashKeyword.hashIndices(
                keyword: entry.keyword,
                bucketCount: cuckooTable.bucketsPerTable,
                hashFunctionCount: config.hashFunctionCount).enumerated()
            var foundEntry = false
            for (tableIndex, hashIndex) in indices {
                let tableEntries = cuckooTable.buckets[cuckooTable.index(tableIndex: tableIndex, index: hashIndex)]
                for tableEntry in tableEntries {
                    if foundEntry {
                        #expect(tableEntry.keyword != entry.keyword)
                    } else {
                        if tableEntry.keyword == entry.keyword {
                            #expect(tableEntry.value == entry.value)
                            foundEntry = true
                        }
                    }
                }
            }
            #expect(foundEntry)
            #expect(cuckooTable[entry.keyword] == entry.value)
        }
    }

    @Test
    func reproduceCuckooTable() throws {
        let valueSize = 10
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 1000, valueSize: valueSize)
        let config = try PirTestUtils.testCuckooTableConfig(maxSerializedBucketSize: valueSize * 5)
        let rng1 = TestRng(counter: 0)
        let rng2 = TestRng(counter: 0)

        let cuckooTable1 = try CuckooTable(config: config, database: testDatabase, using: rng1)
        let cuckooTable2 = try CuckooTable(config: config, database: testDatabase, using: rng2)
        #expect(try cuckooTable1.serializeBuckets() == cuckooTable2.serializeBuckets())
    }

    @Test
    func summarize() throws {
        var rng = TestRng(counter: 1)
        let valueSize = 10
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 100, valueSize: valueSize, using: &rng)

        let config = try CuckooTableConfig(
            hashFunctionCount: 2,
            maxEvictionCount: 100,
            maxSerializedBucketSize: valueSize * 5,
            bucketCount:
            .allowExpansion(
                expansionFactor: 1.1,
                targetLoadFactor: 0.9))

        let cuckooTable = try CuckooTable(config: config, database: testDatabase, using: rng)
        let summary = CuckooTable.CuckooTableInformation(
            entryCount: 100,
            bucketCount: 80,
            emptyBucketCount: 18,
            loadFactor: 0.52)
        #expect(try cuckooTable.summarize() == summary)
    }

    @Test
    func cuckooTableLargestSerializedBucketSize() throws {
        let valueSize = 10
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 1000, valueSize: valueSize)
        let config = try CuckooTableConfig(
            hashFunctionCount: 2,
            maxEvictionCount: 20,
            maxSerializedBucketSize: 5 * valueSize,
            bucketCount: .allowExpansion(expansionFactor: 1.1, targetLoadFactor: 0.9))
        let rng = TestRng(counter: 0)
        let cuckooTable = try CuckooTable(config: config, database: testDatabase, using: rng)

        let maxSerializedBucketSize = try cuckooTable.maxSerializedBucketSize()
        #expect(try cuckooTable.serializeBuckets().count <= maxSerializedBucketSize * cuckooTable.buckets.count)

        let bucketSizes = try cuckooTable.buckets.map { bucket in try bucket.serializedSize() }
        #expect(bucketSizes.contains(maxSerializedBucketSize))
    }

    @Test
    func cuckooTableFixedSize() throws {
        var rng = TestRng(counter: 0)
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 100, valueSize: 10, using: &rng)
        let maxSerializedBucketSize = 50
        let cuckooConfig = try {
            // use a smaller load factor, to ensure the fixed size is possible
            let config = try CuckooTableConfig(hashFunctionCount: 2,
                                               maxEvictionCount: 100,
                                               maxSerializedBucketSize: maxSerializedBucketSize,
                                               bucketCount:
                                               .allowExpansion(expansionFactor: 1.1, targetLoadFactor: 0.5))
            let cuckooTable = try CuckooTable(config: config, database: testDatabase, using: rng)
            return try config.freezingTableSize(
                maxSerializedBucketSize: cuckooTable.maxSerializedBucketSize(),
                bucketCount: cuckooTable.buckets.count)
        }()
        let cuckooTable = try CuckooTable(config: cuckooConfig, database: testDatabase, using: rng)
        #expect(try cuckooTable.maxSerializedBucketSize() <= maxSerializedBucketSize)
        switch cuckooConfig.bucketCount {
        case let .fixedSize(bucketCount: bucketCount):
            #expect(cuckooTable.buckets.count == bucketCount)
        default:
            Issue.record("Cuckoo config was not fixed size")
        }
    }

    @Test
    func cuckooTableSmallSlotCount() throws {
        let valueSize = 10
        let slotCount = 7
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 1000, valueSize: valueSize)
        let config = try CuckooTableConfig(
            hashFunctionCount: 2,
            maxEvictionCount: 100,
            maxSerializedBucketSize: 5000, // large value to limit based on number of slots
            bucketCount: .allowExpansion(expansionFactor: 1.1, targetLoadFactor: 0.9),
            slotCount: slotCount)
        let rng = TestRng(counter: 0)

        let cuckooTable = try CuckooTable(config: config, database: testDatabase, using: rng)
        for bucket in cuckooTable.buckets {
            #expect(bucket.slots.count <= slotCount)
        }
    }

    /// Small values crowd out large ones, so some large values can't be placed by swapping out a single entry;
    /// those must still end up in the table after expansion rather than being dropped.
    @Test(arguments: 0..<10)
    func mixedValueSizesKeepEveryEntry(seed: UInt64) throws {
        var rng = TestRng(counter: seed)
        let smallValueSize = 1
        let largeValueSize = 21
        let database = PirTestUtils.randomKeywordPirDatabase(rowCount: 300, valueSize: smallValueSize, using: &rng)
            + PirTestUtils.randomKeywordPirDatabase(rowCount: 30, valueSize: largeValueSize, using: &rng)
        let config = try CuckooTableConfig(
            hashFunctionCount: 2,
            maxEvictionCount: 100,
            maxSerializedBucketSize: HashBucket.serializedSize(singleValueSize: largeValueSize),
            bucketCount: .allowExpansion(expansionFactor: 1.1, targetLoadFactor: 0.9))

        let cuckooTable = try CuckooTable(config: config, database: database, using: rng)
        #expect(cuckooTable.entryCount == database.count, "every inserted pair is stored")
        for pair in database {
            #expect(cuckooTable[pair.keyword] == pair.value, "every inserted keyword is retrievable")
        }
    }

    /// Insertion is bounded by `maxEvictionCount` rather than recursing once per eviction,
    /// so a large eviction budget can't exhaust the stack.
    @Test
    func largeMaxEvictionCountDoesNotExhaustStack() throws {
        let valueSize = 10
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 100, valueSize: valueSize)
        let config = try CuckooTableConfig(
            hashFunctionCount: 2,
            maxEvictionCount: 100_000,
            maxSerializedBucketSize: HashBucket.serializedSize(singleValueSize: valueSize),
            bucketCount: .fixedSize(bucketCount: 10))

        #expect(throws: PirError.self) {
            try CuckooTable(config: config, database: testDatabase)
        }
    }

    /// Each expansion is reported as one `expandingTable`/`finishedExpandingTable` pair;
    /// re-inserting entries during an expansion never starts a nested expansion.
    @Test(arguments: 0..<10)
    func expansionsDoNotNest(seed: UInt64) throws {
        var rng = TestRng(counter: seed)
        let valueSize = 10
        let testDatabase = PirTestUtils.randomKeywordPirDatabase(rowCount: 500, valueSize: valueSize, using: &rng)
        let config = try CuckooTableConfig(
            hashFunctionCount: 2,
            maxEvictionCount: 5,
            maxSerializedBucketSize: HashBucket.serializedSize(values: testDatabase.prefix(2).map(\.value)),
            bucketCount: .allowExpansion(expansionFactor: 1.01, targetLoadFactor: 0.99))

        var expansionDepth = 0
        var maxExpansionDepth = 0
        var expansionCount = 0
        let cuckooTable = try CuckooTable(config: config, database: testDatabase, onEvent: { event in
            switch event {
            case .expandingTable:
                expansionDepth += 1
                expansionCount += 1
                maxExpansionDepth = max(maxExpansionDepth, expansionDepth)
            case .finishedExpandingTable:
                expansionDepth -= 1
            default:
                break
            }
        }, using: rng)

        #expect(expansionCount > 0, "the test configuration forces at least one expansion")
        #expect(maxExpansionDepth == 1, "expansions never nest")
        #expect(expansionDepth == 0, "every expansion finishes")
        #expect(cuckooTable.entryCount == testDatabase.count, "every inserted pair is stored")
    }

    /// An entry caches its keyword hash and candidate indices, and recomputes the indices for another bucket count.
    @Test
    func entryCachesCandidateIndices() {
        let pair = KeywordValuePair(keyword: Array("keyword".utf8), value: [1, 2, 3])
        let hashFunctionCount = 3
        let entry = CuckooBucketEntry(keywordValuePair: pair, bucketCount: 97, hashFunctionCount: hashFunctionCount)
        #expect(entry.keywordHash == HashKeyword.hash(keyword: pair.keyword))
        #expect(entry.indices(bucketCount: 97, hashFunctionCount: hashFunctionCount)
            == HashKeyword.hashIndices(keyword: pair.keyword, bucketCount: 97, hashFunctionCount: hashFunctionCount))
        for bucketCount in [1, 13, 1000] {
            let expected = HashKeyword.hashIndices(
                keyword: pair.keyword,
                bucketCount: bucketCount,
                hashFunctionCount: hashFunctionCount)
            #expect(entry.indices(bucketCount: bucketCount, hashFunctionCount: hashFunctionCount) == expected)
            let rehomed = entry.rehomed(bucketCount: bucketCount, hashFunctionCount: hashFunctionCount)
            #expect(rehomed.candidateIndices == expected)
            #expect(rehomed.keywordHash == entry.keywordHash)
        }
    }

    /// The size checks for inserting and swapping into a bucket agree with the bucket's full serialized size.
    @Test(arguments: 0..<5)
    func sizeChecksMatchSerializedSize(seed: UInt64) throws {
        var rng = SeededTestRng(seed: seed)
        let trialCount = 50
        let bucketCount = 8
        let slotCount = 5
        // One more entry than fits, so some buckets are full.
        let maxEntryCount = slotCount + 1
        let maxValueSize = 40
        let minBucketSize = HashBucket.serializedSize(singleValueSize: 0)
        let maxBucketSize = 200
        for _ in 0..<trialCount {
            let valueSizes = (0..<Int.random(in: 0...maxEntryCount, using: &rng)).map { _ in
                Int.random(in: 0...maxValueSize, using: &rng)
            }
            let entries = valueSizes.enumerated().map { index, size in
                CuckooBucketEntry(
                    keywordValuePair: KeywordValuePair(
                        keyword: [UInt8(index)],
                        value: [UInt8](repeating: 1, count: size)),
                    bucketCount: bucketCount,
                    hashFunctionCount: 2)
            }
            let bucket = CuckooBucket(slots: entries)
            let newValue = [UInt8](repeating: 2, count: Int.random(in: 0...maxValueSize, using: &rng))
            let config = try CuckooTableConfig(
                hashFunctionCount: 2,
                maxEvictionCount: 10,
                maxSerializedBucketSize: Int.random(in: minBucketSize...maxBucketSize, using: &rng),
                bucketCount: .fixedSize(bucketCount: bucketCount),
                slotCount: slotCount)
            // The byte count of an actually serialized bucket, independent of the size arithmetic under test.
            func serializedByteCount(_ pairs: [KeywordValuePair]) throws -> Int {
                try HashBucket(slots: pairs).serialize().count
            }
            let pairs = entries.map(\.keywordValuePair)
            let newPair = KeywordValuePair(keyword: [UInt8.max], value: newValue)
            let canInsert = try pairs.count < config.slotCount
                && serializedByteCount(pairs + [newPair]) <= config.maxSerializedBucketSize
            #expect(bucket.canInsert(value: newValue, with: config) == canInsert)
            let swapIndices = try pairs.indices.filter { swapIndex in
                var swapped = pairs
                swapped[swapIndex] = newPair
                return try serializedByteCount(swapped) <= config.maxSerializedBucketSize
            }
            #expect(bucket.swapIndices(newValue: newValue, with: config) == swapIndices)
        }
    }

    /// For a given random number generator, the cuckoo table is part of the processed database's layout, so its
    /// construction must not change. These fingerprints of the serialized tables come from release 1.1.
    @Test
    func tablesMatchPinnedFingerprints() throws {
        let expected = [
            "577:663d8977f47606f4",
            "228:1b84593e71a5113b",
            "77:a657bb9d9d3d904a",
            "448:1f8f0cc41d2a4bb9",
            "216:e9f03e81d4f0fe05",
            "60:446267a2b0596599",
            "769:c1968353bc5bcdab",
            "201:250211e7afbc1753",
            "77:ef995d6e9f52e4a5",
            "448:7c3d5723cc16e66",
            "198:83202fda6ffe9942",
            "66:877989779cde873c",
        ]
        #expect(try Self.fingerprints() == expected)
    }
}
