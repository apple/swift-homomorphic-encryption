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
struct HashBucketTests {
    private let rawBucket: [UInt8] = [3, 24, 95, 141, 179, 34, 113, 254, 37, 5,
                                      0, 87, 111, 114, 108, 100, 82, 117, 17, 222,
                                      175, 220, 211, 74, 6, 0, 77, 97, 97, 105, 108,
                                      109, 192, 21, 173, 109, 218, 248, 187, 80, 8,
                                      0, 68, 97, 114, 107, 110, 101, 115, 115]

    private func getTestEntry() -> HashBucket.HashBucketEntry {
        let size = Int.random(in: 1...100)
        let randomData = PirTestUtils.generateRandomBytes(size: size)

        return HashBucket.HashBucketEntry(keywordHash: UInt64.random(in: UInt64.min...UInt64.max), value: randomData)
    }

    private func getTestBucket() -> HashBucket {
        let count = Int.random(in: 1...10)
        return HashBucket(slots: (0..<count).map { _ in getTestEntry() })
    }

    @Test
    func serialization() throws {
        let testBucket = getTestBucket()
        let serialized = try testBucket.serialize()
        let deserialized = try HashBucket(deserialize: serialized)
        #expect(testBucket == deserialized)
    }

    @Test
    func serializationError() throws {
        let size = Int(UInt16.max) + 1
        let randomData = PirTestUtils.generateRandomBytes(size: size)
        let testBucket = HashBucket.HashBucketEntry(
            keywordHash: UInt64.random(in: UInt64.min...UInt64.max),
            value: randomData)
        #expect(
            throws: PirError.invalidHashBucketEntryValueSize(maxSize: Int(HashBucket.HashBucketEntry.maxValueSize)))
        {
            try testBucket.serialize()
        }
    }

    @Test
    func hashBucketEntrySerializationSize() throws {
        let testBucketEntry = getTestEntry()
        let serialized = try testBucketEntry.serialize()
        #expect(serialized.count == HashBucket.HashBucketEntry.serializedSize(valueSize: testBucketEntry.value.count))
    }

    @Test
    func hashBucketSerializationSize() throws {
        let testBucket = getTestBucket()
        let serialized = try testBucket.serialize()
        #expect(serialized.count == HashBucket.serializedSize(values: testBucket.slots.map { slot in slot.value }))
    }

    @Test
    func hashIndices() {
        #expect(HashKeyword.hashIndices(keyword: [0, 1, 2, 3], bucketCount: 8, hashFunctionCount: 3) == [7, 3, 0])
        let indices = [1989, 1767, 1260, 242, 1122]
        #expect(HashKeyword.hashIndices(keyword: [3, 2, 1, 0], bucketCount: 2048, hashFunctionCount: 5) == indices)
    }

    @Test
    func bucketDeserialization() throws {
        let bucket = try HashBucket(deserialize: rawBucket)
        #expect(bucket.find(keyword: [UInt8]("Hello".utf8)) == [UInt8]("World".utf8))
        #expect(bucket.find(keyword: [UInt8]("Goodbye".utf8)) == [UInt8]("Darkness".utf8))
        #expect(bucket.slots.count == 3)
    }

    /// Bucket indices are part of the processed database, so hashing must not change: these known answers come from
    /// the incremental-hasher implementation that the one-shot hash replaced.
    @Test
    func indexFromHashKnownAnswers() {
        struct KnownAnswer {
            let keywordHash: UInt64
            let bucketCount: Int
            let indices: [Int]
        }
        let knownAnswers = [
            KnownAnswer(keywordHash: 0, bucketCount: 1, indices: [0, 0, 0, 0]),
            KnownAnswer(keywordHash: 1, bucketCount: 7, indices: [2, 5, 5, 1]),
            KnownAnswer(keywordHash: 0x0123_4567_89AB_CDEF, bucketCount: 1000, indices: [235, 82, 233, 817]),
            KnownAnswer(keywordHash: .max, bucketCount: 65537, indices: [43681, 23632, 6602, 38394]),
        ]
        for answer in knownAnswers {
            let indices = (0..<4).map { counter in
                HashKeyword.indexFromHash(
                    keywordHash: answer.keywordHash,
                    bucketCount: answer.bucketCount,
                    counter: UInt8(counter))
            }
            #expect(indices == answer.indices, "keyword hash \(answer.keywordHash)")
        }
    }

    /// Hashing a keyword, and its candidate indices from either the keyword or its hash, match known answers.
    @Test
    func hashIndicesKnownAnswers() {
        struct KnownAnswer {
            let keyword: [UInt8]
            let keywordHash: UInt64
            let indices: [Int]
        }
        let knownAnswers = [
            KnownAnswer(keyword: [], keywordHash: 1_449_310_910_991_872_227, indices: [4, 43, 33]),
            KnownAnswer(keyword: [0], keywordHash: 10_987_292_151_339_758_702, indices: [75, 64, 60]),
            KnownAnswer(keyword: [1, 2, 3], keywordHash: 5_317_555_933_983_313_923, indices: [18, 44, 40]),
            KnownAnswer(keyword: Array("keyword".utf8), keywordHash: 4_539_553_008_481_522_134, indices: [57, 47, 80]),
        ]
        for answer in knownAnswers {
            #expect(HashKeyword.hash(keyword: answer.keyword) == answer.keywordHash)
            #expect(HashKeyword.hashIndices(keyword: answer.keyword, bucketCount: 97, hashFunctionCount: 3)
                == answer.indices)
            #expect(HashKeyword.hashIndices(keywordHash: answer.keywordHash, bucketCount: 97, hashFunctionCount: 3)
                == answer.indices)
        }
    }
}
