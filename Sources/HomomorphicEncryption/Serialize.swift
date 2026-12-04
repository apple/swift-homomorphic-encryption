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

@usableFromInline
package enum Serialize {}

extension Serialize {
    @inlinable
    package static func serializePolysBufferSize(polyCount: Int, context: PolyContext<some ScalarType>,
                                                 skipLSBs: [Int] = []) -> Int
    {
        let skipLSBs = skipLSBs.isEmpty ? .init(repeating: 0, count: polyCount) : skipLSBs
        return skipLSBs.map { context.serializationByteCount(skipLSBs: $0) }
            .sum() + MemoryLayout<UInt16>.size
    }

    @inlinable
    package static func serializePolys<C, T>(
        _ polys: some Collection<PolyRq<T, some Any>>,
        to buffer: inout C,
        context: PolyContext<T>,
        skipLSBs: [Int] = []) throws
        where C: MutableCollection,
        C.Element == UInt8,
        C.Index == Int
    {
        let skipLSBs = skipLSBs.isEmpty ? .init(repeating: 0, count: polys.count) : skipLSBs
        let expectedBufferSize = serializePolysBufferSize(
            polyCount: polys.count,
            context: context,
            skipLSBs: skipLSBs)
        guard buffer.count >= expectedBufferSize else {
            throw HeError.serializationBufferSizeMismatch(
                polyContext: context,
                actual: buffer.count,
                expected: expectedBufferSize)
        }
        writePolys(polys, to: &buffer, context: context, skipLSBs: skipLSBs)
    }

    /// Serializes polynomials into a newly allocated buffer.
    ///
    /// Unlike ``serializePolys(_:to:context:skipLSBs:)``, this cannot fail: the buffer is allocated with the size
    /// required for `polys`, so there is no caller-supplied buffer whose size might not match.
    /// - Parameters:
    ///   - polys: Polynomials to serialize.
    ///   - context: Context for the polynomials.
    ///   - skipLSBs: How many least significant bits to skip for each polynomial.
    /// - Returns: The serialized polynomials.
    @inlinable
    static func serializePolys<T>(
        _ polys: some Collection<PolyRq<T, some Any>>,
        context: PolyContext<T>,
        skipLSBs: [Int] = []) -> [UInt8]
    {
        let skipLSBs = skipLSBs.isEmpty ? [Int](repeating: 0, count: polys.count) : skipLSBs
        var buffer = [UInt8](
            repeating: 0,
            count: serializePolysBufferSize(polyCount: polys.count, context: context, skipLSBs: skipLSBs))
        writePolys(polys, to: &buffer, context: context, skipLSBs: skipLSBs)
        return buffer
    }

    /// Writes serialized polynomials into a buffer known to be large enough.
    /// - Parameters:
    ///   - polys: Polynomials to serialize.
    ///   - buffer: Buffer to write into.
    ///   - context: Context for the polynomials.
    ///   - skipLSBs: How many least significant bits to skip for each polynomial. Must have one entry per polynomial.
    /// - Precondition: `buffer` must hold at least
    /// ``serializePolysBufferSize(polyCount:context:skipLSBs:)`` bytes, and `skipLSBs` must have one entry per
    /// polynomial. Callers are responsible for the size check, which is why this does not throw.
    @inlinable
    static func writePolys<C: MutableCollection, T>(
        _ polys: some Collection<PolyRq<T, some Any>>,
        to buffer: inout C,
        context: PolyContext<T>,
        skipLSBs: [Int])
        where C.Element == UInt8,
        C.Index == Int
    {
        assert(skipLSBs.count == polys.count)
        assert(buffer.count >= serializePolysBufferSize(
            polyCount: polys.count,
            context: context,
            skipLSBs: skipLSBs))
        var offset = buffer.startIndex
        let polyCount = UInt16(polys.count)
        buffer[offset] = UInt8(truncatingIfNeeded: polyCount)
        buffer.formIndex(after: &offset)
        buffer[offset] = UInt8(truncatingIfNeeded: polyCount >> UInt8.bitWidth)
        buffer.formIndex(after: &offset)

        let serialized = zip(polys, skipLSBs).flatMap { poly, skipLSBs in
            poly.serialize(skipLSBs: skipLSBs)
        }
        _ = serialized.withUnsafeBytes { srcBuffer in
            buffer[offset...].withContiguousMutableStorageIfAvailable { dstBuffer in
                // safe because we know the addresses are not nil
                // swiftlint:disable:next force_unwrapping
                memcpy(dstBuffer.baseAddress!, srcBuffer.baseAddress!, serialized.count)
            }
        }
    }

    @inlinable
    package static func deserializePolys<C, T, F>(from buffer: C,
                                                  context: PolyContext<T>,
                                                  skipLSBs: [Int] = []) throws -> [PolyRq<T, F>]
        where C: Collection, C.Element == UInt8, C.Index == Int
    {
        guard buffer.count >= MemoryLayout<UInt16>.size else {
            throw HeError.serializationBufferSizeMismatch(polyContext: context, actual: buffer.count, expected: 2)
        }
        var offset = buffer.startIndex
        var polyCountU16: UInt16 = 0

        polyCountU16 |= UInt16(buffer[offset])
        buffer.formIndex(after: &offset)
        polyCountU16 |= (UInt16(buffer[offset]) << UInt8.bitWidth)
        buffer.formIndex(after: &offset)

        let polyCount = Int(polyCountU16)
        let skipLSBs = skipLSBs.isEmpty ? .init(repeating: 0, count: polyCount) : skipLSBs
        // `polyCount` and `skipLSBs` come from separate, independently attacker-controlled parts of the
        // serialization, so reconcile them before indexing `skipLSBs` with a poly index.
        guard skipLSBs.count == polyCount else {
            throw HeError.serializedPolyCountMismatch(actual: polyCount, expected: skipLSBs.count)
        }
        // A `skipLSBs` beyond a coefficient's bit width yields a negative serialization byte count, so validate
        // every entry before computing any byte count from `skipLSBs`.
        for skipLSB in skipLSBs {
            try context.validate(skipLSBs: skipLSB)
        }
        let expectedBufferSize = serializePolysBufferSize(polyCount: polyCount, context: context, skipLSBs: skipLSBs)
        guard buffer.count == expectedBufferSize else {
            throw HeError.serializedBufferSizeMismatch(
                polyContext: context,
                actual: buffer.count,
                expected: expectedBufferSize)
        }
        var polys: [PolyRq<T, F>] = .init(repeating: PolyRq<T, F>.zero(context: context), count: polyCount)
        for index in polys.indices {
            try polys[index].load(from: buffer[offset...], skipLSBs: skipLSBs[index])
            offset += context.serializationByteCount(skipLSBs: skipLSBs[index])
        }
        return polys
    }
}
