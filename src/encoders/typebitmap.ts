// Copyright (c) 2018-2025, Brandon Lehmann <brandonlehmann@gmail.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

import type { Reader, Writer } from '@gibme/bytepack';
import {
    DNS_MAX_TYPE_BITMAP_WINDOW_EXCLUSIVE,
    DNS_MIN_TYPE_BITMAP_LENGTH,
    DNS_MAX_TYPE_BITMAP_LENGTH,
    DNS_PSEUDO_RTYPES,
    ValidationErrors
} from '../constants/validation';
import { RType, type RTYPE } from '../types/rtype';
import { validateBufferLength, validateRange } from '../utils/validation';

/**
 * Encoder for NSEC/NSEC3 type bitmaps as defined in RFC 4034 Section 4.1.2.
 *
 * The bitmap is a SET of DNS record types present at a given owner name.
 * Per the wire format, encoded types are emitted in ascending numeric order
 * regardless of input iteration order, and decoded types are returned in
 * ascending numeric order regardless of the order in which they were
 * originally encoded. The public surface uses `Set<number>` to make this
 * set semantics explicit.
 */
export class TypeBitMap {
    /**
     * Decodes a type bitmap from the provided byte stream.
     *
     * Returned set members are in ascending numeric order (an inherent
     * property of the bitmap encoding per RFC 4034 Section 4.1.2).
     *
     * @param reader
     */
    public static decode (reader: Reader): Set<number> {
        const types = new Set<number>();

        // RFC 4034 §4.1.2: "Blocks are present in the Type Bit Maps; blocks
        // with no types present are not included.  Blocks are ordered by
        // Window Block Number." Track the previous window number and reject
        // any window that is not strictly greater, which catches both
        // descending order and duplicate window numbers (the latter would
        // otherwise silently merge into the result Set).
        let lastWindow = -1;

        while (reader.unreadBytes > 0) {
            // Validate buffer has window number and length
            validateBufferLength(reader, 2, 'TypeBitMap window header');

            const window = reader.uint8_t().toJSNumber();

            // Validate window number
            if (window >= DNS_MAX_TYPE_BITMAP_WINDOW_EXCLUSIVE) {
                throw new Error(ValidationErrors.INVALID_TYPE_BITMAP_WINDOW(window));
            }

            if (window <= lastWindow) {
                throw new Error(ValidationErrors.TYPE_BITMAP_WINDOW_ORDER(window, lastWindow));
            }

            lastWindow = window;

            const length = reader.uint8_t().toJSNumber();

            // Validate bitmap length
            validateRange(
                length,
                DNS_MIN_TYPE_BITMAP_LENGTH,
                DNS_MAX_TYPE_BITMAP_LENGTH,
                'TypeBitMap window length'
            );

            // Validate buffer has bitmap data
            validateBufferLength(reader, length, 'TypeBitMap window data');

            for (let i = 0; i < length; i++) {
                const b = reader.uint8_t().toJSNumber();

                for (let j = 0; j < 8; j++) {
                    if (b & (1 << (7 - j))) {
                        const id = (window << 8) | (i << 3) | j;

                        // RFC 4034 §4.1.2: bits representing pseudo-types MUST
                        // be ignored upon being read.
                        if (DNS_PSEUDO_RTYPES.has(id)) continue;

                        types.add(id);
                    }
                }
            }
        }

        return types;
    }

    /**
     * Encodes a type bitmap into the provided Writer instance.
     *
     * @param writer
     * @param types - the SET of record type IDs to encode. Iteration order
     *                of the input does not affect the wire bytes.
     */
    public static encode (writer: Writer, types: Set<number>): void {
        // Use Map instead of a sparse array indexed by window number; window
        // numbers can reach 255 even when only a handful are populated.
        const typesByWindow = new Map<number, number[]>();

        for (const type of types) {
            // RFC 4034 §4.1.2 sender obligation: bits representing pseudo-types
            // MUST be clear. Reject rather than silently strip so caller bugs
            // surface instead of producing a payload that disagrees with the
            // caller's input.
            if (DNS_PSEUDO_RTYPES.has(type)) {
                throw new Error(ValidationErrors.PSEUDO_TYPE_IN_BITMAP(type));
            }

            const window = type >> 8;

            // Validate window number
            if (window >= DNS_MAX_TYPE_BITMAP_WINDOW_EXCLUSIVE) {
                throw new Error(ValidationErrors.INVALID_TYPE_BITMAP_WINDOW(window));
            }

            if (!typesByWindow.has(window)) {
                typesByWindow.set(window, []);
            }

            const windowArray = typesByWindow.get(window)!;
            const byteIndex = (type >> 3) & 0x1f;

            windowArray[byteIndex] ??= 0;
            windowArray[byteIndex] |= 1 << (7 - (type & 0x7));
        }

        // Sort windows for consistent encoding
        const sortedWindows = Array.from(typesByWindow.keys()).sort((a, b) => a - b);

        for (const window of sortedWindows) {
            const windowData = typesByWindow.get(window)!;
            const buffer = Buffer.from(windowData);

            // Validate bitmap length
            if (buffer.length < DNS_MIN_TYPE_BITMAP_LENGTH || buffer.length > DNS_MAX_TYPE_BITMAP_LENGTH) {
                throw new Error(ValidationErrors.INVALID_TYPE_BITMAP_LENGTH(buffer.length));
            }

            writer.uint8_t(window);
            writer.uint8_t(buffer.length);
            writer.bytes(buffer);
        }
    }

    /**
     * Decodes a type bitmap and converts numeric IDs to {@link RTYPE} names.
     */
    public static decodeAsRTypes (reader: Reader): Set<RTYPE> {
        const ids = TypeBitMap.decode(reader);

        const types = new Set<RTYPE>();

        for (const id of ids) {
            types.add(RType.idToName(id));
        }

        return types;
    }

    /**
     * Encodes a set of {@link RTYPE} names as a type bitmap, translating to
     * numeric IDs without allocating per-element {@link RType} instances.
     */
    public static encodeRTypes (writer: Writer, types: Set<RTYPE>): void {
        const ids = new Set<number>();

        for (const t of types) {
            ids.add(RType.nameToId(t));
        }

        TypeBitMap.encode(writer, ids);
    }
}
