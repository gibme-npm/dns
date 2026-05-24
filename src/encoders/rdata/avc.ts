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

import { Reader, Writer } from '@gibme/bytepack';
import { String } from '../';
import { validateBufferLength, createBoundedReader } from '../../utils/validation';
// String.encode enforces RFC 1035 §3.3.14's 255-octet character-string cap
// via DNS_MAX_STRING_LENGTH; AVC therefore inherits the same bound.

/**
 * Encoder for DNS AVC (Application Visibility and Control) resource records (Type 258).
 *
 * AVC strings are RFC 1035 §3.3 `<character-string>` values: length-prefixed
 * sequences of arbitrary octets. The decoded record exposes two views:
 *
 * - `raw_buffers: Buffer[]` — the wire-format character-strings as raw octets
 *   (bijective; preserves binary content per RFC 1035 §3.3 "treated as binary
 *   information").
 * - `raw: string[]` — the UTF-8 view of the same data; lossy for non-UTF-8
 *   octets (`Buffer.toString('utf8')` replaces invalid sequences with
 *   U+FFFD).
 *
 * The encoder accepts either an `AVC.Record` (preferring `raw_buffers` when
 * present and non-empty, falling back to `raw` UTF-8 re-encoded) or a legacy
 * `string[]` (UTF-8 encoded for backward compatibility with callers that
 * predate the binary-fidelity surface).
 *
 * @see IANA experimental
 */
export class AVC {
    /** IANA resource record type identifier */
    public static readonly type: number = 258;

    /**
     * Decodes an AVC record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded AVC record exposing both raw Buffer and UTF-8 views
     */
    public static decode (reader: Reader): AVC.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'AVC RDATA length');
        const length = reader.uint16_t(true).toJSNumber();

        // Create bounded reader for RDATA payload
        const temp = createBoundedReader(reader, length, 'AVC RDATA payload');

        const raw_buffers: Buffer[] = [];
        const raw: string[] = [];

        while (temp.unreadBytes > 0) {
            const bytes = String.decode(temp);

            raw_buffers.push(bytes);
            raw.push(bytes.toString('utf8'));
        }

        return { raw, raw_buffers };
    }

    /**
     * Encodes an AVC record into the byte stream.
     *
     * Prefers `data.raw_buffers` when present and non-empty (bijective
     * RFC 1035 §3.3 representation). Otherwise UTF-8 encodes `data.raw`.
     * Accepts a legacy plain `string[]` for backward compatibility.
     *
     * @param writer - the byte stream writer
     * @param data - the AVC record (or legacy string-list form) to encode
     */
    public static encode (writer: Writer, data: AVC.Record | string[]): void {
        const temp = new Writer();

        let entries: Buffer[];

        if (Array.isArray(data)) {
            entries = data.map(s => Buffer.from(s, 'utf8'));
        } else if (Array.isArray(data.raw_buffers) && data.raw_buffers.length > 0) {
            entries = data.raw_buffers;
        } else if (Array.isArray(data.raw) && data.raw.length > 0) {
            entries = data.raw.map(s => Buffer.from(s, 'utf8'));
        } else {
            entries = [];
        }

        for (const entry of entries) {
            String.encode(temp, entry);
        }

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace AVC {
    /**
     * Decoded AVC record data.
     *
     * `raw_buffers` carries the wire-format character-strings as raw
     * octets in order — bijective per RFC 1035 §3.3. `raw` is the UTF-8
     * view of the same data and is lossy for non-UTF-8 octets.
     */
    export type Record = {
        /** RFC 1035 §3.3 raw character-strings — UTF-8 view. Lossy for
         *  non-UTF-8 octets (replaced with U+FFFD on decode). */
        raw: string[];
        /** RFC 1035 §3.3 raw character-strings — bijective Buffer view.
         *  Optional on construction; populated by the decoder. When set
         *  and non-empty, the encoder writes these bytes verbatim and
         *  ignores `raw`. */
        raw_buffers?: Buffer[];
    };
}
