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

/**
 * Encoder for DNS TXT (Text) resource records (Type 16).
 *
 * Holds one or more {@link
 * https://datatracker.ietf.org/doc/html/rfc1035#section-3.3.14 RFC 1035
 * §3.3.14} `<character-string>` values (each up to 255 bytes). The wire
 * format does not carry keys; the historic `key=value` view supplied here
 * is the {@link
 * https://datatracker.ietf.org/doc/html/rfc1464 RFC 1464} attribute
 * convention, which is one of many usage patterns and is lossy for DKIM
 * (RFC 6376), SPF (RFC 7208), and plain text TXT records.
 *
 * The decoded record exposes three views:
 * - `raw_buffers: Buffer[]` — the wire-format character-strings as raw
 *   octets, in order. Bijective for any byte content (RFC 1035 §3.3 treats
 *   `<character-string>` as binary information). Prefer this when records
 *   may carry non-UTF-8 octets (mDNS service properties, custom binary
 *   payloads).
 * - `raw: string[]` — UTF-8 view of `raw_buffers`. Convenient for DKIM,
 *   SPF, DMARC, and other ASCII-shaped records, but `Buffer.toString('utf8')`
 *   replaces invalid sequences with U+FFFD, so the round-trip is lossy for
 *   non-UTF-8 inputs.
 * - top-level `key=value` indexer — the RFC 1464 attribute parse, derived
 *   by splitting each UTF-8 character-string on the first `=`.
 *
 * The encoder prefers `raw_buffers` when present and non-empty (lossless),
 * then `raw` (UTF-8 re-encoded), then constructs character-strings by
 * joining the map entries with `=`.
 */
export class TXT {
    /** IANA resource record type identifier */
    public static readonly type: number = 16;

    /** RFC 1035 §3.3.14: each character-string is bounded by a single octet. */
    public static readonly MAX_CHARACTER_STRING_LENGTH: number = 255;

    /**
     * Decodes a TXT record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded text strings
     */
    public static decode (reader: Reader): TXT.Record {
        const raw: string[] = [];
        const raw_buffers: Buffer[] = [];
        const result: TXT.Record = { raw, raw_buffers } as TXT.Record;

        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'TXT RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();

        // Create bounded reader for RDATA payload
        const rdataReader = createBoundedReader(reader, rdataLength, 'TXT RDATA payload');

        while (rdataReader.unreadBytes > 0) {
            // raw_buffers is the lossless RFC 1035 §3.3 view; the UTF-8
            // string view substitutes U+FFFD for non-UTF-8 octets.
            const bytes = String.decode(rdataReader);
            const characterString = bytes.toString('utf8');

            raw_buffers.push(bytes);
            raw.push(characterString);

            const [key, ...value] = characterString.split('=');

            const trimmedKey = key.trim();

            if (trimmedKey.length > 0 && trimmedKey !== 'raw' && trimmedKey !== 'raw_buffers') {
                result[trimmedKey] = (value.join('=') ?? '').trim();
            }
        }

        return result;
    }

    /**
     * Encodes a TXT record into the byte stream.
     *
     * Prefers `data.raw_buffers` when present and non-empty (bijective
     * RFC 1035 §3.3 representation). Otherwise UTF-8 encodes `data.raw`,
     * otherwise builds character-strings from the legacy `key=value` map.
     *
     * @param writer - the byte stream writer
     * @param data - the text strings to encode
     */
    public static encode (writer: Writer, data: TXT.Record): void {
        const temp = new Writer();

        let entries: Buffer[];

        if (Array.isArray(data.raw_buffers) && data.raw_buffers.length > 0) {
            entries = data.raw_buffers;
        } else if (Array.isArray(data.raw) && data.raw.length > 0) {
            entries = data.raw.map(s => Buffer.from(s, 'utf8'));
        } else {
            entries = Object.entries(data)
                .filter(([key]) => key !== 'raw' && key !== 'raw_buffers')
                .map(([key, value]) => Buffer.from(
                    `${key}=${typeof value === 'string' ? value : ''}`, 'utf8'));
        }

        for (const entry of entries) {
            if (entry.length > TXT.MAX_CHARACTER_STRING_LENGTH) {
                throw new Error(
                    'TXT character-string exceeds RFC 1035 §3.3.14 limit ' +
                    `(max ${TXT.MAX_CHARACTER_STRING_LENGTH} bytes, got ${entry.length})`);
            }

            temp.uint8_t(entry.length);

            temp.bytes(entry);
        }

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace TXT {
    /**
     * Decoded TXT record data.
     *
     * `raw_buffers` carries the wire-format character-strings as raw octets
     * in order — bijective per RFC 1035 §3.3. `raw` is the UTF-8 view of
     * the same data and is lossy for non-UTF-8 octets. Other top-level keys
     * are the RFC 1464 attribute parse, derived by splitting each UTF-8
     * character-string on the first `=`.
     */
    export interface Record {
        /** RFC 1035 §3.3 raw character-strings — UTF-8 view. Lossy for
         *  non-UTF-8 octets (replaced with U+FFFD on decode). */
        raw: string[];
        /** RFC 1035 §3.3 raw character-strings — bijective Buffer view.
         *  Optional on construction; populated by the decoder. When set
         *  and non-empty, the encoder writes these bytes verbatim and
         *  ignores `raw`. */
        raw_buffers?: Buffer[];
        /** RFC 1464 attribute parse — lossy convenience view. */
        [key: string]: string | string[] | Buffer[] | undefined;
    }
}
