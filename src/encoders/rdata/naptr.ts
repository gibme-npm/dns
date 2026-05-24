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
import { Name, String } from '../';
import { validateBufferLength, validateRDataConsumed } from '../../utils/validation';

/**
 * Encoder for DNS NAPTR (Naming Authority Pointer) resource records (Type 35).
 *
 * Specifies rules for rewriting domain names for DDDS applications.
 *
 * @see RFC 3403
 */
export class NAPTR {
    /** IANA resource record type identifier */
    public static readonly type: number = 35;

    /**
     * Decodes a NAPTR record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded NAPTR record
     */
    public static decode (reader: Reader): NAPTR.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'NAPTR RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();
        const rdataStart = reader.offset;

        // Validate minimum fields are available
        validateBufferLength(reader, 4, 'NAPTR fixed fields');

        const order = reader.uint16_t(true).toJSNumber();
        const preference = reader.uint16_t(true).toJSNumber();

        // RFC 1035 §3.3: <character-string>s carry arbitrary octets. Hold
        // the bytes verbatim in *_raw so a decode/encode round-trip is
        // bijective for binary content; the UTF-8 view is offered alongside
        // for the common ASCII case.
        const flags_raw = String.decode(reader);
        const service_raw = String.decode(reader);
        const regexp_raw = String.decode(reader);

        const record: NAPTR.Record = {
            order,
            preference,
            flags: flags_raw.toString('utf8'),
            flags_raw,
            service: service_raw.toString('utf8'),
            service_raw,
            regexp: regexp_raw.toString('utf8'),
            regexp_raw,
            // Decoder is Postel-permissive: accepts compressed names even
            // though RFC 3403 §4.1 + RFC 3597 §4 say the replacement name
            // MUST NOT be compressed on emit. A reject mode would break
            // legacy non-conformant relays.
            replacement: Name.decode(reader)
        };

        validateRDataConsumed(reader.offset - rdataStart, rdataLength, 'NAPTR');
        return record;
    }

    /**
     * Encodes a NAPTR record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the NAPTR record to encode
     * @param index - compression index for DNS name compression
     */
    public static encode (writer: Writer, data: NAPTR.Record): void {
        const temp = new Writer();

        temp.uint16_t(data.order ?? 0, true);

        temp.uint16_t(data.preference ?? 0, true);

        // Prefer the *_raw Buffer companion (lossless RFC 1035 §3.3) when
        // present; otherwise fall back to the UTF-8 view.
        const flagsBuffer = Buffer.isBuffer(data.flags_raw)
            ? data.flags_raw
            : Buffer.from(data.flags ?? '', 'utf8');

        // RFC 3403 §4.1: "Flags are single characters from the set [A-Z0-9].
        // The case of the alphabetic characters is not significant."
        // Reject any non-alphanumeric octet on the emit side; the decoder
        // remains Postel-permissive and surfaces the raw bytes via flags_raw
        // for caller inspection.
        for (let i = 0; i < flagsBuffer.length; i++) {
            const b = flagsBuffer[i];
            const isDigit = b >= 0x30 && b <= 0x39;
            const isUpper = b >= 0x41 && b <= 0x5A;
            const isLower = b >= 0x61 && b <= 0x7A;
            if (!isDigit && !isUpper && !isLower) {
                throw new Error(
                    'NAPTR flags MUST contain only [A-Za-z0-9] octets per ' +
                    `RFC 3403 §4.1 (got 0x${b.toString(16).padStart(2, '0')} ` +
                    `at position ${i})`);
            }
        }

        String.encode(temp, flagsBuffer);

        String.encode(temp, data.service_raw ?? data.service ?? '');

        String.encode(temp, data.regexp_raw ?? data.regexp ?? '');

        // RFC 3403 §4.1 + RFC 3597 §4: the NAPTR replacement is a domain
        // name embedded in the RDATA of a post-RFC1035 type and MUST NOT be
        // compressed.
        Name.encode_uncompressed(temp, data.replacement ?? '');

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace NAPTR {
    export type Record = {
        /** Processing order (lower first) */
        order: number;
        /** Preference among records with equal order */
        preference: number;
        /** NAPTR flags (e.g. 'U' for URI, 'S' for SRV). UTF-8 view of
         *  `flags_raw`; lossy for non-UTF-8 octets. */
        flags: string;
        /** Optional lossless Buffer view of the flags character-string
         *  (RFC 1035 §3.3). When set, the encoder writes these bytes
         *  verbatim and ignores `flags`. */
        flags_raw?: Buffer;
        /** Service field describing available protocols. UTF-8 view of
         *  `service_raw`; lossy for non-UTF-8 octets. */
        service: string;
        /** Optional lossless Buffer view of the service character-string. */
        service_raw?: Buffer;
        /** Regular expression for URI rewriting. UTF-8 view of
         *  `regexp_raw`; lossy for non-UTF-8 octets. */
        regexp: string;
        /** Optional lossless Buffer view of the regexp character-string. */
        regexp_raw?: Buffer;
        /** Replacement domain name (mutually exclusive with regexp) */
        replacement: string;
    }
}
