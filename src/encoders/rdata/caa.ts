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
 * Encoder for DNS CAA (Certification Authority Authorization) resource records (Type 257).
 *
 * Specifies which certificate authorities are authorized to issue certificates for a domain.
 *
 * @see RFC 8659
 */
export class CAA {
    /** IANA resource record type identifier */
    public static readonly type: number = 257;
    public static readonly ISSUER_CRITICAL = 1 << 7;

    // RFC 8659 §4.1: "Tags MAY contain ASCII characters 'a' through 'z',
    // 'A' through 'Z', and the numbers 0 through 9. Tags MUST NOT contain
    // any other characters." Strict on both decode and encode to close the
    // CA-policy bypass surface (NUL truncation, semicolon injection).
    private static validateTagCharset (tag: Buffer): void {
        for (let i = 0; i < tag.length; i++) {
            const b = tag[i];
            const isDigit = b >= 0x30 && b <= 0x39;
            const isUpper = b >= 0x41 && b <= 0x5A;
            const isLower = b >= 0x61 && b <= 0x7A;
            if (!isDigit && !isUpper && !isLower) {
                throw new Error(
                    'CAA tag MUST contain only [A-Za-z0-9] per ' +
                    `RFC 8659 §4.1 (got 0x${b.toString(16).padStart(2, '0')} ` +
                    `at position ${i})`);
            }
        }
    }

    /**
     * Decodes a CAA record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded CAA record
     */
    public static decode (reader: Reader): CAA.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'CAA RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();

        // Create bounded reader for RDATA payload
        const rdataReader = createBoundedReader(reader, rdataLength, 'CAA RDATA payload');

        const flags = rdataReader.uint8_t().toJSNumber();

        // Hold the raw tag bytes so the length + charset checks see the
        // exact octets (NUL, 0xFF) rather than the lossy UTF-8 view.
        const tagBuffer = String.decode(rdataReader);

        if (tagBuffer.length < 1 || tagBuffer.length > 255) {
            throw new Error(
                `CAA tag length must be 1-255 octets per RFC 8659 §4.1 (got ${tagBuffer.length})`);
        }

        CAA.validateTagCharset(tagBuffer);

        // The §4.1 charset is a strict subset of ASCII, so the UTF-8 view
        // is exact once the charset check has passed.
        const tag = tagBuffer.toString('utf8');

        // RFC 8659 §4.2: value semantics depend on tag. For unknown tags
        // the value is opaque octets; preserve the bytes verbatim in
        // value_raw so the decode/encode round-trip is bijective. The
        // UTF-8 view is offered alongside for the common ASCII case.
        const value_raw = rdataReader.unreadBuffer;
        const value = value_raw.toString('utf8');

        return {
            flags,
            tag,
            value,
            value_raw,
            issuerCritical: !!(flags & CAA.ISSUER_CRITICAL)
        };
    }

    /**
     * Encodes a CAA record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the CAA record to encode
     */
    public static encode (writer: Writer, data: CAA.Record): void {
        const temp = new Writer();

        let { flags } = data;

        flags ??= 0;

        if (data.issuerCritical) {
            flags |= CAA.ISSUER_CRITICAL;
        }

        temp.uint8_t(flags);

        const tagBuffer = Buffer.from(data.tag ?? '', 'utf8');

        if (tagBuffer.length < 1 || tagBuffer.length > 255) {
            throw new Error(
                `CAA tag length must be 1-255 octets per RFC 8659 §4.1 (got ${tagBuffer.length})`);
        }

        CAA.validateTagCharset(tagBuffer);

        String.encode(temp, tagBuffer);

        // Prefer the value_raw Buffer companion (lossless RFC 8659 §4.2
        // opaque value bytes) when present; otherwise fall back to the
        // UTF-8 view.
        temp.bytes(data.value_raw ?? Buffer.from(data.value ?? '', 'utf8'));

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace CAA {
    export type Record = {
        /** CAA flags byte */
        flags: number;
        /** The property tag (e.g. issue, issuewild, iodef).
         *  Matching is case-insensitive per RFC 8659 §4.1. */
        tag: string;
        /** The property value. UTF-8 view of `value_raw`; lossy for
         *  non-UTF-8 octets (replaced with U+FFFD on decode).
         *
         *  Per RFC 8659 §4.1 the wire-level value is an opaque octet
         *  sequence; §4.2 defines tag-specific sub-formats (ABNF
         *  `value = *(%x21-3A / %x3C-7E)` for `issue`/`issuewild`,
         *  URI per RFC 3986 for `iodef`). The codec does NOT enforce
         *  §4.2 sub-formats; callers consuming this field for known
         *  tags MUST validate against the relevant sub-format before
         *  treating the bytes as CA-policy input (defense-in-depth:
         *  the §4.2 charset excludes NUL, control, and high-bit
         *  octets). */
        value: string;
        /** Optional lossless Buffer view of the property value
         *  (RFC 8659 §4.1 opaque octets). When set, the encoder
         *  writes these bytes verbatim and ignores `value`. Same
         *  §4.2 caller validation obligation as `value` applies. */
        value_raw?: Buffer;
        /** Whether the issuer critical flag is set */
        issuerCritical: boolean;
    }
}
