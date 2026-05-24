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
import { Name, TypeBitMap } from '../';
import { RTYPE } from '../../types';
import { validateBufferLength, validateNonNegativeLength } from '../../utils/validation';

/**
 * Encoder for DNS NSEC (Next Secure) resource records (Type 47).
 *
 * Provides authenticated denial of existence for DNSSEC.
 *
 * @see RFC 4034 Section 4
 */
export class NSEC {
    /** IANA resource record type identifier */
    public static readonly type: number = 47;

    /**
     * Decodes an NSEC record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded NSEC record
     */
    public static decode (reader: Reader): NSEC.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'NSEC RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();
        const rdataStart = reader.offset;

        // nextDomain is decoded against the OUTER reader so compression
        // pointers (RFC 1035 §4.1.4) can resolve to anywhere in the
        // packet. RFC 4034 §6.2 deprecates compression for NSEC owner
        // names but real-world packets and historical implementations
        // still emit them, so we permit it here.
        const nextDomain = Name.decode(reader);

        // Bound the type bitmap to the RDATA boundary per RFC 4034
        // §4.1.2 — TypeBitMap.decode loops while unreadBytes > 0 and
        // would otherwise consume bytes from the next RR.
        const consumed = reader.offset - rdataStart;
        const remaining = rdataLength - consumed;
        validateNonNegativeLength(remaining, 'NSEC after nextDomain');

        const types = TypeBitMap.decodeAsRTypes(new Reader(reader.bytes(remaining)));

        return {
            nextDomain,
            types
        };
    }

    /**
     * Encodes an NSEC record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the NSEC record to encode
     * @param index - compression index for DNS name compression
     */
    public static encode (writer: Writer, data: NSEC.Record): void {
        const temp = new Writer();

        // RFC 4034 §4.1.1: "A sender MUST NOT use DNS name compression on the
        // Next Domain Name field when transmitting an NSEC RR."
        Name.encode_uncompressed(temp, data.nextDomain ?? '');

        TypeBitMap.encodeRTypes(temp, data.types ?? new Set<RTYPE>());

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace NSEC {
    export type Record = {
        /** The next owner name in canonical ordering */
        nextDomain: string;
        /**
         * Set of record types that exist at the NSEC owner name.
         *
         * Wire format encodes a bitmap (RFC 4034 Section 4.1.2), so the
         * set is unordered and decoded results are returned in ascending
         * numeric order regardless of the order in which they were
         * originally encoded.
         */
        types: Set<RTYPE>;
    }
}
