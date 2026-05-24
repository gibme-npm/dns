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
import { validateBufferLength, createBoundedReader } from '../../utils/validation';

// IANA "DS RR Type Digest Algorithms" registry. Length authority per code:
//   1 = SHA-1     → 20 octets (RFC 3658 §2.4)
//   2 = SHA-256   → 32 octets (RFC 4509 §2.2)
//   4 = SHA-384   → 48 octets (RFC 6605 §2.2)
// Code 3 (GOST R 34.11-94) is deprecated and intentionally not enforced
// here. Unknown codes pass through without a length check so a future
// digest-algorithm allocation does not break the codec.
const DS_DIGEST_LENGTH: Readonly<Record<number, number>> = Object.freeze({
    1: 20,
    2: 32,
    4: 48
});

const DS_DIGEST_RFC: Readonly<Record<number, string>> = Object.freeze({
    1: 'RFC 3658 §2.4',
    2: 'RFC 4509 §2.2',
    4: 'RFC 6605 §2.2'
});

const validateDigestLength = (digestType: number, length: number): void => {
    const expected = DS_DIGEST_LENGTH[digestType];
    if (expected !== undefined && length !== expected) {
        throw new Error(
            `DS digest length must be ${expected} octets for digestType=${digestType} ` +
            `per ${DS_DIGEST_RFC[digestType]} (got ${length})`);
    }
};

/**
 * Encoder for DNS DS (Delegation Signer) resource records (Type 43).
 *
 * Links a child zone's DNSKEY to its parent zone for DNSSEC chain of trust.
 *
 * @see RFC 4034 Section 5
 */
export class DS {
    /** IANA resource record type identifier */
    public static readonly type: number = 43;

    /**
     * Decodes a DS record from the byte stream.
     *
     * @param reader - the byte stream reader positioned at the DS RDATA
     * @returns the decoded DS record
     */
    public static decode (reader: Reader): DS.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'DS RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();

        // Create bounded reader for RDATA payload
        const rdataReader = createBoundedReader(reader, rdataLength, 'DS RDATA payload');

        const keyTag = rdataReader.uint16_t(true).toJSNumber();
        const algorithm = rdataReader.uint8_t().toJSNumber();
        const digestType = rdataReader.uint8_t().toJSNumber();
        const digest = rdataReader.unreadBuffer;

        validateDigestLength(digestType, digest.length);

        return { keyTag, algorithm, digestType, digest };
    }

    /**
     * Encodes a DS record into the byte stream.
     *
     * @param writer - the byte stream writer to encode into
     * @param data - the DS record to encode
     */
    public static encode (writer: Writer, data: DS.Record): void {
        const temp = new Writer();

        const digestType = data.digestType ?? 0;
        const digest = data.digest ?? Buffer.alloc(0);

        validateDigestLength(digestType, digest.length);

        temp.uint16_t(data.keyTag ?? 0, true);

        temp.uint8_t(data.algorithm ?? 0);

        temp.uint8_t(digestType);

        temp.bytes(digest);

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace DS {
    export type Record = {
        /** Key tag of the referenced DNSKEY */
        keyTag: number;
        /** DNSSEC algorithm number */
        algorithm: number;
        /** Digest algorithm type (1=SHA-1, 2=SHA-256, etc.) */
        digestType: number;
        /** The digest of the referenced DNSKEY */
        digest: Buffer;
    }
}
