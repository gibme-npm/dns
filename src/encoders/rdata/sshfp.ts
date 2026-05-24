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

// RFC 4255 §3.1.1 / §3.1.2: algorithm 0 and hash 0 are reserved.
// Currently-defined algorithms (RFC 4255 / 6594 / 7479 / 8709) are 1-6 and
// hashes are 1-2; future codepoint allocations are accepted without bounds
// checks so a new algorithm/hash assignment doesn't break the codec.
const validateSSHFPBounds = (algorithm: number, hash: number): void => {
    if (algorithm === 0) {
        throw new Error(
            'SSHFP algorithm 0 is reserved per RFC 4255 §3.1.1');
    }
    if (hash === 0) {
        throw new Error(
            'SSHFP fingerprint type 0 is reserved per RFC 4255 §3.1.2');
    }
};

/**
 * Encoder for DNS SSHFP (SSH Fingerprint) resource records (Type 44).
 *
 * Publishes SSH host key fingerprints in DNS for verification.
 *
 * @see RFC 4255
 */
export class SSHFP {
    /** IANA resource record type identifier */
    public static readonly type: number = 44;

    /**
     * Decodes an SSHFP record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded SSHFP record
     */
    public static decode (reader: Reader): SSHFP.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'SSHFP RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();

        // Create bounded reader for RDATA payload
        const rdataReader = createBoundedReader(reader, rdataLength, 'SSHFP RDATA payload');

        const algorithm = rdataReader.uint8_t().toJSNumber();
        const hash = rdataReader.uint8_t().toJSNumber();

        validateSSHFPBounds(algorithm, hash);

        return {
            algorithm,
            hash,
            fingerprint: rdataReader.unreadBuffer
        };
    }

    /**
     * Encodes an SSHFP record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the SSHFP record to encode
     */
    public static encode (writer: Writer, data: SSHFP.Record): void {
        const temp = new Writer();

        const algorithm = data.algorithm ?? 0;
        const hash = data.hash ?? 0;

        validateSSHFPBounds(algorithm, hash);

        temp.uint8_t(algorithm);

        temp.uint8_t(hash);

        temp.bytes(data.fingerprint ?? Buffer.alloc(0));

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace SSHFP {
    export type Record = {
        /** SSH key algorithm (1=RSA, 2=DSA, 3=ECDSA, 4=Ed25519) */
        algorithm: number;
        /** Fingerprint hash type (1=SHA-1, 2=SHA-256) */
        hash: number;
        /** The key fingerprint data */
        fingerprint: Buffer;
    }
}
