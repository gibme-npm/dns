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

import { Writer, type Reader } from '@gibme/bytepack';
import { Name } from '../';
import { CNAME } from './cname';

/**
 * Encoder for DNS DNAME (Delegation Name) resource records (Type 39).
 *
 * Provides redirection for an entire subtree of the domain name tree.
 *
 * @see RFC 6672
 */
export class DNAME {
    /** IANA resource record type identifier */
    public static readonly type: number = 39;

    /**
     * Decodes a DNAME record from the byte stream.
     *
     * @param reader - the byte stream reader positioned at the DNAME RDATA
     * @returns the target domain name
     */
    public static decode (reader: Reader): string {
        // Decoder is Postel-permissive: delegates to CNAME.decode (which
        // accepts compressed names) even though RFC 6672 §2.5 + RFC 3597 §4
        // say the DNAME target MUST NOT be compressed on emit. A reject
        // mode would break legacy non-conformant relays.
        return CNAME.decode(reader);
    }

    /**
     * Encodes a DNAME record into the byte stream.
     *
     * @param writer - the byte stream writer to encode into
     * @param name - the target domain name
     */
    public static encode (writer: Writer, name: string): void {
        // RFC 6672 §2.5: "The DNAME RDATA target name MUST NOT be sent out
        // in compressed form" (also covered by RFC 3597 §4 since DNAME is
        // post-RFC1035).
        const temp = new Writer();

        Name.encode_uncompressed(temp, name);

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace DNAME {
    /** The DNAME record data is a domain name string representing the delegation target. */
    export type Record = string;
}
