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
import { MX } from './mx';

/**
 * Encoder for DNS AFSDB (AFS Database) resource records (Type 18).
 *
 * Maps a domain name to an AFS cell database server.
 *
 * @see RFC 1183 Section 1
 */
export class AFSDB {
    /** IANA resource record type identifier */
    public static readonly type: number = 18;

    /**
     * Decodes an AFSDB record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded AFSDB record
     */
    public static decode (reader: Reader): AFSDB.Record {
        // Decoder is Postel-permissive: delegates to MX.decode (which accepts
        // compressed names) even though RFC 1183 §1 + RFC 3597 §4 say the
        // AFSDB hostname MUST NOT be compressed on emit. A reject mode would
        // break legacy non-conformant relays.
        const {
            preference: subtype,
            exchange: hostname
        } = MX.decode(reader);

        return {
            subtype,
            hostname
        };
    }

    /**
     * Encodes an AFSDB record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the AFSDB record to encode
     */
    public static encode (writer: Writer, data: AFSDB.Record): void {
        // RFC 1183 §1 + RFC 3597 §4: AFSDB is a post-RFC1035 type and is
        // explicitly listed in RFC 3597 §4 among the types receivers SHOULD
        // decompress for legacy compatibility — i.e. legacy emissions exist
        // but new emissions MUST NOT compress. We therefore cannot delegate
        // to MX.encode (which is RFC 1035 well-known and may compress); we
        // encode AFSDB directly with the same wire layout but an
        // uncompressed hostname.
        const temp = new Writer();

        temp.uint16_t(data.subtype ?? 0, true);

        Name.encode_uncompressed(temp, data.hostname ?? '');

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace AFSDB {
    export type Record = {
        /** AFS server subtype (1 = AFS cell, 2 = DCE cell) */
        subtype: number;
        /** The hostname of the AFS database server */
        hostname: string;
    }
}
