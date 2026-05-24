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
 * Encoder for DNS KX (Key Exchanger) resource records (Type 36).
 *
 * Identifies a key management agent for a domain.
 *
 * @see RFC 2230
 */
export class KX {
    /** IANA resource record type identifier */
    public static readonly type: number = 36;

    /**
     * Decodes a KX record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded KX record
     */
    public static decode (reader: Reader): KX.Record {
        // Decoder is Postel-permissive: delegates to MX.decode (which accepts
        // compressed names) even though RFC 2230 §3 + RFC 3597 §4 say the KX
        // exchange name MUST NOT be compressed on emit. A reject mode would
        // break legacy non-conformant relays.
        return MX.decode(reader) as KX.Record;
    }

    /**
     * Encodes a KX record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the KX record to encode
     */
    public static encode (writer: Writer, data: KX.Record): void {
        // RFC 2230 §3 + RFC 3597 §4: KX is a post-RFC1035 type, so the
        // exchanger domain name MUST NOT be compressed. We therefore cannot
        // delegate to MX.encode (which is RFC 1035 well-known and may
        // compress); we encode KX directly with the same wire layout but
        // an uncompressed exchanger name.
        const temp = new Writer();

        temp.uint16_t(data.preference ?? 0, true);

        Name.encode_uncompressed(temp, data.exchange ?? '');

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace KX {
    export type Record = {
        /** Preference value (lower is preferred) */
        preference: number;
        /** Domain name of the key management agent */
        exchange: string;
    }
}
