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
import { Address4, Address6 } from 'ip-address';
import { Name } from '../';
import { validateBufferLength, validateRDataConsumed } from '../../utils/validation';

/**
 * Encoder for DNS AMTRELAY (Automatic Multicast Tunneling Relay) resource records (Type 260).
 *
 * Specifies AMT relay discovery information.
 *
 * @see RFC 8777 Section 4
 */
export class AMTRELAY {
    /** IANA resource record type identifier */
    public static readonly type: number = 260;

    /**
     * Decodes an AMTRELAY record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded AMTRELAY record
     */
    public static decode (reader: Reader): AMTRELAY.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'AMTRELAY RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();
        const rdataStart = reader.offset;

        // Validate minimum fields are available
        validateBufferLength(reader, 2, 'AMTRELAY fixed fields');

        const precedence = reader.uint8_t().toJSNumber();

        const flags = reader.uint8_t().toJSNumber();

        const discoveryOptional = (flags & 0x80) !== 0;

        const type = flags & 0x7F;

        const relay = AMTRELAY.decode_relay(reader, type);

        validateRDataConsumed(reader.offset - rdataStart, rdataLength, 'AMTRELAY');

        return {
            precedence,
            discoveryOptional,
            relay
        };
    }

    /**
     * Encodes an AMTRELAY record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the AMTRELAY record to encode
     */
    public static encode (writer: Writer, data: AMTRELAY.Record): void {
        const temp = new Writer();

        temp.uint8_t(data.precedence ?? 0);

        const [relayType, relayValue] = AMTRELAY.determine_relay_type(data.relay);

        const flags = (data.discoveryOptional ? 0x80 : 0x00) | (relayType & 0x7F);

        temp.uint8_t(flags);

        AMTRELAY.encode_relay(temp, relayType, relayValue);

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }

    // RFC 8777 §4.2.3 (Relay Type field):
    //   0  No relay is present (zero-length relay field)
    //   1  Relay is a 4-byte IPv4 address
    //   2  Relay is a 16-byte IPv6 address
    //   3  Relay is a wire-encoded domain name
    protected static decode_relay (reader: Reader, type: number): string | undefined {
        switch (type) {
            case 0:
                return undefined;
            case 1:
                return Address4.fromHex(reader.bytes(4).toString('hex')).address;
            case 2:
                return Address6.fromUnsignedByteArray([...reader.bytes(16)]).address;
            case 3:
                // Decoder is Postel-permissive: accepts compressed names even
                // though RFC 8777 §4 says relay type 3 MUST NOT be compressed
                // on emit. A reject mode would break legacy non-conformant
                // relays.
                return Name.decode(reader);
            default:
                throw new Error('Unsupported relay type');
        }
    }

    protected static determine_relay_type (relay?: string): [number, string] {
        if (!relay) {
            return [0, ''];
        }

        if (Address4.isValid(relay)) {
            return [1, relay];
        } else if (Address6.isValid(relay)) {
            return [2, relay];
        }

        return [3, relay];
    }

    protected static encode_relay (
        writer: Writer,
        relayType: number,
        relayValue: string
    ): void {
        switch (relayType) {
            case 0:
                return;
            case 1:
                writer.bytes(Buffer.from((new Address4(relayValue)).toArray()));
                return;
            case 2:
                writer.bytes(Buffer.from((new Address6(relayValue)).toUnsignedByteArray()));
                return;
            case 3:
                // RFC 8777 §4.2.4: "For the reasons given in Section 4 of
                // RFC 3597, compression MUST NOT be used."
                Name.encode_uncompressed(writer, relayValue);
                return;
            default:
                throw new Error('Unsupported relay type');
        }
    }
}

export namespace AMTRELAY {
    export type Record = {
        /** The relay precedence value */
        precedence: number;
        /** Discovery optional bit */
        discoveryOptional: boolean;
        /** The relay address or domain name. Omitted when relay-type is 0
         *  (no relay) per RFC 8777 §4.2.3. */
        relay?: string;
    };
}
