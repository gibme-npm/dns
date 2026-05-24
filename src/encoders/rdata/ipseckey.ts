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
import { Name } from '../';
import { Address4, Address6 } from 'ip-address';
import { validateBufferLength, validateNonNegativeLength } from '../../utils/validation';

/**
 * Encoder for DNS IPSECKEY (IPsec Key) resource records (Type 45).
 *
 * Stores IPsec public keys and gateway information for opportunistic encryption.
 *
 * @see RFC 4025
 */
export class IPSECKEY {
    /** IANA resource record type identifier */
    public static readonly type: number = 45;

    /**
     * Decodes an IPSECKEY record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded IPSECKEY record
     */
    public static decode (reader: Reader): IPSECKEY.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'IPSECKEY RDATA length');
        let rdataLength = reader.uint16_t(true).toJSNumber();

        // Validate minimum fields are available
        validateBufferLength(reader, 3, 'IPSECKEY fixed fields');

        const precedence = reader.uint8_t().toJSNumber();
        rdataLength -= 1;

        const gatewayType = reader.uint8_t().toJSNumber();
        rdataLength -= 1;

        const algorithm = reader.uint8_t().toJSNumber();
        rdataLength -= 1;

        const [gateway, gatewayLength] = IPSECKEY.decode_gateway(reader, gatewayType);
        rdataLength -= gatewayLength;

        validateNonNegativeLength(rdataLength, 'IPSECKEY public key length');

        const publicKey = reader.bytes(rdataLength);

        return {
            precedence,
            algorithm,
            gateway,
            publicKey
        };
    }

    /**
     * Encodes an IPSECKEY record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the IPSECKEY record to encode
     */
    public static encode (
        writer: Writer,
        data: Omit<IPSECKEY.Record, 'gatewayType'>
    ): void {
        const temp = new Writer();

        temp.uint8_t(data.precedence ?? 0);

        const [gatewayType, gatewayValue] = IPSECKEY.determine_gateway_type(data.gateway);

        temp.uint8_t(gatewayType);

        temp.uint8_t(data.algorithm ?? 0);

        IPSECKEY.encode_gateway(temp, gatewayType, gatewayValue);

        temp.bytes(data.publicKey ?? Buffer.alloc(0));

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }

    protected static decode_gateway (
        reader: Reader,
        gatewayType: number
    ): [string | undefined, number] {
        switch (gatewayType) {
            case 0:
                return [undefined, 0];
            case 1:
                return [Address4.fromHex(reader.bytes(4).toString('hex')).address, 4];
            case 2:
                return [Address6.fromUnsignedByteArray([...reader.bytes(16)]).address, 16];
            case 3: {
                const before = reader.unreadBytes;

                // Decoder is Postel-permissive: accepts compressed names even
                // though RFC 4025 §2.3 (RDATA Format - Gateway Type) says
                // gateway type 3 MUST NOT be compressed on emit. A reject
                // mode would break legacy non-conformant relays.
                const gateway = Name.decode(reader);

                const after = reader.unreadBytes;

                return [gateway, (before - after)];
            }
            default:
                throw new Error('Invalid gateway type');
        }
    }

    protected static determine_gateway_type (gateway?: string): [number, string] {
        if (!gateway) {
            return [0, ''];
        }

        if (Address4.isValid(gateway)) {
            return [1, gateway];
        } else if (Address6.isValid(gateway)) {
            return [2, gateway];
        }

        return [3, gateway];
    }

    protected static encode_gateway (
        writer: Writer,
        gatewayType: number,
        gatewayValue: string
    ): void {
        switch (gatewayType) {
            case 0:
                return;
            case 1:
                writer.bytes(Buffer.from((new Address4(gatewayValue)).toArray()));
                return;
            case 2:
                writer.bytes(Buffer.from((new Address6(gatewayValue)).toUnsignedByteArray()));
                return;
            case 3:
                // RFC 4025 §2.3 (RDATA Format - Gateway Type): "The domain
                // name MUST NOT be compressed."
                Name.encode_uncompressed(writer, gatewayValue);
                return;
            default:
                throw new Error('Invalid gateway type');
        }
    }
}

export namespace IPSECKEY {
    export type Record = {
        /** Precedence for this record */
        precedence: number;
        /** Public key algorithm (0=none, 1=DSA, 2=RSA, 3=ECDSA) */
        algorithm: number;
        /** The gateway address or domain name */
        gateway?: string;
        /** The public key material */
        publicKey: Buffer;
    }
}
