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
import { Address4, Address6 } from 'ip-address';
import { ValidationErrors } from '../../constants/validation';
import { validateBufferLength, validateNonNegativeLength } from '../../utils/validation';

export type ParameterValue = Buffer | string | undefined | number;

type Parameters = Record<number, ParameterValue[]>;

/**
 * Encoder for DNS SVCB (Service Binding) resource records (Type 64).
 *
 * Provides alternative endpoints and associated parameters for a service.
 *
 * @see RFC 9460
 */
export class SVCB {
    /** IANA resource record type identifier */
    public static readonly type: number = 64;

    /**
     * Decodes an SVCB record from the byte stream.
     *
     * @param reader - the byte stream reader
     * @returns the decoded SVCB record
     */
    public static decode (reader: Reader): SVCB.Record {
        // Validate and read RDATA length
        validateBufferLength(reader, 2, 'SVCB RDATA length');
        const rdataLength = reader.uint16_t(true).toJSNumber();

        // Read priority
        validateBufferLength(reader, 2, 'SVCB priority');
        const priority = reader.uint16_t(true).toJSNumber();

        // Read target name. Decoder is Postel-permissive: accepts compressed
        // names even though RFC 9460 §2.2 says all names within an SVCB or
        // HTTPS RR MUST NOT be compressed on emit. A reject mode would break
        // legacy non-conformant relays.
        const beforeTarget = reader.unreadBytes;
        const target = Name.decode(reader);
        const targetLength = beforeTarget - reader.unreadBytes;

        // Calculate remaining length for parameters
        let remainingLength = rdataLength - 2 - targetLength;
        validateNonNegativeLength(remainingLength, 'SVCB after target');

        const parameters: Parameters = {};

        let lastKey = -1;

        while (remainingLength > 0) {
            // Validate buffer has key and length fields
            validateBufferLength(reader, 4, 'SVCB parameter header');

            const key = reader.uint16_t(true).toJSNumber();

            // RFC 9460 §2.2: SvcParamKeys SHALL appear in increasing numeric
            // order; clients SHALL consider the RR malformed otherwise. Strict
            // monotonic (key <= lastKey) also rejects duplicates.
            if (key <= lastKey) {
                throw new Error(
                    'SVCB SvcParamKeys must appear in strictly increasing order per ' +
                    `RFC 9460 §2.2 (got key ${key} after key ${lastKey})`);
            }
            lastKey = key;

            const parameterLength = reader.uint16_t(true).toJSNumber();

            remainingLength -= 4;
            validateNonNegativeLength(remainingLength, 'SVCB after parameter header');

            // Validate parameter length doesn't exceed remaining data
            if (parameterLength > remainingLength) {
                throw new Error(`SVCB parameter length ${parameterLength} exceeds remaining data ${remainingLength}`);
            }

            parameters[key] ??= [];

            // RFC 9460 / 9461 / 9540 wire-format length conformance per
            // SvcParamKey. Fires once per SvcParam before the inner per-value
            // loop. Each branch throws with the same idiom as ZONEMD/NSEC3/URI:
            // explicit RFC citation and the actual offending length.
            switch (key) {
                case 0: // mandatory (RFC 9460 §8): list of 16-bit SvcParamKey IDs
                    if (parameterLength === 0 || parameterLength % 2 !== 0) {
                        throw new Error(
                            'SVCB SvcParamKey 0 (mandatory) wire value length MUST be ' +
                            'a non-zero multiple of 2 octets per RFC 9460 §8 ' +
                            `(got ${parameterLength})`);
                    }
                    break;
                case 1: // alpn (RFC 9460 §7.1.1): at least one alpn-id
                    if (parameterLength === 0) {
                        throw new Error(
                            'SVCB SvcParamKey 1 (alpn) MUST contain at least one ' +
                            'alpn-id per RFC 9460 §7.1.1 (got empty value)');
                    }
                    break;
                case 2: // no-default-alpn (RFC 9460 §7.1.1): wire MUST be empty
                    if (parameterLength !== 0) {
                        throw new Error(
                            'SVCB SvcParamKey 2 (no-default-alpn) wire value MUST be ' +
                            `empty per RFC 9460 §7.1.1 (got ${parameterLength} bytes)`);
                    }
                    // Round-trip preservation: encoder emits 0 bytes for [undefined];
                    // pushing undefined here keeps decode then encode stable.
                    parameters[key].push(undefined);
                    break;
                case 3: // port (RFC 9460 §7.2): exactly one 2-octet value
                    if (parameterLength !== 2) {
                        throw new Error(
                            'SVCB SvcParamKey 3 (port) wire value MUST be exactly ' +
                            `2 octets per RFC 9460 §7.2 (got ${parameterLength})`);
                    }
                    break;
                case 4: // ipv4hint (RFC 9460 §7.3): non-empty list of 4-octet addresses
                    if (parameterLength === 0 || parameterLength % 4 !== 0) {
                        throw new Error(
                            'SVCB SvcParamKey 4 (ipv4hint) wire value length MUST be ' +
                            'a non-zero multiple of 4 octets per RFC 9460 §7.3 ' +
                            `(got ${parameterLength})`);
                    }
                    break;
                case 6: // ipv6hint (RFC 9460 §7.3): non-empty list of 16-octet addresses
                    if (parameterLength === 0 || parameterLength % 16 !== 0) {
                        throw new Error(
                            'SVCB SvcParamKey 6 (ipv6hint) wire value length MUST be ' +
                            'a non-zero multiple of 16 octets per RFC 9460 §7.3 ' +
                            `(got ${parameterLength})`);
                    }
                    break;
                case 8: // ohttp (RFC 9540 §4): wire MUST be empty
                    if (parameterLength !== 0) {
                        throw new Error(
                            'SVCB SvcParamKey 8 (ohttp) wire value MUST be empty per ' +
                            `RFC 9540 §4 (got ${parameterLength} bytes)`);
                    }
                    break;
            }

            // Keys 2 and 8 are presence-flag with mandatory empty wire value.
            // Both are fully resolved upfront; skip the inner loop so we do
            // not depend on the ZERO_BYTE_CONSUMPTION guard for these.
            if (key === 2 || key === 8) {
                remainingLength -= parameterLength;
                validateNonNegativeLength(remainingLength, `SVCB after parameter ${key}`);
                continue;
            }

            let paramBytesConsumed = 0;

            while (paramBytesConsumed < parameterLength) {
                const beforeParam = reader.unreadBytes;

                switch (key) {
                    case 0: { // mandatory: sequence of 16-bit SvcParamKey IDs.
                        // RFC 9460 §8 listed-key content integrity is enforced
                        // here per-iteration: strictly increasing, no duplicates,
                        // no key 0 self-reference. Avoids a second pass over
                        // parameters[0] after the loop.
                        validateBufferLength(reader, 2, 'SVCB mandatory key');
                        const listed = reader.uint16_t(true).toJSNumber();
                        if (listed === 0) {
                            throw new Error(
                                'SVCB SvcParamKey 0 (mandatory) MUST NOT include itself ' +
                                'in its own value-list per RFC 9460 §8');
                        }
                        const list = parameters[key] as number[];
                        if (list.length > 0 && listed <= list[list.length - 1]) {
                            throw new Error(
                                'SVCB SvcParamKey 0 (mandatory) listed keys MUST be in ' +
                                'strictly increasing numeric order with no duplicates ' +
                                `per RFC 9460 §8 (got ${list[list.length - 1]} then ${listed})`);
                        }
                        list.push(listed);
                        break;
                    }
                    case 1: // alpn: ASCII protocol identifiers
                        parameters[key].push(String.decode(reader).toString('utf8'));
                        break;
                    case 3: // port: single 2-octet value (upfront check guarantees length)
                        validateBufferLength(reader, 2, 'SVCB port');
                        parameters[key].push(reader.uint16_t(true).toJSNumber());
                        break;
                    case 4: // ipv4hint
                        validateBufferLength(reader, 4, 'SVCB IPv4 hint');
                        parameters[key].push(Address4.fromHex(reader.bytes(4).toString('hex')).address);
                        break;
                    case 6: // ipv6hint
                        validateBufferLength(reader, 16, 'SVCB IPv6 hint');
                        parameters[key].push(Address6.fromUnsignedByteArray([...reader.bytes(16)]).address);
                        break;
                    case 7: { // dohpath (RFC 9461 §5: single-valued UTF-8 URI template, no DNS framing, no terminator)
                        const length = parameterLength - paramBytesConsumed;
                        parameters[key].push(reader.bytes(length).toString('utf8'));
                        break;
                    }
                    case 5: // ech
                    default: {
                        const echLength = parameterLength - paramBytesConsumed;
                        parameters[key].push(reader.bytes(echLength));
                        break;
                    }
                }

                const afterParam = reader.unreadBytes;
                const consumed = beforeParam - afterParam;

                // Detect zero-byte consumption (infinite loop)
                if (consumed === 0) {
                    throw new Error(ValidationErrors.ZERO_BYTE_CONSUMPTION(`SVCB parameter ${key}`));
                }

                paramBytesConsumed += consumed;
            }

            remainingLength -= parameterLength;
            validateNonNegativeLength(remainingLength, `SVCB after parameter ${key}`);
        }

        // RFC 9460 §8 self-consistency: every key listed in the mandatory
        // (SvcParamKey 0) value-list MUST also appear as a present SvcParam in
        // this RR. Key 0 self-reference is already rejected inside the loop, so
        // a listed id never legitimately equals 0 here; presence-flag keys 2/8
        // are stored as [undefined] and so correctly register as present.
        const mandatory = parameters[0] as number[] | undefined;
        if (mandatory) {
            for (const listed of mandatory) {
                if (parameters[listed] === undefined) {
                    throw new Error(
                        `SVCB SvcParamKey 0 (mandatory) lists key ${listed} which is not ` +
                        'present in the SvcParams per RFC 9460 §8');
                }
            }
        }

        return {
            priority,
            target,
            parameters
        };
    }

    /**
     * Encodes an SVCB record into the byte stream.
     *
     * @param writer - the byte stream writer
     * @param data - the SVCB record to encode
     */
    public static encode (writer: Writer, data: SVCB.Record): void {
        const temp = new Writer();

        const priority = data.priority ?? 0;

        // RFC 9460 §2.4.2: in AliasMode (SvcPriority = 0), senders SHOULD
        // NOT include SvcParams and recipients MUST ignore any that are
        // present. This encoder tightens the sender obligation to MUST
        // NOT so the library cannot emit bytes recipients are required to
        // discard.
        if (priority === 0 && Object.keys(data.parameters ?? {}).length > 0) {
            throw new Error(
                'SVCB/HTTPS AliasMode (priority=0) MUST NOT carry SvcParams ' +
                'on encode per RFC 9460 §2.4.2 ' +
                '(spec: senders SHOULD NOT include, recipients MUST ignore; ' +
                'this codec tightens the sender obligation to MUST NOT)');
        }

        temp.uint16_t(priority, true);

        // RFC 9460 §2.2: names within an SVCB or HTTPS RR MUST NOT be compressed.
        Name.encode_uncompressed(temp, data.target ?? '');

        const keys = Object.keys(data.parameters ?? {})
            .map(key => {
                const id = parseInt(key, 10);
                if (Number.isNaN(id)) {
                    throw new Error(
                        `SVCB SvcParamKey "${key}" is not a numeric IANA key per RFC 9460 §14.3.2`);
                }
                return id;
            })
            .sort((a, b) => a - b);

        for (const key of keys) {
            const values = data.parameters[key] ?? [];

            // RFC 9460 / 9461 emit-side conformance: validate user-provided
            // value shape before serialization. Presence-flag keys (2, 8)
            // accept any array shape — encoder always emits a zero-length
            // value for those.
            switch (key) {
                case 0: // mandatory (RFC 9460 §8): non-empty, strictly increasing,
                    //                              no dupes, no key 0 self-ref
                    if (values.length === 0) {
                        throw new Error(
                            'SVCB SvcParamKey 0 (mandatory) MUST contain at least ' +
                            'one entry per RFC 9460 §8');
                    }
                    for (let i = 0; i < values.length; i++) {
                        const v = values[i] as number;
                        if (v === 0) {
                            throw new Error(
                                'SVCB SvcParamKey 0 (mandatory) MUST NOT include ' +
                                'itself in its own value-list per RFC 9460 §8');
                        }
                        if (i > 0 && v <= (values[i - 1] as number)) {
                            throw new Error(
                                'SVCB SvcParamKey 0 (mandatory) value list MUST be ' +
                                'strictly increasing with no duplicates per RFC 9460 §8 ' +
                                `(got ${values[i - 1]} then ${v})`);
                        }
                        // RFC 9460 §8 self-consistency: each listed key MUST also
                        // appear as a present SvcParam in this RR. `keys` is the
                        // sorted list of present SvcParamKeys; v is never 0 here.
                        if (!keys.includes(v)) {
                            throw new Error(
                                `SVCB SvcParamKey 0 (mandatory) lists key ${v} which is not ` +
                                'present in the SvcParams per RFC 9460 §8');
                        }
                    }
                    break;
                case 1: // alpn (RFC 9460 §7.1.1): at least one alpn-id
                    if (values.length === 0) {
                        throw new Error(
                            'SVCB SvcParamKey 1 (alpn) MUST contain at least one ' +
                            'alpn-id per RFC 9460 §7.1.1');
                    }
                    break;
                case 3: // port (RFC 9460 §7.2): single 2-octet value
                    if (values.length !== 1) {
                        throw new Error(
                            'SVCB SvcParamKey 3 (port) MUST be a single value per ' +
                            `RFC 9460 §7.2 (got ${values.length} entries)`);
                    }
                    break;
                case 4: // ipv4hint (RFC 9460 §7.3): non-empty
                    if (values.length === 0) {
                        throw new Error(
                            'SVCB SvcParamKey 4 (ipv4hint) MUST contain at least one ' +
                            'address per RFC 9460 §7.3');
                    }
                    break;
                case 6: // ipv6hint (RFC 9460 §7.3): non-empty
                    if (values.length === 0) {
                        throw new Error(
                            'SVCB SvcParamKey 6 (ipv6hint) MUST contain at least one ' +
                            'address per RFC 9460 §7.3');
                    }
                    break;
                case 7: // dohpath (RFC 9461 §5): single URI template
                    if (values.length !== 1) {
                        throw new Error(
                            'SVCB SvcParamKey 7 (dohpath) MUST be a single URI ' +
                            `template per RFC 9461 §5 (got ${values.length} entries)`);
                    }
                    break;
            }

            temp.uint16_t(key, true);

            const temp_value = new Writer();

            for (const value of values) {
                switch (key) {
                    case 0: // mandatory (RFC 9460 §7) — sequence of 16-bit SvcParamKey IDs
                        temp_value.uint16_t(value as number, true);
                        break;
                    case 1: // alpn
                        String.encode(temp_value, value as string);
                        break;
                    case 2: // no-default-alpn
                        break;
                    case 3: // port
                        temp_value.uint16_t(value as number, true);
                        break;
                    case 4: // ipv4hint
                        temp_value.bytes(Buffer.from((new Address4(value as string)).toArray()));
                        break;
                    case 6: // ipv6hint
                        temp_value.bytes(Buffer.from((new Address6(value as string)).toUnsignedByteArray()));
                        break;
                    case 7: // dohpath (RFC 9461 §5: UTF-8 URI template, raw bytes, no DNS framing)
                        temp_value.bytes(Buffer.from(value as string, 'utf8'));
                        break;
                    case 8: // ohttp (RFC 9540 §4: wire value MUST be empty; IANA dns-svcb registry)
                        break;
                    case 5: // ech
                    default:
                        temp_value.bytes(value as Buffer);
                        break;
                }
            }

            temp.uint16_t(temp_value.length, true);

            temp.bytes(temp_value.buffer);
        }

        writer.uint16_t(temp.length, true);

        writer.bytes(temp.buffer);
    }
}

export namespace SVCB {
    export type Record = {
        /** Service priority (0 = alias mode, >0 = service mode) */
        priority: number;
        /** Target domain name */
        target: string;
        /** Service parameters as key-value pairs */
        parameters: Parameters;
    }
}
