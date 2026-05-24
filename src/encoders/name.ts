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

import type { Reader, Writer } from '@gibme/bytepack';
import {
    DNS_MAX_LABEL_LENGTH,
    DNS_MAX_NAME_LENGTH,
    DNS_MAX_POINTER_DEPTH,
    ValidationErrors
} from '../constants/validation';
import { validateBufferLength, validatePointerOffset } from '../utils/validation';

export class Name {
    /**
     * Decodes a name from the byte stream.
     *
     * When `isEmail` is true, the first label of the decoded name is treated
     * as the local part of a mailbox (RFC 1035 Section 8 / RFC 1183 Section 2.2)
     * and the remaining labels form the domain. The local-part label is
     * returned literally — its bytes may include `.` characters that are part
     * of the local part, not label separators. Recursive descent into
     * compression pointers does NOT carry `isEmail`, because compression
     * pointers reference a domain suffix, never a mailbox local part.
     *
     * @param reader
     * @param isEmail
     * @param visited
     * @param depth
     * @param totalLength
     */
    public static decode (
        reader: Reader,
        isEmail = false,
        visited = new Set<number>(),
        depth = 0,
        totalLength = 0
    ): string {
        // Bound the compression pointer chain depth.
        if (depth > DNS_MAX_POINTER_DEPTH) {
            throw new Error(ValidationErrors.POINTER_DEPTH_EXCEEDED(depth));
        }

        const labels: string[] = [];
        const bufferStart = 0;
        const bufferSize = reader.length;

        while (true) {
            const offset = reader.offset;

            // Check for cyclic pointers
            if (visited.has(offset)) {
                throw new Error('Cyclic compression pointer detected');
            }

            visited.add(offset);

            // Validate buffer has at least 1 byte for length
            validateBufferLength(reader, 1, 'Name length byte');

            const length = reader.uint8_t().toJSNumber();

            // Compression pointer
            if ((length & 0xC0) === 0xC0) {
                // Validate buffer has second byte of pointer
                validateBufferLength(reader, 1, 'Compression pointer second byte');

                const secondByte = reader.uint8_t().toJSNumber();

                const pointerOffset = ((length & 0x3F) << 8) | secondByte;

                // Validate pointer offset
                validatePointerOffset(
                    pointerOffset,
                    bufferStart,
                    offset,
                    bufferSize,
                    'Name compression pointer'
                );

                const savedOffset = reader.offset;

                reader.reset(pointerOffset);

                // Compression pointers reference a domain suffix per RFC 1035 §4.1.4,
                // so isEmail is intentionally not propagated through the recursion.
                const decodedName = Name.decode(reader, false, visited, depth + 1, totalLength);

                // totalLength already counts the local labels' wire bytes
                // (each loop iteration adds length + 1). decodedName is ASCII
                // per writeLabel, so its uncompressed wire form is
                // decodedName.length + 2 (leading length octet + trailing
                // null; dots become length octets), or 1 when empty.
                const decodedWireLength = decodedName.length === 0
                    ? 1
                    : decodedName.length + 2;

                const newTotalLength = totalLength + decodedWireLength;

                if (newTotalLength > DNS_MAX_NAME_LENGTH) {
                    throw new Error(ValidationErrors.NAME_TOO_LONG(newTotalLength));
                }

                if (decodedName.length > 0) {
                    labels.push(...decodedName.split('.'));
                }

                reader.reset(savedOffset);

                break;
            }

            // End of name
            if (length === 0) break;

            // Validate label length
            if (length > DNS_MAX_LABEL_LENGTH) {
                throw new Error(ValidationErrors.LABEL_TOO_LONG(length));
            }

            // Validate buffer has label data
            validateBufferLength(reader, length, 'Name label data');

            const labelBytes = reader.bytes(length);

            // Mirror Name.writeLabel's > 0x7F rejection so the codec
            // round-trips symmetrically (RFC 1035 §3.1).
            for (let j = 0; j < labelBytes.length; j++) {
                const byte = labelBytes[j];
                if (byte > 0x7F) {
                    throw new Error(ValidationErrors.LABEL_NON_ASCII(byte));
                }
            }

            // After the validation above every byte is <= 0x7F, so 'latin1'
            // (1:1 byte-to-codepoint) yields the same string as 'ascii' but
            // without the high-bit mask and without the spread-args cost of
            // String.fromCharCode(...labelBytes).
            labels.push(labelBytes.toString('latin1'));

            // Track total name length (label + length byte)
            totalLength += length + 1;

            if (totalLength > DNS_MAX_NAME_LENGTH) {
                throw new Error(ValidationErrors.NAME_TOO_LONG(totalLength));
            }
        }

        if (isEmail) {
            if (labels.length === 0) return '';

            const [localPart, ...domainLabels] = labels;

            if (domainLabels.length === 0) return localPart;

            return `${localPart}@${domainLabels.join('.')}`;
        }

        return labels.join('.');
    }

    /**
     * Writes one DNS label into `buffer` at `offset` (length octet followed by
     * ASCII bytes), validating against {@link DNS_MAX_LABEL_LENGTH},
     * {@link DNS_MAX_NAME_LENGTH}, and the ASCII range. Returns the new offset.
     * Shared by {@link Name.compress} and {@link Name.encode_uncompressed} so
     * the two paths can never drift on validation rules.
     *
     * RFC 1035 §3.1 reserves the zero-length label for the root terminator;
     * a zero-length label in the middle of a name is malformed (it would
     * terminate the wire name early and silently truncate any subsequent
     * labels). Root encoding is handled by the early-return branches in
     * Name.compress and Name.encode_uncompressed, so writeLabel never has a
     * legitimate reason to emit a 0x00 length octet.
     */
    private static writeLabel (buffer: Buffer, offset: number, label: string): number {
        if (label.length < 1) {
            throw new Error(
                'DNS label MUST contain at least one octet per RFC 1035 §3.1 ' +
                '(zero-length labels are reserved for the root terminator and ' +
                'are not allowed in the middle of a name)');
        }

        if (label.length > DNS_MAX_LABEL_LENGTH) {
            throw new Error(ValidationErrors.LABEL_TOO_LONG(label.length));
        }

        if (offset + label.length + 2 > DNS_MAX_NAME_LENGTH) {
            throw new Error(ValidationErrors.NAME_TOO_LONG(offset + label.length + 2));
        }

        buffer[offset++] = label.length;

        for (let j = 0; j < label.length; j++) {
            const charCode = label.charCodeAt(j);

            if (charCode > 127) {
                throw new Error(`Label "${label}" contains non-ASCII characters`);
            }

            buffer[offset++] = charCode;
        }

        return offset;
    }

    /**
     * Returns a new compression index
     */
    public static newCompressionIndex (): Name.CompressionIndex {
        return new Map<string, number>();
    }

    /**
     * Compresses the given name using the specified parameters.
     *
     * When `isEmail` is true, the input is interpreted as a mailbox per
     * RFC 1035 Section 8: the substring before the first `@` is encoded as
     * a single literal DNS label (which may contain `.` characters), and
     * the substring after `@` is encoded as a normal domain name with
     * suffix compression. The local-part label is NOT inserted into the
     * compression index because it is not a real domain suffix; only the
     * trailing domain labels are indexed for downstream pointer reuse.
     *
     * If `isEmail` is true but the name contains no `@`, the input is
     * treated as an already-domain-shaped form (e.g. external SOA rname
     * already encoded as `admin.example.com`) and compressed as a regular
     * domain.
     *
     * @param name
     * @param index
     * @param packetOffset
     * @param isEmail
     */
    public static compress (
        name: string,
        index: Name.CompressionIndex,
        packetOffset: number,
        isEmail = false
    ): Buffer {
        if (!name || name === '.') {
            return Buffer.from([0]);
        }

        if (isEmail) {
            const at = name.indexOf('@');

            if (at >= 0) {
                const localPart = name.slice(0, at);
                const domain = name.slice(at + 1);

                // RFC 1035 §3.1: a label must be at least one octet (zero-
                // length labels are reserved for the root terminator); RFC
                // 1035 §8 / RFC 1183 §2.2 mailbox encodings rely on the
                // local-part being a real one-octet-plus label.
                if (localPart.length === 0) {
                    throw new Error(
                        'DNS mailbox local-part MUST contain at least one octet ' +
                        'per RFC 1035 §3.1 / §8 (got empty local-part)');
                }
                if (localPart.length > DNS_MAX_LABEL_LENGTH) {
                    throw new Error(ValidationErrors.LABEL_TOO_LONG(localPart.length));
                }

                const localBuffer = Buffer.alloc(1 + localPart.length);

                localBuffer[0] = localPart.length;

                for (let j = 0; j < localPart.length; j++) {
                    const charCode = localPart.charCodeAt(j);

                    if (charCode > 127) {
                        throw new Error(`Label "${localPart}" contains non-ASCII characters`);
                    }

                    localBuffer[1 + j] = charCode;
                }

                const domainBuffer = Name.compress(domain, index, packetOffset + localBuffer.length, false);

                if (localBuffer.length + domainBuffer.length > DNS_MAX_NAME_LENGTH + 1) {
                    throw new Error(ValidationErrors.NAME_TOO_LONG(localBuffer.length + domainBuffer.length));
                }

                return Buffer.concat([localBuffer, domainBuffer]);
            }
        }

        const cleanName = (name.endsWith('.') ? name.slice(0, -1) : name);

        const labels = cleanName.split('.');

        const resultBuffer = Buffer.alloc(DNS_MAX_NAME_LENGTH + 1); // Max possible name size + null terminator

        let currentOffset = 0;

        for (let i = 0; i < labels.length; i++) {
            const suffix = labels.slice(i).join('.');

            if (index.has(suffix)) {
                // RFC 1035 §2.3.4: 255-octet cap on the uncompressed name.
                // currentOffset is the local bytes already emitted; the
                // dotted suffix's wire form is suffix.length + 2 (leading
                // length octet + trailing null; dots become length octets).
                const decodedLength = currentOffset + suffix.length + 2;

                if (decodedLength > DNS_MAX_NAME_LENGTH) {
                    throw new Error(ValidationErrors.NAME_TOO_LONG(decodedLength));
                }

                const compressionOffset = index.get(suffix)!;

                const pointer = 0xC000 | compressionOffset;

                resultBuffer[currentOffset++] = (pointer >> 8) & 0xFF;

                resultBuffer[currentOffset++] = pointer & 0xFF;

                return resultBuffer.subarray(0, currentOffset);
            }

            const absoluteOffset = packetOffset + currentOffset;

            if (absoluteOffset <= 0x3FFF && !index.has(suffix)) {
                index.set(suffix, absoluteOffset);
            }

            currentOffset = Name.writeLabel(resultBuffer, currentOffset, labels[i]);
        }

        resultBuffer[currentOffset++] = 0;

        return resultBuffer.subarray(0, currentOffset);
    }

    /**
     * Encodes the given name with the specified parameters into the given Writer instance
     * @param writer
     * @param name
     * @param index
     * @param isEmail
     */
    public static encode (writer: Writer, name: string, index: Name.CompressionIndex, isEmail = false): void {
        const buffer = Name.compress(name, index, writer.length, isEmail);
        writer.bytes(buffer);
    }

    /**
     * Encodes a name to the wire WITHOUT DNS name compression. Several specs
     * require uncompressed encoding for specific RDATA fields:
     *
     * - RFC 4034 §3.1.7: RRSIG Signer's Name MUST NOT be compressed.
     * - RFC 4025 §2.4: IPSECKEY gateway domain name (gateway type 3) MUST NOT
     *   be compressed.
     * - RFC 9460 §2.2: All names within an SVCB or HTTPS RR MUST NOT be
     *   compressed.
     * - RFC 3597 §4 + per-type RFCs: NSEC, DNAME, SRV, NAPTR, KX, HIP, TSIG,
     *   TKEY, AMTRELAY, RP, AFSDB and other post-RFC1035 RDATA names MUST NOT
     *   be compressed.
     *
     * When `isEmail` is true, the input is interpreted as a mailbox per
     * RFC 1035 §8: the substring before the first `@` is encoded as a single
     * literal DNS label (which may contain `.` characters that are part of
     * the local part, not label separators), and the substring after `@` is
     * encoded as a normal domain name. Used by RP (RFC 1183 §2) under the
     * RFC 3597 §4 prohibition. Mirrors `Name.compress`'s `isEmail` parameter
     * but emits via the uncompressed path. If `isEmail` is true but the input
     * contains no `@`, the input is treated as already-domain-shaped.
     *
     * This helper writes labels followed by the 0x00 terminator directly to
     * the supplied Writer and never consults or updates a compression index.
     * Length and ASCII validation match the rules enforced by Name.compress.
     *
     * @param writer
     * @param name
     * @param isEmail
     */
    public static encode_uncompressed (writer: Writer, name: string, isEmail = false): void {
        if (!name || name === '.') {
            writer.uint8_t(0);
            return;
        }

        const buffer = Buffer.alloc(DNS_MAX_NAME_LENGTH + 1);

        let offset = 0;
        let domain = name;

        if (isEmail) {
            const at = name.indexOf('@');

            if (at >= 0) {
                const localPart = name.slice(0, at);

                // RFC 1035 §3.1 / §8: mailbox local-part must be a non-empty
                // single label. Mirrors the explicit check in Name.compress
                // so the uncompressed and compressed mailbox paths surface
                // the same error class instead of relying on writeLabel's
                // generic zero-length-label message.
                if (localPart.length === 0) {
                    throw new Error(
                        'DNS mailbox local-part MUST contain at least one octet ' +
                        'per RFC 1035 §3.1 / §8 (got empty local-part)');
                }

                offset = Name.writeLabel(buffer, 0, localPart);
                domain = name.slice(at + 1);
            }
        }

        if (domain.length > 0 && domain !== '.') {
            const cleanDomain = domain.endsWith('.') ? domain.slice(0, -1) : domain;

            for (const label of cleanDomain.split('.')) {
                offset = Name.writeLabel(buffer, offset, label);
            }
        }

        buffer[offset++] = 0;

        writer.bytes(buffer.subarray(0, offset));
    }
}

export namespace Name {
    /**
     * A mapping of already used labels within a byte stream
     */
    export type CompressionIndex = Map<string, number>;
}
