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

/**
 * DNS protocol validation limits.
 */

/**
 * Maximum length of a DNS name (including length octets)
 * RFC 1035 Section 2.3.4
 */
export const DNS_MAX_NAME_LENGTH = 255;

/**
 * Maximum length of a single DNS label
 * RFC 1035 Section 2.3.1
 */
export const DNS_MAX_LABEL_LENGTH = 63;

/**
 * Maximum depth of name compression pointers traversed during decode.
 * Pointer chains exceeding this depth raise POINTER_DEPTH_EXCEEDED.
 */
export const DNS_MAX_POINTER_DEPTH = 16;

/**
 * Maximum number of records permitted in each packet section. Wire-side
 * u16 counts above this cap are rejected on decode and on the encode buffer
 * getter. Implementation-defined; the protocol itself allows up to 65535.
 */
export const DNS_MAX_SECTION_COUNT = 100;

/**
 * Maximum length of a DNS message over TCP
 * RFC 1035 Section 4.2.2
 */
export const DNS_MAX_TCP_MESSAGE_LENGTH = 65535;

/**
 * Maximum length of RDATA field
 * Limited by 16-bit length field in resource records
 */
export const DNS_MAX_RDATA_LENGTH = 65535;

/**
 * Maximum length of a character string
 * RFC 1035 Section 3.3
 */
export const DNS_MAX_STRING_LENGTH = 255;

/**
 * Minimum DNS packet size (header only)
 */
export const DNS_MIN_PACKET_SIZE = 12;

/**
 * Exclusive upper bound on the type-bitmap Window Block Number
 * (RFC 4034 §4.1.2). The window is encoded as a single octet, so accepted
 * values are 0-255; this constant is compared with `>=` so a window equal
 * to 256 is rejected.
 */
export const DNS_MAX_TYPE_BITMAP_WINDOW_EXCLUSIVE = 256;

/**
 * Minimum type bitmap window length
 */
export const DNS_MIN_TYPE_BITMAP_LENGTH = 1;

/**
 * Maximum type bitmap window length
 */
export const DNS_MAX_TYPE_BITMAP_LENGTH = 32;

/**
 * RR type ids that represent pseudo-types (meta / query-only / EDNS / transaction
 * RRs that do not appear in zone data). RFC 4034 §4.1.2 requires that bits
 * representing these types MUST be clear in NSEC/NSEC3/CSYNC type bitmaps and
 * MUST be ignored on read. Members:
 *   41  OPT    (RFC 6891)
 *   249 TKEY   (RFC 2930)
 *   250 TSIG   (RFC 8945)
 *   251 IXFR   (RFC 1995, query-only)
 *   252 AXFR   (RFC 5936, query-only)
 *   253 MAILB  (RFC 1035 §3.2.3, query-only)
 *   254 MAILA  (RFC 1035 §3.2.3, query-only)
 *   255 ANY/*  (RFC 1035 §3.2.3, query-only)
 */
export const DNS_PSEUDO_RTYPES: ReadonlySet<number> = new Set<number>([
    41, 249, 250, 251, 252, 253, 254, 255
]);

/**
 * Error messages for validation failures
 */
export const ValidationErrors = {
    INSUFFICIENT_BUFFER: (context: string, required: number, available: number) =>
        `${context}: insufficient buffer (need ${required} bytes, have ${available})`,
    NEGATIVE_LENGTH: (context: string, value: number) =>
        `${context}: negative length not allowed (got ${value})`,
    INVALID_POINTER: (context: string, offset: number, bufferSize: number) =>
        `${context}: invalid compression pointer offset ${offset} (buffer size: ${bufferSize})`,
    FORWARD_POINTER: (context: string, offset: number, current: number) =>
        `${context}: compression pointer points forward (offset ${offset} >= current ${current})`,
    POINTER_DEPTH_EXCEEDED: (depth: number) =>
        `Name compression depth exceeded (max ${DNS_MAX_POINTER_DEPTH}, got ${depth})`,
    NAME_TOO_LONG: (length: number) =>
        `DNS name exceeds maximum length (max ${DNS_MAX_NAME_LENGTH} bytes, got ${length})`,
    LABEL_TOO_LONG: (length: number) =>
        `DNS label exceeds maximum length (max ${DNS_MAX_LABEL_LENGTH} bytes, got ${length})`,
    SECTION_COUNT_EXCEEDED: (section: string, count: number) =>
        `${section} count exceeds limit (max ${DNS_MAX_SECTION_COUNT}, got ${count})`,
    TCP_MESSAGE_TOO_LONG: (length: number) =>
        `TCP message exceeds maximum length (max ${DNS_MAX_TCP_MESSAGE_LENGTH}, got ${length})`,
    STRING_TOO_LONG: (length: number) =>
        `String exceeds maximum length (max ${DNS_MAX_STRING_LENGTH} bytes, got ${length})`,
    RDATA_TOO_LONG: (length: number) =>
        `RDATA exceeds maximum length (max ${DNS_MAX_RDATA_LENGTH}, got ${length})`,
    INVALID_TYPE_BITMAP_WINDOW: (window: number) =>
        'Type bitmap window number out of range ' +
        `(max ${DNS_MAX_TYPE_BITMAP_WINDOW_EXCLUSIVE - 1}, got ${window})`,
    TYPE_BITMAP_WINDOW_ORDER: (window: number, previous: number) =>
        `FORMERR: type bitmap window ${window} not greater than previous window ${previous} ` +
        '(RFC 4034 §4.1.2: blocks ordered by Window Block Number)',
    INVALID_TYPE_BITMAP_LENGTH: (length: number) =>
        'Type bitmap length out of range ' +
        `(must be ${DNS_MIN_TYPE_BITMAP_LENGTH}-${DNS_MAX_TYPE_BITMAP_LENGTH}, got ${length})`,
    PSEUDO_TYPE_IN_BITMAP: (typeId: number) =>
        `FORMERR: type bitmap contains pseudo-type ${typeId} ` +
        '(RFC 4034 §4.1.2: bits representing pseudo-types MUST be clear)',
    ZERO_BYTE_CONSUMPTION: (context: string) =>
        `${context}: loop consumed zero bytes (potential infinite loop)`,
    PACKET_TOO_SMALL: (size: number) =>
        `Packet too small (min ${DNS_MIN_PACKET_SIZE} bytes, got ${size})`,
    INVALID_RESPONSE_ID: (expected: number, received: number) =>
        `Message received with invalid ID. Expected ${expected}; Received ${received}`,
    INVALID_RESPONSE_QR: () =>
        'Response QR bit is not set (RFC 1035 §4.1.1: message is a query, not a response).',
    QUESTION_SECTION_MISMATCH: () =>
        'Response question section does not match query (RFC 5452 §9.1).',
    MALFORMED_RESPONSE: () =>
        'Malformed response detected; could not decode.',
    LABEL_NON_ASCII: (byte: number) =>
        `Name label contains non-ASCII byte 0x${byte.toString(16).padStart(2, '0').toUpperCase()} (RFC 1035 §3.1)`,
    OPT_MISPLACED: (section: 'answer' | 'authority') =>
        `FORMERR: OPT RR in ${section} section ` +
        '(RFC 6891 §6.1.1: OPT MUST appear only in the additional section)',
    OPT_MULTIPLE: (count: number) =>
        `FORMERR: multiple OPT RRs in DNS message per RFC 6891 §6.1.1 (got ${count})`,
    TSIG_MISPLACED: (section: 'answer' | 'authority') =>
        `FORMERR: TSIG RR in ${section} section ` +
        '(RFC 8945 §5.2: TSIG MUST appear only as the last RR in the additional section)',
    TSIG_NOT_LAST: (position: number, total: number) =>
        `FORMERR: TSIG RR at position ${position} of ${total} in additional section ` +
        '(RFC 6891 §6.1.1 / RFC 8945 §5.2: TSIG MUST be the last RR)',
    TSIG_MULTIPLE: (count: number) =>
        `FORMERR: multiple TSIG RRs in DNS message per RFC 8945 §5.2 (got ${count})`,
    SIG0_MISPLACED: (section: 'answer' | 'authority') =>
        `FORMERR: SIG(0) RR in ${section} section ` +
        '(RFC 2931 §3.1: SIG(0) MUST appear only as the last RR in the additional section)',
    SIG0_NOT_LAST: (position: number, total: number) =>
        `FORMERR: SIG(0) RR at position ${position} of ${total} in additional section ` +
        '(RFC 6891 §6.1.1 / RFC 2931 §3.1: SIG(0) MUST be the last RR)',
    SIG0_MULTIPLE: (count: number) =>
        `FORMERR: multiple SIG(0) RRs in DNS message per RFC 2931 §3.1 (got ${count})`
};
