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

/* eslint-disable @typescript-eslint/no-unused-vars */

import { before, describe, it } from 'node:test';
import {
    RTYPE, Question, Query, Response, lookup, Packet, generateTransactionId, Answer, TXT,
    DNS_MESSAGE_CONTENT_TYPE, A, AAAA, CAA, EUI48, EUI64, LOC, RClass, RType,
    HIP, TSIG, TKEY, NSEC3, NSEC3PARAM, AVC, Name, OPT, DNS_PSEUDO_RTYPES, TypeBitMap
} from '../src';
import { createSocket } from 'node:dgram';
import { Writer, Reader } from '@gibme/bytepack';
import {
    validateBufferLength,
    validateNonNegativeLength,
    validatePointerOffset,
    getUtf8ByteLength,
    createBoundedReader,
    questionsMatch
} from '../src/utils/validation';
import { config } from 'dotenv';
import { Address4, Address6 } from 'ip-address';
import assert from 'assert';
import { walkName, findRdataStart, buildAnswerWire } from './test_utils';

config({ quiet: true });

const NAMESERVER = process.env.NAME_SERVER || '8.8.8.8';

// Helper: build a response packet, serialize to buffer, and decode back
const buildResponsePacket = (type: string, name: string, data: any, ttl = 300) => {
    const response = new Packet({
        id: 1234,
        type: 1,
        recursion_desired: true,
        recursion_available: true,
        questions: [{ type: type as any, name }],
        answers: [{ type: type as any, name, ttl, data }],
        authorities: [],
        additionals: []
    });
    const decoded = new Packet(response.buffer);
    return decoded;
};

// Sibling of buildResponsePacket that places the RR in the additional section.
// Required for TSIG (RFC 8945 §5.2) and SIG(0) (RFC 2931 §3.1) record-level
// codec tests, since placement validation in src/types/packet.ts rejects those
// types in answer / authority sections.
const buildResponsePacketInAdditionals = (type: string, name: string, data: any, ttl = 300) => {
    const response = new Packet({
        id: 1234,
        type: 1,
        recursion_desired: true,
        recursion_available: true,
        questions: [{ type: type as any, name }],
        answers: [],
        authorities: [],
        additionals: [{ type: type as any, name, ttl, data }]
    });
    const decoded = new Packet(response.buffer);
    return decoded;
};

describe('Unit Tests', () => {
    const send_question = async (question: Question.Type, server: string, port = 53): Promise<Response> => {
        const [response, error] = await lookup(question, { host: server, port });

        if (error || !response) {
            throw error;
        }

        return response;
    };

    const test_targets = new Map<RTYPE, string>([
        ['A', 'google.com'],
        ['AAAA', 'google.com'],
        ['CNAME', 'www.reuters.com'],
        ['NS', 'google.com'],
        ['MX', 'google.com'],
        ['TXT', 'google.com'],
        ['PTR', '1.1.1.1.in-addr.arpa'],
        ['SOA', 'google.com'],
        ['CAA', 'google.com'],
        ['SRV', '_sip._tcp.jabber.com'],
        ['DS', 'cloudflare.com'],
        ['DNSKEY', 'cloudflare.com'],
        ['NSEC', 'cloudflare.com']
    ]);

    let valid_server = false;

    it(`Checking ${NAMESERVER} for validity`, () => {
        assert.ok(Address4.isValid(NAMESERVER) || Address6.isValid(NAMESERVER));
        valid_server = true;
    });

    for (const [type, target] of test_targets) {
        it(`${type}: ${target}`, { skip: false }, async (t) => {
            if (!valid_server) {
                return t.skip('name server not available');
            }

            const reply = await send_question({
                type: type as any,
                name: target
            }, NAMESERVER);

            assert.notEqual(reply.answers.length, 0);
            assert.notEqual(reply.answers.filter(answer =>
                answer.type === type && answer.name === target).length, 0);
        });
    }
});

describe('Transports', { concurrency: true }, () => {
    let online = false;

    before(async () => {
        const [response] = await lookup(
            { type: 'A', name: 'google.com' },
            { host: NAMESERVER, transport: 'udp', timeout: 3000 }
        );

        online = response !== undefined;
    });

    it('DoT against 1.1.1.1 cloudflare-dns.com', { timeout: 10000 }, async (t) => {
        if (!online) return t.skip('network unavailable');

        const [response, error] = await lookup(
            { type: 'A', name: 'google.com' },
            { host: '1.1.1.1', port: 853, transport: 'dot', servername: 'cloudflare-dns.com', timeout: 5000 }
        );

        assert.ifError(error);
        assert.ok(response !== undefined);
        assert.notEqual(response.answers.length, 0);
    });

    it('DoH POST against https://1.1.1.1/dns-query', { timeout: 10000 }, async (t) => {
        if (!online) return t.skip('network unavailable');

        const [response, error] = await lookup(
            { type: 'A', name: 'google.com' },
            { url: 'https://1.1.1.1/dns-query', transport: 'doh', method: 'POST', timeout: 5000 }
        );

        assert.ifError(error);
        assert.ok(response !== undefined);
        assert.notEqual(response.answers.length, 0);
    });

    it('DoH GET against https://1.1.1.1/dns-query', { timeout: 10000 }, async (t) => {
        if (!online) return t.skip('network unavailable');

        const [response, error] = await lookup(
            { type: 'A', name: 'google.com' },
            { url: 'https://1.1.1.1/dns-query', transport: 'doh', method: 'GET', timeout: 5000 }
        );

        assert.ifError(error);
        assert.ok(response !== undefined);
        assert.notEqual(response.answers.length, 0);
    });

    it('DoH lookup sends DNS ID 0 per RFC 8484 §4.1', { timeout: 10000 }, async (t) => {
        if (!online) return t.skip('network unavailable');

        // RFC 8484 §4.1 SHOULD: DoH clients use ID 0 because HTTP correlates
        // the request and response. DNS servers echo the query ID into the
        // response (RFC 1035 §4.1.1), so a zero response.id confirms the
        // client emitted a zero query ID on the wire.
        const [response, error] = await lookup(
            { type: 'A', name: 'example.com' },
            { url: 'https://1.1.1.1/dns-query', transport: 'doh', method: 'POST', timeout: 5000 }
        );

        assert.ifError(error);
        assert.ok(response !== undefined);
        assert.strictEqual(response.id, 0,
            `DoH response.id is ${response.id}; servers echo the request ID, ` +
            'so non-zero means the client violated RFC 8484 §4.1 SHOULD');
    });

    it('DoH accepts non-200 2xx status per RFC 8484 §4.2.1', { timeout: 10000 }, async () => {
        const { createServer } = await import('node:https');
        const { readFileSync } = await import('node:fs');
        const { join } = await import('node:path');

        const fixturesDir = join(__dirname, 'fixtures');
        const key = readFileSync(join(fixturesDir, 'doh-test-key.pem'));
        const cert = readFileSync(join(fixturesDir, 'doh-test-cert.pem'));

        // DoH client emits id 0 per RFC 8484 §4.1; servers echo per RFC
        // 1035 §4.1.1, so the synthetic response must echo 0 to clear the
        // id check inside lookup().
        const wireResponse = new Response({
            id: 0,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [{ type: 'A', name: 'example.com', ttl: 300, data: '93.184.215.14' }]
        }).buffer;

        // 206 is the observable witness: a 2xx that is clearly not 200,
        // so the range check (not 200-equality) is what lets it through.
        const server = createServer({ key, cert }, (req, res) => {
            res.writeHead(206, { 'content-type': DNS_MESSAGE_CONTENT_TYPE });
            res.end(wireResponse);
        });

        await new Promise<void>((resolve, reject) => {
            server.once('error', reject);
            server.listen(0, '127.0.0.1', () => resolve());
        });
        const { port } = server.address() as { port: number };

        try {
            const [response, error] = await lookup(
                { type: 'A', name: 'example.com' },
                {
                    url: `https://localhost:${port}/dns-query`,
                    transport: 'doh',
                    method: 'POST',
                    timeout: 5000,
                    tlsOptions: { rejectUnauthorized: false }
                }
            );

            assert.ifError(error);
            assert.ok(response !== undefined);
            assert.strictEqual(response.id, 0);
            assert.notEqual(response.answers.length, 0);
        } finally {
            await new Promise<void>(resolve => server.close(() => resolve()));
        }
    });
});

describe('Validation Utilities', () => {
    describe('validateBufferLength', () => {
        it('should throw on insufficient bytes', () => {
            const reader = new Reader(Buffer.alloc(2));
            assert.throws(
                () => validateBufferLength(reader, 4, 'test'),
                /insufficient buffer/i
            );
        });

        it('should pass with exactly sufficient bytes', () => {
            const reader = new Reader(Buffer.alloc(4));
            assert.doesNotThrow(() => validateBufferLength(reader, 4, 'test'));
        });

        it('should pass with extra bytes', () => {
            const reader = new Reader(Buffer.alloc(8));
            assert.doesNotThrow(() => validateBufferLength(reader, 4, 'test'));
        });
    });

    describe('validateNonNegativeLength', () => {
        it('should throw on negative length', () => {
            assert.throws(
                () => validateNonNegativeLength(-1, 'test'),
                /negative/i
            );
        });

        it('should pass on zero', () => {
            assert.doesNotThrow(() => validateNonNegativeLength(0, 'test'));
        });

        it('should pass on positive value', () => {
            assert.doesNotThrow(() => validateNonNegativeLength(100, 'test'));
        });
    });

    describe('validatePointerOffset', () => {
        it('should reject forward pointer', () => {
            assert.throws(
                () => validatePointerOffset(50, 0, 30, 100, 'test'),
                /forward/i
            );
        });

        it('should reject out-of-bounds pointer', () => {
            assert.throws(
                () => validatePointerOffset(200, 0, 50, 100, 'test'),
                /invalid compression pointer/i
            );
        });

        it('should accept valid backward pointer', () => {
            assert.doesNotThrow(
                () => validatePointerOffset(10, 0, 50, 100, 'test')
            );
        });
    });

    describe('getUtf8ByteLength', () => {
        it('should return correct length for ASCII string', () => {
            assert.strictEqual(getUtf8ByteLength('hello'), 5);
        });

        it('should return correct length for multi-byte UTF-8 string', () => {
            assert.strictEqual(getUtf8ByteLength('\u65E5\u672C\u8A9E'), 9);
        });
    });

    describe('createBoundedReader', () => {
        it('should create a reader with exactly the requested bytes', () => {
            const reader = new Reader(Buffer.alloc(10, 0xAB));
            const bounded = createBoundedReader(reader, 4, 'test');
            assert.strictEqual(bounded.unreadBytes, 4);
        });
    });

    describe('questionsMatch', () => {
        const q = (name: string, type: RTYPE = 'A'): Question =>
            new Question(name, type, 'IN', false);

        it('should match identical question lists', () => {
            assert.strictEqual(
                questionsMatch([q('example.com')], [q('example.com')]),
                true
            );
        });

        it('should match case-insensitively on name', () => {
            assert.strictEqual(
                questionsMatch([q('Example.COM')], [q('example.com')]),
                true
            );
        });

        it('should reject mismatched name', () => {
            assert.strictEqual(
                questionsMatch([q('example.com')], [q('example.org')]),
                false
            );
        });

        it('should reject mismatched type', () => {
            assert.strictEqual(
                questionsMatch([q('example.com', 'A')], [q('example.com', 'AAAA')]),
                false
            );
        });

        it('should reject mismatched length', () => {
            assert.strictEqual(
                questionsMatch([q('a.example')], [q('a.example'), q('b.example')]),
                false
            );
        });

        it('should match two empty lists', () => {
            assert.strictEqual(questionsMatch([], []), true);
        });

        it('should reject empty vs non-empty', () => {
            assert.strictEqual(questionsMatch([], [q('example.com')]), false);
        });
    });
});

describe('Transaction ID (RFC 5452 §9.2)', () => {
    it('should produce only 16-bit unsigned integers', () => {
        for (let i = 0; i < 1000; i++) {
            const id = generateTransactionId();
            assert.ok(Number.isInteger(id), `id ${id} is not an integer`);
            assert.ok(id >= 0 && id <= 65535, `id ${id} out of range`);
        }
    });

    it('should be able to produce the upper-bound ID 65535', () => {
        // Math.floor(Math.random() * 65535) deterministically excludes 65535.
        // A correct uniform 16-bit RNG hits 65535 within ~65536 samples on average;
        // capping the search at 1,000,000 keeps the false-failure probability under
        // (65535/65536)^1000000 ≈ 2.4e-7 while still failing deterministically
        // against any RNG that omits the upper bound.
        for (let i = 0; i < 1_000_000; i++) {
            if (generateTransactionId() === 65535) return;
        }
        assert.fail('failed to observe ID 65535 within 1,000,000 samples');
    });
});

describe('Name Compression', () => {
    it('should round-trip a simple domain name', () => {
        const decoded = buildResponsePacket('A', 'google.com', '1.2.3.4');
        assert.strictEqual(decoded.answers[0].name, 'google.com');
    });

    it('should round-trip a subdomain', () => {
        const decoded = buildResponsePacket('A', 'www.google.com', '1.2.3.4');
        assert.strictEqual(decoded.answers[0].name, 'www.google.com');
    });

    it('should round-trip a root domain (empty name)', () => {
        const decoded = buildResponsePacket('A', '', '1.2.3.4');
        assert.strictEqual(decoded.answers[0].name, '');
    });

    it('should reject a label exceeding 63 bytes', () => {
        const longLabel = 'a'.repeat(64);
        assert.throws(
            () => buildResponsePacket('A', `${longLabel}.example.com`, '1.2.3.4'),
            /label/i
        );
    });

    it('should round-trip multiple answers sharing a domain', () => {
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [
                { type: 'A', name: 'example.com', ttl: 300, data: '1.1.1.1' },
                { type: 'A', name: 'example.com', ttl: 300, data: '2.2.2.2' },
                { type: 'A', name: 'example.com', ttl: 300, data: '3.3.3.3' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers.length, 3);
        for (const answer of decoded.answers) {
            assert.strictEqual(answer.name, 'example.com');
        }
    });

    it('should use compression pointers for shared suffixes', () => {
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [
                { type: 'A', name: 'example.com', ttl: 300, data: '1.1.1.1' },
                { type: 'A', name: 'www.example.com', ttl: 300, data: '2.2.2.2' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers[0].name, 'example.com');
        assert.strictEqual(decoded.answers[1].name, 'www.example.com');
    });

    // RFC 1035 §2.3.4: the 255-octet cap applies to the uncompressed name.
    // The decoder's compression-pointer branch must add the local labels'
    // wire bytes exactly once (the per-iteration accumulator already counts
    // them) and the decoded suffix once. Earlier behaviour double-counted
    // the local portion and rejected moderate compressed names.
    it('should round-trip a moderate compressed name (130 wire bytes literal + 13 byte suffix)', () => {
        const moderateName = `${'a'.repeat(63)}.${'b'.repeat(63)}.c.example.com`;
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [],
            answers: [
                { type: 'A', name: 'example.com', ttl: 300, data: '1.1.1.1' },
                { type: 'A', name: moderateName, ttl: 300, data: '2.2.2.2' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers[1].name, moderateName);
    });

    it('should round-trip an MX with a long compressed exchange name', () => {
        const exchange = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(20)}.example.com`;
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [{ type: 'MX', name: 'example.com' }],
            answers: [
                { type: 'MX', name: 'example.com', ttl: 300, data: { preference: 10, exchange } }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        const mx = decoded.answers[0].data as { preference: number; exchange: string };
        assert.strictEqual(mx.preference, 10);
        assert.strictEqual(mx.exchange, exchange);
    });

    it('should reject a raw wire name whose literal labels exceed 255 octets', () => {
        // Four 63-byte literal labels back to back: cumulative wire bytes
        // reach 256 on the fourth iteration, which exceeds DNS_MAX_NAME_LENGTH.
        const labelBlock = Buffer.concat([
            Buffer.from([63]), Buffer.from('a'.repeat(63)),
            Buffer.from([63]), Buffer.from('b'.repeat(63)),
            Buffer.from([63]), Buffer.from('c'.repeat(63)),
            Buffer.from([63]), Buffer.from('d'.repeat(63)),
            Buffer.from([0])
        ]);
        const reader = new Reader(labelBlock);
        assert.throws(
            () => Name.decode(reader),
            /exceeds maximum length/i
        );
    });

    it('should reject an encoded name whose decoded form exceeds 255 octets via a compression pointer', () => {
        // Local labels write 254 wire bytes (1+63+1+63+1+63+1+61); the suffix
        // 'example.com' expands to 13 wire bytes (1+7+1+3+1), so the decoded
        // name would be 267 octets — over the 255-octet RFC 1035 §2.3.4 cap.
        const heavyName =
            `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}.example.com`;
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [],
            answers: [
                { type: 'A', name: 'example.com', ttl: 300, data: '1.1.1.1' },
                { type: 'A', name: heavyName, ttl: 300, data: '2.2.2.2' }
            ],
            authorities: [],
            additionals: []
        });
        assert.throws(
            () => response.buffer,
            /exceeds maximum length/i
        );
    });

    it('should accept a compressed name whose decoded form is exactly 255 octets', () => {
        // Local labels: 1+63 + 1+63 + 1+63 + 1+49 = 242 wire bytes.
        // Suffix 'example.com' decoded: 13 wire bytes. Total 255 octets.
        const boundaryName =
            `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(49)}.example.com`;
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [],
            answers: [
                { type: 'A', name: 'example.com', ttl: 300, data: '1.1.1.1' },
                { type: 'A', name: boundaryName, ttl: 300, data: '2.2.2.2' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers[1].name, boundaryName);
    });
});

describe('Packet Headers', () => {
    it('should round-trip a query packet', () => {
        const query = new Packet({
            id: 1234,
            type: 0,
            recursion_desired: true,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(query.buffer);
        assert.strictEqual(decoded.type, 0);
        assert.strictEqual(decoded.recursion_desired, true);
    });

    it('should round-trip a response packet with authoritative answer', () => {
        const response = new Packet({
            id: 1234,
            type: 1,
            authoritative_answer: true,
            answers: [{ type: 'A', name: 'example.com', ttl: 300, data: '1.2.3.4' }],
            questions: [],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.type, 1);
        assert.strictEqual(decoded.authoritative_answer, true);
    });

    it('should preserve packet ID', () => {
        const response = new Packet({
            id: 54321,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.id, 54321);
    });

    it('should decode a 12-byte empty packet', () => {
        const buffer = Buffer.alloc(12);
        const packet = new Packet(buffer);
        assert.strictEqual(packet.questions.length, 0);
        assert.strictEqual(packet.answers.length, 0);
        assert.strictEqual(packet.authorities.length, 0);
        assert.strictEqual(packet.additionals.length, 0);
    });

    it('should reject packets smaller than 12 bytes', () => {
        const buffer = Buffer.alloc(8);
        assert.throws(() => new Packet(buffer), /packet too small/i);
    });
});

describe('QR bit on parse is preserved (RFC 1035 §4.1.1)', () => {
    it('new Response(query_buffer).type returns the wire QR bit (0), not a forced 1', () => {
        const query = new Query({
            id: 1234,
            questions: [{ type: 'A', name: 'example.com' }]
        });
        const parsed = new Response(query.buffer);
        assert.strictEqual(parsed.type, 0,
            'Response constructor must not overwrite the wire QR bit when parsing a buffer');
    });

    it('new Query(response_buffer).type returns the wire QR bit (1), not a forced 0', () => {
        const response = new Response({
            id: 1234,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: []
        });
        const parsed = new Query(response.buffer);
        assert.strictEqual(parsed.type, 1,
            'Query constructor must not overwrite the wire QR bit when parsing a buffer');
    });

    it('new Response({}) without a buffer still forces type=1 (parameter form unchanged)', () => {
        const response = new Response({
            id: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: []
        });
        assert.strictEqual(response.type, 1,
            'Parameter-form construction must still force the QR bit so encode emits a response');
    });

    it('new Query({}) without a buffer still forces type=0 (parameter form unchanged)', () => {
        const query = new Query({
            id: 1,
            questions: [{ type: 'A', name: 'example.com' }]
        });
        assert.strictEqual(query.type, 0,
            'Parameter-form construction must still force the QR bit so encode emits a query');
    });
});

describe('Record Type Round-Trips', () => {
    describe('Simple Value Records', () => {
        it('A record', () => {
            const decoded = buildResponsePacket('A', 'example.com', '1.2.3.4');
            assert.strictEqual(decoded.answers[0].data, '1.2.3.4');
            assert.strictEqual(decoded.answers[0].type, 'A');
        });

        it('AAAA record', () => {
            const decoded = buildResponsePacket('AAAA', 'example.com', '2001:db8::1');
            const data = decoded.answers[0].data as string;
            // IPv6 addresses may be normalized
            assert.ok(
                data.includes('2001') && data.includes('db8'),
                `Expected normalized IPv6, got: ${data}`
            );
        });

        it('CNAME record', () => {
            const decoded = buildResponsePacket('CNAME', 'alias.example.com', 'target.example.com');
            assert.strictEqual(decoded.answers[0].data, 'target.example.com');
        });

        it('NS record', () => {
            const decoded = buildResponsePacket('NS', 'example.com', 'ns1.example.com');
            assert.strictEqual(decoded.answers[0].data, 'ns1.example.com');
        });

        it('PTR record', () => {
            const decoded = buildResponsePacket('PTR', '1.0.0.127.in-addr.arpa', 'host.example.com');
            assert.strictEqual(decoded.answers[0].data, 'host.example.com');
        });

        it('DNAME record', () => {
            const decoded = buildResponsePacket('DNAME', 'example.com', 'target.example.com');
            assert.strictEqual(decoded.answers[0].data, 'target.example.com');
        });

        it('EUI48 record', () => {
            const decoded = buildResponsePacket('EUI48', 'example.com', '00:11:22:33:44:55');
            assert.strictEqual(decoded.answers[0].data, '00:11:22:33:44:55');
        });

        it('EUI64 record', () => {
            const decoded = buildResponsePacket('EUI64', 'example.com', '00:11:22:33:44:55:66:77');
            assert.strictEqual(decoded.answers[0].data, '00:11:22:33:44:55:66:77');
        });
    });

    describe('Structured Records', () => {
        it('MX record', () => {
            const data = { preference: 10, exchange: 'mail.example.com' };
            const decoded = buildResponsePacket('MX', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.preference, 10);
            assert.strictEqual(result.exchange, 'mail.example.com');
        });

        it('SOA record', () => {
            const data = {
                mname: 'ns1.example.com',
                rname: 'admin@example.com',
                serial: 2024010100,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 86400
            };
            const decoded = buildResponsePacket('SOA', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.mname, 'ns1.example.com');
            assert.strictEqual(result.rname, 'admin@example.com');
            assert.strictEqual(result.serial, 2024010100);
            assert.strictEqual(result.refresh, 3600);
            assert.strictEqual(result.retry, 900);
            assert.strictEqual(result.expire, 604800);
            assert.strictEqual(result.minimum, 86400);
        });

        it('SOA record with shared compression suffix in rname', () => {
            // mname and rname share the 'example.com' suffix, forcing a
            // pointer in the encoded rname's domain part.
            const data = {
                mname: 'ns1.example.com',
                rname: 'admin@example.com',
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 1
            };
            const decoded = buildResponsePacket('SOA', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.rname, 'admin@example.com');
        });

        it('SOA record with dotted local-part rname', () => {
            // RFC 1035 §8: local part encoded as a single label
            // ('first.last' on the wire, not split into two).
            const data = {
                mname: 'ns1.example.com',
                rname: 'first.last@example.com',
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 1
            };
            const decoded = buildResponsePacket('SOA', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.rname, 'first.last@example.com');
        });

        it('SRV record', () => {
            const data = { priority: 10, weight: 60, port: 5060, target: 'sip.example.com' };
            const decoded = buildResponsePacket('SRV', '_sip._tcp.example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.priority, 10);
            assert.strictEqual(result.weight, 60);
            assert.strictEqual(result.port, 5060);
            assert.strictEqual(result.target, 'sip.example.com');
        });

        it('CAA record', () => {
            const data = { flags: 0, tag: 'issue', value: 'letsencrypt.org', issuerCritical: false };
            const decoded = buildResponsePacket('CAA', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.flags, 0);
            assert.strictEqual(result.tag, 'issue');
            assert.strictEqual(result.value, 'letsencrypt.org');
        });

        it('HINFO record', () => {
            const data = { cpu: 'Intel', os: 'Linux' };
            const decoded = buildResponsePacket('HINFO', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.cpu, 'Intel');
            assert.strictEqual(result.os, 'Linux');
        });

        it('TXT record', () => {
            const data = { v: 'spf1' };
            const decoded = buildResponsePacket('TXT', 'example.com', data);
            const result = decoded.answers[0].data as Record<string, string>;
            assert.strictEqual(result.v, 'spf1');
        });

        it('URI record', () => {
            const data = { priority: 10, weight: 1, target: 'https://example.com' };
            const decoded = buildResponsePacket('URI', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.priority, 10);
            assert.strictEqual(result.weight, 1);
            assert.strictEqual(result.target, 'https://example.com');
        });

        it('RP record', () => {
            const data = { mbox: 'admin@example.com', txt: 'info.example.com' };
            const decoded = buildResponsePacket('RP', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.mbox, 'admin@example.com');
            assert.strictEqual(result.txt, 'info.example.com');
        });

        it('NAPTR record', () => {
            const data = {
                order: 100,
                preference: 10,
                flags: 's',
                service: 'SIP+D2U',
                regexp: '',
                replacement: 'sip.example.com'
            };
            const decoded = buildResponsePacket('NAPTR', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.order, 100);
            assert.strictEqual(result.preference, 10);
            assert.strictEqual(result.flags, 's');
            assert.strictEqual(result.service, 'SIP+D2U');
            assert.strictEqual(result.regexp, '');
            assert.strictEqual(result.replacement, 'sip.example.com');
        });

        it('KX record', () => {
            const data = { preference: 10, exchange: 'kx.example.com' };
            const decoded = buildResponsePacket('KX', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.preference, 10);
            assert.strictEqual(result.exchange, 'kx.example.com');
        });

        it('AFSDB record', () => {
            const data = { subtype: 1, hostname: 'afs.example.com' };
            const decoded = buildResponsePacket('AFSDB', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.subtype, 1);
            assert.strictEqual(result.hostname, 'afs.example.com');
        });

        it('AVC record', () => {
            const data = ['app-name:testapp', 'app-version:1.0'];
            const decoded = buildResponsePacket('AVC', 'example.com', data);
            const result = decoded.answers[0].data as AVC.Record;
            assert.deepStrictEqual(result.raw, ['app-name:testapp', 'app-version:1.0']);
        });
    });

    describe('DNSSEC Records', () => {
        it('DS record', () => {
            const data = {
                keyTag: 12345,
                algorithm: 8,
                digestType: 2,
                digest: Buffer.alloc(32, 0xAB)
            };
            const decoded = buildResponsePacket('DS', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.keyTag, 12345);
            assert.strictEqual(result.algorithm, 8);
            assert.strictEqual(result.digestType, 2);
            assert.ok(result.digest.equals(Buffer.alloc(32, 0xAB)));
        });

        it('DNSKEY record', () => {
            const data = {
                flags: 256,
                protocol: 3,
                algorithm: 8,
                key: Buffer.alloc(32, 0xCD)
            };
            const decoded = buildResponsePacket('DNSKEY', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.flags, 256);
            assert.strictEqual(result.protocol, 3);
            assert.strictEqual(result.algorithm, 8);
            assert.ok(result.key.equals(Buffer.alloc(32, 0xCD)));
        });

        // CDNSKEY delegates to DNSKEY.decode (RFC 7344 §3.2), so the same
        // Protocol-field check must fire for both record types.
        for (const type of ['DNSKEY', 'CDNSKEY'] as const) {
            it(`${type} decoder rejects Protocol != 3 (RFC 4034 §2.1.2)`, () => {
                const valid = new Packet({
                    id: 1,
                    type: 1,
                    questions: [{ type, name: 'example.com' }],
                    answers: [{
                        type,
                        name: 'example.com',
                        ttl: 300,
                        data: { flags: 256, protocol: 3, algorithm: 8, key: Buffer.alloc(32, 0xCD) }
                    }],
                    authorities: [],
                    additionals: []
                });
                const tampered = Buffer.from(valid.buffer);
                // Protocol byte sits one octet past the 16-bit Flags field.
                const protocolOffset = findRdataStart(tampered) + 2;
                assert.strictEqual(tampered[protocolOffset], 0x03);
                tampered[protocolOffset] = 0x00;
                assert.throws(() => new Packet(tampered), /RFC 4034 §2\.1\.2/);
            });
        }

        it('NSEC record', () => {
            const data = {
                nextDomain: 'next.example.com',
                types: new Set<RTYPE>(['A', 'AAAA', 'MX'])
            };
            const decoded = buildResponsePacket('NSEC', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.nextDomain, 'next.example.com');
            assert.deepStrictEqual(result.types, new Set<RTYPE>(['A', 'MX', 'AAAA']));
        });

        it('NSEC3 record', () => {
            const data = {
                algorithm: 1,
                flags: 0,
                iterations: 10,
                salt: Buffer.alloc(8, 0x01),
                nextDomain: Buffer.alloc(20, 0x02),
                types: new Set<RTYPE>(['A', 'AAAA'])
            };
            const decoded = buildResponsePacket('NSEC3', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.algorithm, 1);
            assert.strictEqual(result.flags, 0);
            assert.strictEqual(result.iterations, 10);
            assert.ok(result.salt.equals(Buffer.alloc(8, 0x01)));
            assert.ok(result.nextDomain.equals(Buffer.alloc(20, 0x02)));
            assert.deepStrictEqual(result.types, new Set<RTYPE>(['A', 'AAAA']));
        });

        it('NSEC3PARAM record', () => {
            const data = {
                algorithm: 1,
                flags: 0,
                iterations: 10,
                salt: Buffer.alloc(8, 0x01)
            };
            const decoded = buildResponsePacket('NSEC3PARAM', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.algorithm, 1);
            assert.strictEqual(result.flags, 0);
            assert.strictEqual(result.iterations, 10);
            assert.ok(result.salt.equals(Buffer.alloc(8, 0x01)));
        });

        it('RRSIG record', () => {
            const data = {
                typeCovered: 1,
                algorithm: 8,
                labels: 2,
                originalTTL: 300,
                signatureExpiration: 1700000000,
                signatureInception: 1699000000,
                keyTag: 12345,
                signerName: 'example.com',
                signature: Buffer.alloc(64, 0xEF)
            };
            const decoded = buildResponsePacket('RRSIG', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.typeCovered, 1);
            assert.strictEqual(result.algorithm, 8);
            assert.strictEqual(result.labels, 2);
            assert.strictEqual(result.originalTTL, 300);
            assert.strictEqual(result.signatureExpiration, 1700000000);
            assert.strictEqual(result.signatureInception, 1699000000);
            assert.strictEqual(result.keyTag, 12345);
            assert.strictEqual(result.signerName, 'example.com');
            assert.ok(result.signature.equals(Buffer.alloc(64, 0xEF)));
        });

        it('TLSA record', () => {
            const data = {
                usage: 3,
                selector: 1,
                matchingType: 1,
                certificate: Buffer.alloc(32, 0xAA)
            };
            const decoded = buildResponsePacket('TLSA', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.usage, 3);
            assert.strictEqual(result.selector, 1);
            assert.strictEqual(result.matchingType, 1);
            assert.ok(result.certificate.equals(Buffer.alloc(32, 0xAA)));
        });

        it('SSHFP record', () => {
            const data = {
                algorithm: 1,
                hash: 1,
                fingerprint: Buffer.alloc(20, 0xBB)
            };
            const decoded = buildResponsePacket('SSHFP', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.algorithm, 1);
            assert.strictEqual(result.hash, 1);
            assert.ok(result.fingerprint.equals(Buffer.alloc(20, 0xBB)));
        });

        it('CERT record', () => {
            const data = {
                type: 1,
                keyTag: 12345,
                algorithm: 5,
                certificate: Buffer.alloc(32, 0xCC)
            };
            const decoded = buildResponsePacket('CERT', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.type, 1);
            assert.strictEqual(result.keyTag, 12345);
            assert.strictEqual(result.algorithm, 5);
            assert.ok(result.certificate.equals(Buffer.alloc(32, 0xCC)));
        });

        it('SMIMEA record', () => {
            const data = {
                certificateUsage: 3,
                selector: 1,
                matchingType: 1,
                certificateAssociationData: Buffer.alloc(32, 0xDD)
            };
            const decoded = buildResponsePacket('SMIMEA', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.certificateUsage, 3);
            assert.strictEqual(result.selector, 1);
            assert.strictEqual(result.matchingType, 1);
            assert.ok(result.certificateAssociationData.equals(Buffer.alloc(32, 0xDD)));
        });

        it('CDS record', () => {
            const data = {
                keyTag: 12345,
                algorithm: 8,
                digestType: 2,
                digest: Buffer.alloc(32, 0xAB)
            };
            const decoded = buildResponsePacket('CDS', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.keyTag, 12345);
            assert.strictEqual(result.algorithm, 8);
            assert.strictEqual(result.digestType, 2);
            assert.ok(result.digest.equals(Buffer.alloc(32, 0xAB)));
        });

        it('CDNSKEY record', () => {
            const data = {
                flags: 256,
                protocol: 3,
                algorithm: 8,
                key: Buffer.alloc(32, 0xCD)
            };
            const decoded = buildResponsePacket('CDNSKEY', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.flags, 256);
            assert.strictEqual(result.protocol, 3);
            assert.strictEqual(result.algorithm, 8);
            assert.ok(result.key.equals(Buffer.alloc(32, 0xCD)));
        });

        it('CSYNC record', () => {
            const data = {
                serial: 2024010100,
                flags: 3,
                types: new Set<RTYPE>(['A', 'AAAA'])
            };
            const decoded = buildResponsePacket('CSYNC', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.serial, 2024010100);
            assert.strictEqual(result.flags, 3);
            assert.deepStrictEqual(result.types, new Set<RTYPE>(['A', 'AAAA']));
        });

        it('ZONEMD record', () => {
            const data = {
                serial: 2024010100,
                scheme: 1,
                algorithm: 1,
                digest: Buffer.alloc(48, 0xEE)
            };
            const decoded = buildResponsePacket('ZONEMD', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.serial, 2024010100);
            assert.strictEqual(result.scheme, 1);
            assert.strictEqual(result.algorithm, 1);
            assert.ok(result.digest.equals(Buffer.alloc(48, 0xEE)));
        });
    });

    describe('Buffer-Only Records', () => {
        it('DHCID record', () => {
            const data = {
                type: 1,
                digestType: 1,
                digest: Buffer.alloc(16, 0xFF)
            };
            const decoded = buildResponsePacket('DHCID', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.type, 1);
            assert.strictEqual(result.digestType, 1);
            assert.ok(result.digest.equals(Buffer.alloc(16, 0xFF)));
        });

        it('OPENPGPKEY record', () => {
            const data = Buffer.alloc(32, 0x11);
            const decoded = buildResponsePacket('OPENPGPKEY', 'example.com', data);
            const result = decoded.answers[0].data as Buffer;
            assert.ok(result.equals(Buffer.alloc(32, 0x11)));
        });

        it('DOA record', () => {
            const data = Buffer.alloc(16, 0x22);
            const decoded = buildResponsePacket('DOA', 'example.com', data);
            const result = decoded.answers[0].data as Buffer;
            assert.ok(result.equals(Buffer.alloc(16, 0x22)));
        });
    });

    describe('Lossy Encoding Records', () => {
        it('LOC record', () => {
            const data = {
                version: 0,
                size: 100,
                horizontalPrecision: 1000,
                verticalPrecision: 1000,
                latitude: 37.7749,
                longitude: 15.4194,
                altitude: 50
            };
            const decoded = buildResponsePacket('LOC', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.version, 0);
            assert.ok(Math.abs(result.size - 100) < 50, `size: ${result.size}`);
            assert.ok(Math.abs(result.latitude - 37.7749) < 0.001, `lat: ${result.latitude}`);
            assert.ok(Math.abs(result.longitude - 15.4194) < 0.001, `lng: ${result.longitude}`);
            assert.ok(Math.abs(result.altitude - 50) < 0.1, `alt: ${result.altitude}`);
        });
    });

    describe('Complex Records', () => {
        it('AMTRELAY record with IPv4 relay', () => {
            const data = {
                precedence: 10,
                discoveryOptional: false,
                relay: '1.2.3.4'
            };
            const decoded = buildResponsePacket('AMTRELAY', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.precedence, 10);
            assert.strictEqual(result.discoveryOptional, false);
            assert.strictEqual(result.relay, '1.2.3.4');
        });

        it('HIP record', () => {
            const data = {
                publicKeyAlgorithm: 2,
                publicKey: Buffer.alloc(16, 0xAA),
                hit: Buffer.alloc(16, 0xBB),
                rendezvousServers: ['rvs1.example.com', 'rvs2.example.com']
            };
            const decoded = buildResponsePacket('HIP', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.publicKeyAlgorithm, 2);
            assert.ok(result.publicKey.equals(Buffer.alloc(16, 0xAA)));
            assert.ok(result.hit.equals(Buffer.alloc(16, 0xBB)));
            assert.deepStrictEqual(result.rendezvousServers, ['rvs1.example.com', 'rvs2.example.com']);
        });

        it('SVCB record', () => {
            const data = {
                priority: 1,
                target: 'svc.example.com',
                parameters: {}
            };
            const decoded = buildResponsePacket('SVCB', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.priority, 1);
            assert.strictEqual(result.target, 'svc.example.com');
        });

        it('HTTPS record', () => {
            const data = {
                priority: 1,
                target: 'https.example.com',
                parameters: {}
            };
            const decoded = buildResponsePacket('HTTPS', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.priority, 1);
            assert.strictEqual(result.target, 'https.example.com');
        });

        it('IPSECKEY record with IPv4 gateway', () => {
            const data = {
                precedence: 10,
                algorithm: 2,
                gateway: '10.0.0.1',
                publicKey: Buffer.alloc(32, 0xAA)
            };
            const decoded = buildResponsePacket('IPSECKEY', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.precedence, 10);
            assert.strictEqual(result.algorithm, 2);
            assert.strictEqual(result.gateway, '10.0.0.1');
            assert.ok(result.publicKey.equals(Buffer.alloc(32, 0xAA)));
        });

        it('TKEY record', () => {
            const data = {
                algorithm: 'gss-tsig',
                inception: 1700000000,
                expiration: 1700100000,
                mode: 3,
                error: 0,
                key: Buffer.alloc(16, 0x33),
                other: Buffer.alloc(0)
            };
            const decoded = buildResponsePacket('TKEY', 'example.com', data);
            const result = decoded.answers[0].data as typeof data;
            assert.strictEqual(result.algorithm, 'gss-tsig');
            assert.strictEqual(result.inception, 1700000000);
            assert.strictEqual(result.expiration, 1700100000);
            assert.strictEqual(result.mode, 3);
            assert.strictEqual(result.error, 0);
            assert.ok(result.key.equals(Buffer.alloc(16, 0x33)));
        });

        it('TSIG record', () => {
            const data = {
                algorithm: 'hmac-sha256',
                signed: 1700000000,
                fudge: 300,
                mac: Buffer.alloc(32, 0x44),
                originalId: 1234,
                error: 0,
                other: Buffer.alloc(0)
            };
            const decoded = buildResponsePacketInAdditionals('TSIG', 'example.com', data);
            const result = decoded.additionals[0].data as typeof data;
            assert.strictEqual(result.algorithm, 'hmac-sha256');
            assert.strictEqual(result.signed, 1700000000);
            assert.strictEqual(result.fudge, 300);
            assert.ok(result.mac.equals(Buffer.alloc(32, 0x44)));
            assert.strictEqual(result.originalId, 1234);
            assert.strictEqual(result.error, 0);
        });
    });
});

describe('Multi-Record Integration', () => {
    it('should handle mixed answer types (A + AAAA + MX)', () => {
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [
                { type: 'A', name: 'example.com', ttl: 300, data: '1.2.3.4' },
                { type: 'AAAA', name: 'example.com', ttl: 300, data: '2001:db8::1' },
                { type: 'MX', name: 'example.com', ttl: 300, data: { preference: 10, exchange: 'mail.example.com' } }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers.length, 3);
        assert.strictEqual(decoded.answers[0].type, 'A');
        assert.strictEqual(decoded.answers[1].type, 'AAAA');
        assert.strictEqual(decoded.answers[2].type, 'MX');
    });

    it('should handle all 4 sections populated', () => {
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [{ type: 'A', name: 'example.com', ttl: 300, data: '1.2.3.4' }],
            authorities: [{ type: 'NS', name: 'example.com', ttl: 3600, data: 'ns1.example.com' }],
            additionals: [{ type: 'A', name: 'ns1.example.com', ttl: 3600, data: '5.6.7.8' }]
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.questions.length, 1);
        assert.strictEqual(decoded.answers.length, 1);
        assert.strictEqual(decoded.authorities.length, 1);
        assert.strictEqual(decoded.additionals.length, 1);
    });

    it('should handle 50 A record answers', () => {
        const answers = [];
        for (let i = 0; i < 50; i++) {
            answers.push({
                type: 'A' as RTYPE,
                name: 'example.com',
                ttl: 300,
                data: `10.0.0.${i % 256}`
            });
        }
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers,
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers.length, 50);
    });

    it('should resolve shared names via compression in multiple answers', () => {
        const response = new Packet({
            id: 1234,
            type: 1,
            questions: [],
            answers: [
                { type: 'A', name: 'a.example.com', ttl: 300, data: '1.1.1.1' },
                { type: 'A', name: 'b.example.com', ttl: 300, data: '2.2.2.2' },
                { type: 'A', name: 'c.example.com', ttl: 300, data: '3.3.3.3' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers[0].name, 'a.example.com');
        assert.strictEqual(decoded.answers[1].name, 'b.example.com');
        assert.strictEqual(decoded.answers[2].name, 'c.example.com');
    });

    it('should round-trip a packet where NSEC is followed by another RR', () => {
        const original = new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [
                {
                    type: 'NSEC',
                    name: 'a.example.com',
                    ttl: 300,
                    data: { nextDomain: 'b.example.com', types: new Set<RTYPE>(['A']) }
                },
                { type: 'A', name: 'a.example.com', ttl: 300, data: '1.2.3.4' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(original.buffer);
        assert.strictEqual(decoded.answers.length, 2);
        assert.strictEqual(decoded.answers[0].type, 'NSEC');
        const nsecData = decoded.answers[0].data as { nextDomain: string; types: Set<RTYPE> };
        assert.strictEqual(nsecData.nextDomain, 'b.example.com');
        assert.deepStrictEqual(nsecData.types, new Set<RTYPE>(['A']));
        assert.strictEqual(decoded.answers[1].type, 'A');
        assert.strictEqual(decoded.answers[1].data, '1.2.3.4');
    });

    it('should round-trip a synthetic [Q, NSEC, RRSIG, OPT] DNSSEC response', () => {
        const response = new Packet({
            id: 0xabcd,
            type: 1,
            recursion_desired: true,
            recursion_available: true,
            authentic_data: true,
            questions: [{ type: 'NSEC', name: 'example.com' }],
            answers: [
                {
                    type: 'NSEC',
                    name: 'example.com',
                    ttl: 3600,
                    data: {
                        nextDomain: 'next.example.com',
                        types: new Set<RTYPE>(['A', 'NS', 'SOA', 'MX', 'TXT', 'AAAA', 'RRSIG', 'NSEC', 'DNSKEY'])
                    }
                },
                {
                    type: 'RRSIG',
                    name: 'example.com',
                    ttl: 3600,
                    data: {
                        typeCovered: 47,
                        algorithm: 13,
                        labels: 2,
                        originalTTL: 3600,
                        signatureExpiration: 1893456000,
                        signatureInception: 1893369600,
                        keyTag: 12345,
                        signerName: 'example.com',
                        signature: Buffer.alloc(64, 0xAB)
                    }
                }
            ],
            authorities: [],
            additionals: [
                {
                    type: 'OPT',
                    name: '',
                    ttl: 0,
                    data: {
                        udpPayloadSize: 4096,
                        rcode: 0,
                        eDnsVersion: 0,
                        flags: 0,
                        do: true,
                        options: new Map<number, Buffer[]>()
                    }
                }
            ]
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.questions.length, 1);
        assert.strictEqual(decoded.answers.length, 2);
        assert.strictEqual(decoded.additionals.length, 1);
        assert.strictEqual(decoded.answers[0].type, 'NSEC');
        const nsec = decoded.answers[0].data as { nextDomain: string; types: Set<RTYPE> };
        assert.strictEqual(nsec.nextDomain, 'next.example.com');
        assert.ok(nsec.types.has('A'));
        assert.ok(nsec.types.has('DNSKEY'));
        assert.strictEqual(decoded.answers[1].type, 'RRSIG');
        assert.strictEqual(decoded.additionals[0].type, 'OPT');
        const opt = decoded.additionals[0].data as OPT.Record;
        assert.strictEqual(opt.udpPayloadSize, 4096);
        assert.strictEqual(opt.rcode, 0);
        assert.strictEqual(opt.eDnsVersion, 0);
        assert.strictEqual(opt.do, true);
        assert.strictEqual(opt.options.size, 0);
    });

    it('should round-trip a packet with compressed names across CNAME/MX/NS', () => {
        const response = new Packet({
            id: 0x5678,
            type: 1,
            questions: [],
            answers: [
                { type: 'CNAME', name: 'alias.example.com', ttl: 300, data: 'ns1.example.com' },
                {
                    type: 'MX',
                    name: 'example.com',
                    ttl: 300,
                    data: { preference: 10, exchange: 'ns1.example.com' }
                },
                { type: 'NS', name: 'example.com', ttl: 300, data: 'ns1.example.com' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers.length, 3);
        assert.strictEqual(decoded.answers[0].data, 'ns1.example.com');
        assert.strictEqual((decoded.answers[1].data as any).exchange, 'ns1.example.com');
        assert.strictEqual(decoded.answers[2].data, 'ns1.example.com');
    });

    it('should round-trip MX exchange offsets when MX introduces a new suffix', () => {
        // Owner name "apex.test" intentionally shares no suffix with the MX
        // exchange, so MX is the first place "example.com" enters the
        // compression index. A later NS RR compresses against that suffix,
        // exercising the absolute offset MX recorded.
        const mxData = { preference: 10, exchange: 'mail.example.com' };
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type: 'A', name: 'unrelated.host' }],
            answers: [
                { type: 'MX', name: 'apex.test', ttl: 300, data: mxData },
                { type: 'NS', name: 'apex.test', ttl: 300, data: 'ns.example.com' }
            ],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers.length, 2);
        assert.strictEqual((decoded.answers[0].data as typeof mxData).exchange, 'mail.example.com');
        assert.strictEqual(decoded.answers[1].data, 'ns.example.com');
    });
});

describe('Packet header validation', () => {
    describe('undersized packet rejection', () => {
        it('should reject packets that are too small', () => {
            const buffer = Buffer.alloc(8); // Less than 12 bytes

            assert.throws(() => {
                const _packet = new Packet(buffer);
            }, /packet too small/i);
        });
    });
});

describe('RDLENGTH boundary enforcement (RFC 1035 §3.2.1, RFC 4034 §4.1.2)', () => {
    const encodeAnswer = (type: RTYPE, name: string, data: any): Buffer => {
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type, name }],
            answers: [{ type, name, ttl: 300, data }],
            authorities: [],
            additionals: []
        });
        return Buffer.from(response.buffer);
    };

    // Sibling of encodeAnswer that targets the additional section so the
    // record-level RDLENGTH boundary check exercises types that placement
    // validation forbids in the answer section (TSIG / SIG(0)). The wire
    // byte layout walked by findAnswerRdlengthOffset is identical regardless
    // of which header count slot the RR is logged under.
    const encodeAnswerInAdditionals = (type: RTYPE, name: string, data: any): Buffer => {
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type, name }],
            answers: [],
            authorities: [],
            additionals: [{ type, name, ttl: 300, data }]
        });
        return Buffer.from(response.buffer);
    };

    // Layout: header(12) | qname | qtype(2) | qclass(2) | aname | atype(2) | aclass(2) | ttl(4) | rdlength(2)
    const findAnswerRdlengthOffset = (buf: Buffer): number => {
        let offset = walkName(buf, 12);
        offset += 4; // qtype + qclass
        offset = walkName(buf, offset);
        offset += 8; // atype(2) + aclass(2) + ttl(4)
        return offset;
    };

    const corruptRdlength = (buf: Buffer, delta: number): Buffer => {
        const out = Buffer.from(buf);
        const off = findAnswerRdlengthOffset(out);
        out.writeUInt16BE(out.readUInt16BE(off) + delta, off);
        return out;
    };

    it('should reject NSEC with RDLENGTH overstated past actual bitmap', () => {
        const valid = encodeAnswer(
            'NSEC',
            'example.com',
            { nextDomain: 'next.example.com', types: new Set<RTYPE>(['A']) }
        );
        const corrupt = corruptRdlength(valid, 10);
        assert.throws(() => new Packet(corrupt));
    });

    it('should reject CNAME with RDLENGTH overstated by 5 bytes', () => {
        const valid = encodeAnswer('CNAME', 'alias.example.com', 'target.example.com');
        const corrupt = corruptRdlength(valid, 5);
        assert.throws(
            () => new Packet(corrupt),
            /CNAME RDATA boundary violation|insufficient buffer/i
        );
    });

    it('should reject CNAME with RDLENGTH understated by 5 bytes', () => {
        const valid = encodeAnswer('CNAME', 'alias.example.com', 'target.example.com');
        const corrupt = corruptRdlength(valid, -5);
        assert.throws(
            () => new Packet(corrupt),
            /CNAME RDATA boundary violation/i
        );
    });

    const overstatedCases: Array<{ type: RTYPE; data: any; pattern: RegExp; placement?: 'additional' }> = [
        { type: 'NS', data: 'ns1.example.com', pattern: /NS RDATA boundary violation|insufficient buffer/i },
        {
            type: 'MX',
            data: { preference: 10, exchange: 'mail.example.com' },
            pattern: /MX RDATA boundary violation|insufficient buffer/i
        },
        { type: 'PTR', data: 'host.example.com', pattern: /PTR RDATA boundary violation|insufficient buffer/i },
        {
            type: 'SRV',
            data: { priority: 10, weight: 20, port: 5060, target: 'sip.example.com' },
            pattern: /SRV RDATA boundary violation|insufficient buffer/i
        },
        {
            type: 'SOA',
            data: {
                mname: 'ns1.example.com',
                rname: 'admin@example.com',
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300
            },
            pattern: /SOA RDATA boundary violation|insufficient buffer/i
        },
        {
            type: 'RP',
            data: { mbox: 'admin@example.com', txt: 'rp.example.com' },
            pattern: /RP RDATA boundary violation|insufficient buffer/i
        },
        {
            type: 'NAPTR',
            data: {
                order: 100,
                preference: 10,
                flags: 'U',
                service: 'E2U+sip',
                regexp: '!^.*$!sip:info@example.com!',
                replacement: ''
            },
            pattern: /NAPTR RDATA boundary violation|insufficient buffer/i
        },
        {
            type: 'TKEY',
            data: {
                algorithm: 'hmac-sha256.',
                inception: 1700000000,
                expiration: 1700003600,
                mode: 3,
                error: 0,
                key: Buffer.alloc(16, 0x11),
                other: Buffer.alloc(0)
            },
            pattern: /TKEY RDATA boundary violation|insufficient buffer/i
        },
        {
            type: 'TSIG',
            data: {
                algorithm: 'hmac-sha256.',
                signed: 1700000000,
                fudge: 300,
                mac: Buffer.alloc(32, 0x22),
                originalId: 0x1234,
                error: 0,
                other: Buffer.alloc(0)
            },
            pattern: /TSIG RDATA boundary violation|insufficient buffer/i,
            placement: 'additional'
        },
        {
            type: 'AMTRELAY',
            data: { precedence: 1, discoveryOptional: false, relay: '1.2.3.4' },
            pattern: /AMTRELAY RDATA boundary violation|insufficient buffer/i
        }
    ];

    for (const { type, data, pattern, placement } of overstatedCases) {
        it(`should reject ${type} with RDLENGTH overstated by 5 bytes`, () => {
            const valid = placement === 'additional'
                ? encodeAnswerInAdditionals(type, 'example.com', data)
                : encodeAnswer(type, 'example.com', data);
            const corrupt = corruptRdlength(valid, 5);
            assert.throws(() => new Packet(corrupt), pattern);
        });
    }

    // RFC 1035 §4.1.4: every label-length octet during a name walk must be
    // tested for the 0xC0 pointer marker, not just the first — otherwise a
    // mid-name 0xC0 is misread as a 192-byte label length.
    it('should reject CNAME with RDLENGTH overstated even when Q.name and A.name only share a suffix', () => {
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type: 'CNAME', name: 'shared.example.com' }],
            answers: [{ type: 'CNAME', name: 'a.example.com', ttl: 300, data: 'b.example.com' }],
            authorities: [],
            additionals: []
        });
        const valid = Buffer.from(response.buffer);
        const corrupt = corruptRdlength(valid, 5);
        assert.throws(
            () => new Packet(corrupt),
            /CNAME RDATA boundary violation|insufficient buffer/i
        );
    });
});

describe('Compression-rule encoder enforcement (RFC 3597 §4)', () => {
    const buildAnswer = (type: RTYPE, qname: string, aname: string, data: any): Buffer => {
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type, name: qname }],
            answers: [{ type, name: aname, ttl: 300, data }],
            authorities: [],
            additionals: []
        });
        return Buffer.from(response.buffer);
    };

    // Sibling of buildAnswer that places the RR in the additional section,
    // used for TSIG (RFC 8945 §5.2) whose placement validation forbids it in
    // answer / authority. RDATA wire layout walked by the assertion helpers
    // is unchanged; only the header count slot differs.
    const buildAnswerInAdditionals = (type: RTYPE, qname: string, aname: string, data: any): Buffer => {
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type, name: qname }],
            answers: [],
            authorities: [],
            additionals: [{ type, name: aname, ttl: 300, data }]
        });
        return Buffer.from(response.buffer);
    };

    const assertNoCompressionPointer = (buf: Buffer, nameOffset: number, label: string) => {
        const b = buf[nameOffset];
        assert.notStrictEqual(
            b & 0xc0,
            0xc0,
            `${label}: byte at offset ${nameOffset} is 0x${b.toString(16)} (compression pointer)`
        );
    };

    it('NSEC nextDomain MUST NOT use compression (RFC 4034 §4.1.1)', () => {
        const buf = buildAnswer('NSEC', 'shared.example.com', 'a.example.com', {
            nextDomain: 'b.example.com',
            types: new Set<RTYPE>(['A'])
        });
        const rdata = findRdataStart(buf);
        assertNoCompressionPointer(buf, rdata, 'NSEC nextDomain');
    });

    it('DNAME target MUST NOT use compression (RFC 6672 §2.5)', () => {
        const buf = buildAnswer('DNAME', 'shared.example.com', 'a.example.com', 'b.example.com');
        const rdata = findRdataStart(buf);
        assertNoCompressionPointer(buf, rdata, 'DNAME target');
    });

    it('SRV target MUST NOT use compression (RFC 2782)', () => {
        const buf = buildAnswer('SRV', 'shared.example.com', '_sip._tcp.a.example.com', {
            priority: 10, weight: 20, port: 5060, target: 'sip.example.com'
        });
        const rdata = findRdataStart(buf);
        // SRV RDATA: priority(2) + weight(2) + port(2) + target → name at +6
        assertNoCompressionPointer(buf, rdata + 6, 'SRV target');
    });

    it('NAPTR replacement MUST NOT use compression (RFC 3403 + RFC 3597 §4)', () => {
        const buf = buildAnswer('NAPTR', 'shared.example.com', 'a.example.com', {
            order: 100,
            preference: 10,
            flags: '',
            service: '',
            regexp: '',
            replacement: 'b.example.com'
        });
        const rdata = findRdataStart(buf);
        // NAPTR RDATA: order(2) + preference(2) + 3 empty <len-prefixed strings>(3) + replacement → name at +7
        assertNoCompressionPointer(buf, rdata + 7, 'NAPTR replacement');
    });

    it('KX exchange MUST NOT use compression (RFC 2230 + RFC 3597 §4)', () => {
        const buf = buildAnswer('KX', 'shared.example.com', 'a.example.com', {
            preference: 10, exchange: 'kx.example.com'
        });
        const rdata = findRdataStart(buf);
        // KX RDATA: preference(2) + exchange → name at +2
        assertNoCompressionPointer(buf, rdata + 2, 'KX exchange');
    });

    it('HIP rendezvousServers MUST NOT use compression (RFC 8005 §5 + RFC 3597 §4)', () => {
        const buf = buildAnswer('HIP', 'shared.example.com', 'a.example.com', {
            publicKeyAlgorithm: 0,
            publicKey: Buffer.alloc(0),
            hit: Buffer.alloc(0),
            rendezvousServers: ['rvs.example.com']
        });
        const rdata = findRdataStart(buf);
        // HIP RDATA: hit_len(1) + algo(1) + pk_len(2) + hit(0) + pk(0) + first server → name at +4
        assertNoCompressionPointer(buf, rdata + 4, 'HIP first rendezvous server');
    });

    it('TSIG algorithm MUST NOT use compression (RFC 8945 §4.2 + RFC 3597 §4)', () => {
        const buf = buildAnswerInAdditionals('TSIG', 'shared.example.com', 'a.example.com', {
            algorithm: 'hmac-sha256.example.com',
            signed: 0,
            fudge: 300,
            mac: Buffer.alloc(0),
            originalId: 0,
            error: 0,
            other: Buffer.alloc(0)
        });
        const rdata = findRdataStart(buf);
        assertNoCompressionPointer(buf, rdata, 'TSIG algorithm');
    });

    it('TKEY algorithm MUST NOT use compression (RFC 2930 §2 + RFC 3597 §4)', () => {
        const buf = buildAnswer('TKEY', 'shared.example.com', 'a.example.com', {
            algorithm: 'hmac-sha256.example.com',
            inception: 0,
            expiration: 0,
            mode: 0,
            error: 0,
            key: Buffer.alloc(0),
            other: Buffer.alloc(0)
        });
        const rdata = findRdataStart(buf);
        assertNoCompressionPointer(buf, rdata, 'TKEY algorithm');
    });

    it('AMTRELAY domain relay MUST NOT use compression (RFC 8777 §4.2.4)', () => {
        const buf = buildAnswer('AMTRELAY', 'shared.example.com', 'a.example.com', {
            precedence: 10,
            discoveryOptional: false,
            relay: 'relay.example.com'
        });
        const rdata = findRdataStart(buf);
        // AMTRELAY RDATA: precedence(1) + flags(1) + relay → name at +2
        assertNoCompressionPointer(buf, rdata + 2, 'AMTRELAY domain relay');
    });

    it('AMTRELAY relay-type wire-field uses RFC 8777 §4.2.3 numbering', () => {
        const cases: Array<{ relay: string | undefined; expected: number; label: string }> = [
            { relay: '1.2.3.4', expected: 1, label: 'IPv4 → type 1' },
            { relay: '2001:db8::1', expected: 2, label: 'IPv6 → type 2' },
            { relay: 'relay.example.com', expected: 3, label: 'domain → type 3' },
            { relay: undefined, expected: 0, label: 'no relay → type 0' }
        ];
        for (const { relay, expected, label } of cases) {
            const buf = buildAnswer('AMTRELAY', 'a.example.com', 'a.example.com', {
                precedence: 10,
                discoveryOptional: false,
                relay
            });
            const rdata = findRdataStart(buf);
            // flags byte is at RDATA offset 1 (after precedence)
            const flags = buf[rdata + 1];
            const relayType = flags & 0x7f;
            assert.strictEqual(
                relayType,
                expected,
                `${label}: flags=0x${flags.toString(16)} → type=${relayType}, expected ${expected}`
            );
        }
    });

    it('RP mbox/txt MUST NOT use compression (RFC 1183 §2 + RFC 3597 §4)', () => {
        const buf = buildAnswer('RP', 'shared.example.com', 'a.example.com', {
            mbox: 'admin@example.com',
            txt: 'rp.example.com'
        });
        const rdata = findRdataStart(buf);
        // RP RDATA: mbox at offset 0
        assertNoCompressionPointer(buf, rdata, 'RP mbox');
        // Walk past mbox (literal labels + 0x00) to find txt offset
        let off = rdata;
        while (buf[off] !== 0) {
            // mbox is uncompressed, so this must always be a length byte, not a pointer
            assert.notStrictEqual(buf[off] & 0xc0, 0xc0, `RP mbox label-walk hit pointer at +${off - rdata}`);
            off += 1 + buf[off];
        }
        off += 1; // skip terminator
        assertNoCompressionPointer(buf, off, 'RP txt');
    });

    it('AFSDB hostname MUST NOT use compression (RFC 1183 §1 + RFC 3597 §4)', () => {
        const buf = buildAnswer('AFSDB', 'shared.example.com', 'a.example.com', {
            subtype: 1,
            hostname: 'afs.example.com'
        });
        const rdata = findRdataStart(buf);
        // AFSDB RDATA: subtype(2) + hostname → name at +2
        assertNoCompressionPointer(buf, rdata + 2, 'AFSDB hostname');
    });
});

describe('Fuzzing Tests', () => {
    describe('Random Data Handling', () => {
        it('should handle 1000 random buffers without crashing', () => {
            let successCount = 0;
            let errorCount = 0;

            for (let i = 0; i < 1000; i++) {
                // Create random buffer (12-1024 bytes)
                const size = 12 + Math.floor(Math.random() * 1012);
                const buffer = Buffer.alloc(size);

                // Fill with random data
                for (let j = 0; j < size; j++) {
                    buffer[j] = Math.floor(Math.random() * 256);
                }

                try {
                    const _packet = new Packet(buffer);
                    successCount++;
                } catch (error) {
                    // Expected - most random data will fail validation
                    errorCount++;
                    // Verify error message is descriptive
                    assert.ok(error instanceof Error);
                    assert.ok(error.message.length > 0, 'Error message should be descriptive');
                }
            }

            // Most random data should fail validation
            assert.ok(
                errorCount > successCount * 10,
                `Should reject most random data (rejected ${errorCount}, accepted ${successCount})`
            );
        });

        it('should handle all-zeros buffer gracefully', () => {
            const buffer = Buffer.alloc(1024, 0);

            // All zeros means QDCOUNT=0, ANCOUNT=0, etc. - valid empty packet
            assert.doesNotThrow(() => {
                const packet = new Packet(buffer);
                assert.strictEqual(packet.questions.length, 0);
                assert.strictEqual(packet.answers.length, 0);
            });
        });

        it('should handle all-0xFF buffer gracefully', () => {
            const buffer = Buffer.alloc(1024, 0xFF);

            // All 0xFF means QDCOUNT=65535, etc. - should be rejected
            assert.throws(() => {
                const _packet = new Packet(buffer);
            }, /count exceeds limit/i);
        });

        it('should handle truncated packets gracefully', () => {
            const validSizes = [0, 1, 2, 5, 8, 11];

            for (const size of validSizes) {
                const buffer = Buffer.alloc(size);

                assert.throws(() => {
                    new Packet(buffer);
                }, /packet too small|insufficient buffer/i, `Size ${size} should be rejected`);
            }
        });

        it('should handle packets with only header', () => {
            const buffer = Buffer.alloc(12);
            // All zeros = valid empty packet

            assert.doesNotThrow(() => {
                const packet = new Packet(buffer);
                assert.strictEqual(packet.questions.length, 0);
                assert.strictEqual(packet.answers.length, 0);
                assert.strictEqual(packet.authorities.length, 0);
                assert.strictEqual(packet.additionals.length, 0);
            });
        });
    });

    describe('Edge Cases', () => {
        it('should handle maximum valid section counts', () => {
            const buffer = Buffer.alloc(12);

            buffer.writeUInt16BE(1, 0); // ID
            buffer.writeUInt16BE(0, 2); // Flags
            buffer.writeUInt16BE(100, 4); // QDCOUNT = 100 (max)
            buffer.writeUInt16BE(0, 6); // ANCOUNT
            buffer.writeUInt16BE(0, 8); // NSCOUNT
            buffer.writeUInt16BE(0, 10); // ARCOUNT

            // Will fail due to insufficient data for 100 questions, but count itself is valid
            assert.throws(() => {
                const _packet = new Packet(buffer);
            }, /insufficient buffer/i);
        });

        it('should handle empty labels in names', () => {
            const buffer = Buffer.alloc(30);

            buffer.writeUInt16BE(1, 0); // ID
            buffer.writeUInt16BE(0, 2); // Flags
            buffer.writeUInt16BE(1, 4); // QDCOUNT = 1
            buffer.writeUInt16BE(0, 6); // ANCOUNT
            buffer.writeUInt16BE(0, 8); // NSCOUNT
            buffer.writeUInt16BE(0, 10); // ARCOUNT

            // Root domain (empty name)
            buffer[12] = 0; // End of name
            buffer.writeUInt16BE(1, 13); // Type A
            buffer.writeUInt16BE(1, 15); // Class IN

            assert.doesNotThrow(() => {
                const packet = new Packet(buffer.subarray(0, 17));
                assert.strictEqual(packet.questions.length, 1);
                assert.strictEqual(packet.questions[0].name, '');
            });
        });

        it('should handle maximum label length (63 bytes)', () => {
            const buffer = Buffer.alloc(100);

            buffer.writeUInt16BE(1, 0); // ID
            buffer.writeUInt16BE(0, 2); // Flags
            buffer.writeUInt16BE(1, 4); // QDCOUNT = 1
            buffer.writeUInt16BE(0, 6); // ANCOUNT
            buffer.writeUInt16BE(0, 8); // NSCOUNT
            buffer.writeUInt16BE(0, 10); // ARCOUNT

            // Label with 63 bytes (maximum)
            buffer[12] = 63;
            buffer.fill(0x61, 13, 76); // 'aaa...'
            buffer[76] = 0; // End
            buffer.writeUInt16BE(1, 77); // Type A
            buffer.writeUInt16BE(1, 79); // Class IN

            assert.doesNotThrow(() => {
                const packet = new Packet(buffer.subarray(0, 81));
                assert.strictEqual(packet.questions.length, 1);
            });
        });

        it('should handle interleaved compression pointers', () => {
            const buffer = Buffer.alloc(100);

            buffer.writeUInt16BE(1, 0); // ID
            buffer.writeUInt16BE(0x8000, 2); // Response
            buffer.writeUInt16BE(0, 4); // QDCOUNT
            buffer.writeUInt16BE(2, 6); // ANCOUNT = 2
            buffer.writeUInt16BE(0, 8); // NSCOUNT
            buffer.writeUInt16BE(0, 10); // ARCOUNT

            // First answer with full name
            let offset = 12;
            buffer[offset++] = 3;
            buffer.write('com', offset);
            offset += 3;
            buffer[offset++] = 0;
            buffer.writeUInt16BE(1, offset); // Type A
            offset += 2;
            buffer.writeUInt16BE(1, offset); // Class IN
            offset += 2;
            buffer.writeUInt32BE(300, offset); // TTL
            offset += 4;
            buffer.writeUInt16BE(4, offset); // RDLENGTH
            offset += 2;
            buffer.writeUInt32BE(0x08080808, offset); // IP
            offset += 4;

            // Second answer pointing back to first name
            buffer[offset++] = 0xC0;
            buffer[offset++] = 12; // Points to first name
            buffer.writeUInt16BE(1, offset); // Type A
            offset += 2;
            buffer.writeUInt16BE(1, offset); // Class IN
            offset += 2;
            buffer.writeUInt32BE(300, offset); // TTL
            offset += 4;
            buffer.writeUInt16BE(4, offset); // RDLENGTH
            offset += 2;
            buffer.writeUInt32BE(0x01010101, offset); // IP
            offset += 4;

            assert.doesNotThrow(() => {
                const packet = new Packet(buffer.subarray(0, offset));
                assert.strictEqual(packet.answers.length, 2);
                assert.strictEqual(packet.answers[0].name, packet.answers[1].name);
            });
        });
    });

    describe('Performance Edge Cases', () => {
        it('should handle deeply nested but valid compression', () => {
            const buffer = Buffer.alloc(500);
            let offset = 0;

            // Header
            buffer.writeUInt16BE(1, offset);
            offset += 2; // ID
            buffer.writeUInt16BE(0x8000, offset);
            offset += 2; // Response
            buffer.writeUInt16BE(0, offset);
            offset += 2; // QDCOUNT
            buffer.writeUInt16BE(10, offset);
            offset += 2; // ANCOUNT = 10
            buffer.writeUInt16BE(0, offset);
            offset += 2; // NSCOUNT
            buffer.writeUInt16BE(0, offset);
            offset += 2; // ARCOUNT

            const nameOffsets: number[] = [];

            // Create 10 answers, each with progressively longer names that compress
            for (let i = 0; i < 10; i++) {
                nameOffsets.push(offset);

                // Write labels
                for (let j = 0; j <= i; j++) {
                    buffer[offset++] = 1;
                    buffer[offset++] = 0x61 + j; // 'a', 'b', 'c', etc.
                }

                // Compression pointer to 'com' or end
                if (i > 0) {
                    buffer[offset++] = 0xC0;
                    buffer[offset++] = nameOffsets[0] + 2; // Point to previous suffix
                } else {
                    buffer[offset++] = 3;
                    buffer.write('com', offset);
                    offset += 3;
                    buffer[offset++] = 0;
                }

                // Answer fields
                buffer.writeUInt16BE(1, offset);
                offset += 2; // Type A
                buffer.writeUInt16BE(1, offset);
                offset += 2; // Class IN
                buffer.writeUInt32BE(300, offset);
                offset += 4; // TTL
                buffer.writeUInt16BE(4, offset);
                offset += 2; // RDLENGTH
                buffer.writeUInt32BE(0x08080808, offset);
                offset += 4; // IP
            }

            assert.doesNotThrow(() => {
                const packet = new Packet(buffer.subarray(0, offset));
                assert.strictEqual(packet.answers.length, 10);
            });
        });
    });
});

describe('lookup() does not mutate caller options', () => {
    it('should preserve the input options object across concurrent calls', async () => {
        const opts = { host: NAMESERVER, transport: 'udp' as const, timeout: 1500 };
        const snapshot = JSON.stringify(opts);

        await Promise.all([
            lookup({ type: 'A', name: 'google.com' }, opts),
            lookup({ type: 'AAAA', name: 'google.com' }, opts)
        ]);

        assert.strictEqual(JSON.stringify(opts), snapshot);
    });

    it('should not have populated port/host defaults onto a shared options object', async () => {
        const opts: Partial<{ host: string; transport: 'udp' | 'tcp'; timeout: number; port: number }> = {
            host: NAMESERVER,
            transport: 'udp',
            timeout: 1500
        };

        await lookup({ type: 'A', name: 'google.com' }, opts);

        assert.strictEqual(opts.port, undefined,
            'lookup() must not back-populate port onto caller options');
    });
});

describe('DoT options accept a tlsOptions passthrough (RFC 7858)', () => {
    it('should compile when tlsOptions carries a CA buffer', () => {
        const optsWithCa = {
            host: '1.1.1.1',
            port: 853,
            transport: 'dot' as const,
            servername: 'cloudflare-dns.com',
            tlsOptions: {
                ca: Buffer.alloc(0),
                rejectUnauthorized: true as const
            }
        };
        assert.ok(optsWithCa.tlsOptions.ca instanceof Buffer);
    });
});

describe('DoH transport conformance (RFC 8484 §5/§6, RFC 2818)', () => {
    it('should compile when DoH lookup carries a CA buffer in tlsOptions', () => {
        const optsWithCa = {
            transport: 'doh' as const,
            url: 'https://1.1.1.1/dns-query',
            tlsOptions: {
                ca: Buffer.alloc(0),
                rejectUnauthorized: true as const
            }
        };
        assert.ok(optsWithCa.tlsOptions.ca instanceof Buffer);
    });

    it('should reject an http:// DoH URL per RFC 8484 §5', async () => {
        const [resp, err] = await lookup(
            { type: 'A', name: 'example.com' },
            { transport: 'doh', url: 'http://1.1.1.1/dns-query', timeout: 1000 }
        );
        assert.strictEqual(resp, undefined);
        assert.ok(err, 'should surface a scheme-validation error');
        assert.match(err!.message, /must use https:\/\/ scheme/i);
    });

    it('should reject a file:// DoH URL per RFC 8484 §5', async () => {
        const [resp, err] = await lookup(
            { type: 'A', name: 'example.com' },
            { transport: 'doh', url: 'file:///etc/hosts', timeout: 1000 }
        );
        assert.strictEqual(resp, undefined);
        assert.ok(err, 'should surface a scheme-validation error');
        assert.match(err!.message, /must use https:\/\/ scheme/i);
    });

    describe('Content-Type validation (RFC 8484 §6, RFC 7231 §3.1.1.5)', () => {
        // Locks the parsing rule the DoH receive path uses: bare-type exact match
        // against the exported DNS_MESSAGE_CONTENT_TYPE constant after stripping
        // RFC 7231 §3.1.1.5 parameters. The constant comes from src/index.ts so
        // the test fails if the source's media type drifts.
        const isDnsMessage = (raw: string): boolean =>
            raw.toLowerCase().split(';')[0].trim() === DNS_MESSAGE_CONTENT_TYPE;

        it('should expose the RFC 8484 §6 media type as a constant', () => {
            assert.strictEqual(DNS_MESSAGE_CONTENT_TYPE, 'application/dns-message');
        });

        it('should accept the exact type', () => {
            assert.strictEqual(isDnsMessage('application/dns-message'), true);
        });

        it('should accept the type with a charset parameter', () => {
            assert.strictEqual(isDnsMessage('application/dns-message; charset=utf-8'), true);
        });

        it('should reject subtype-prefix collisions', () => {
            assert.strictEqual(isDnsMessage('application/dns-message-fake'), false);
            assert.strictEqual(isDnsMessage('application/dns-message-extension'), false);
        });

        it('should reject unrelated types', () => {
            assert.strictEqual(isDnsMessage('application/json'), false);
            assert.strictEqual(isDnsMessage(''), false);
        });
    });
});

describe('Z bit is never emitted on the wire (RFC 1035 §4.1.1)', () => {
    it('should clear the Z bit in the encoded buffer even when this.z=true', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [],
            authorities: [],
            additionals: []
        });
        packet.z = true;

        const flags = packet.buffer.readUInt16BE(2);

        assert.strictEqual((flags >> 6) & 1, 0,
            'Z bit must not appear on the wire even if this.z is true');
    });

    it('should not mutate the instance when .buffer is read', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'A', name: 'example.com' }],
            answers: [],
            authorities: [],
            additionals: []
        });
        packet.z = true;

        const _serialized = packet.buffer;

        assert.ok(_serialized.length > 0);
        assert.strictEqual(packet.z, true,
            '.buffer getter must not mutate this.z');
    });
});

describe('Answer rejects QTYPE-only types (RFC 1035 §3.2.3)', () => {
    it('should reject MAILA per RFC 1035 §3.2.3', () => {
        assert.throws(
            () => new Answer('example.com', 'MAILA', 'IN', 0, undefined),
            /Invalid RTYPE/i
        );
    });

    it('should reject MAILB per RFC 1035 §3.2.3', () => {
        assert.throws(
            () => new Answer('example.com', 'MAILB', 'IN', 0, undefined),
            /Invalid RTYPE/i
        );
    });
});

describe('RRSIG signerName is not compressed (RFC 4034 §3.1.7)', () => {
    it('should encode signerName with full labels even when suffix is reusable', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'RRSIG', name: 'example.com' }],
            answers: [{
                type: 'RRSIG',
                name: 'example.com',
                ttl: 300,
                data: {
                    typeCovered: 1,
                    algorithm: 13,
                    labels: 2,
                    originalTTL: 3600,
                    signatureExpiration: 1893456000,
                    signatureInception: 1893369600,
                    keyTag: 12345,
                    signerName: 'example.com',
                    signature: Buffer.alloc(0)
                }
            }],
            authorities: [],
            additionals: []
        });

        const buf = response.buffer;
        const rdataStart = findRdataStart(buf);
        // RRSIG fixed prefix is 18 bytes: typeCovered(2) algo(1) labels(1)
        //   originalTTL(4) sigExp(4) sigInc(4) keyTag(2)
        const signerNameStart = rdataStart + 18;

        assert.ok(buf[signerNameStart] !== undefined, 'signerName byte must exist');
        assert.notStrictEqual(buf[signerNameStart] & 0xc0, 0xc0,
            'RRSIG Signer\'s Name must not begin with a compression pointer');
    });

    it('should round-trip signerName through the uncompressed encode path', () => {
        const original = {
            typeCovered: 1,
            algorithm: 13,
            labels: 2,
            originalTTL: 3600,
            signatureExpiration: 1893456000,
            signatureInception: 1893369600,
            keyTag: 12345,
            signerName: 'signing.example.com',
            signature: Buffer.alloc(8, 0xAB)
        };
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{ type: 'RRSIG', name: 'example.com', ttl: 300, data: original }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        const decodedData = decoded.answers[0].data as any;
        assert.strictEqual(decodedData.signerName, 'signing.example.com');
    });
});

describe('TXT decoder preserves raw character-strings (RFC 1035 §3.3.14)', () => {
    it('should populate raw[] with each character-string', () => {
        const decoded = buildResponsePacket('TXT', 'example.com', { raw: ['hello world', 'second'] });
        const data = decoded.answers[0].data as TXT.Record;
        assert.deepStrictEqual(data.raw, ['hello world', 'second']);
    });

    it('should preserve a plain TXT record with no equals sign', () => {
        const decoded = buildResponsePacket('TXT', 'example.com', { raw: ['just text'] });
        const data = decoded.answers[0].data as TXT.Record;
        assert.deepStrictEqual(data.raw, ['just text']);
    });

    it('should populate the legacy key=value map alongside raw[]', () => {
        const decoded = buildResponsePacket('TXT', 'example.com', { raw: ['color=blue'] });
        const data = decoded.answers[0].data as TXT.Record;
        assert.deepStrictEqual(data.raw, ['color=blue']);
        assert.strictEqual(data.color, 'blue');
    });

    it('should preserve a DKIM-style multi-string TXT', () => {
        const chunkA = 'v=DKIM1; k=rsa; p=' + 'A'.repeat(200);
        const chunkB = 'B'.repeat(200);
        const decoded = buildResponsePacket('TXT', 'dkim.example.com', { raw: [chunkA, chunkB] });
        const data = decoded.answers[0].data as TXT.Record;
        assert.strictEqual(data.raw.length, 2);
        assert.strictEqual(data.raw[0], chunkA);
        assert.strictEqual(data.raw[1], chunkB);
    });

    it('should throw on an oversized character-string', () => {
        const oversized = 'x'.repeat(256);
        const writer = new Writer();
        assert.throws(
            () => TXT.encode(writer, { raw: [oversized] } as TXT.Record),
            /character-string exceeds/i
        );
    });

    it('should still encode legacy key=value-only records (no raw[])', () => {
        const legacy = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'TXT', name: 'example.com' }],
            answers: [{ type: 'TXT', name: 'example.com', ttl: 300, data: { color: 'blue' } }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(legacy.buffer);
        const data = decoded.answers[0].data as TXT.Record;
        assert.strictEqual(data.color, 'blue');
        assert.deepStrictEqual(data.raw, ['color=blue']);
    });
});

describe('IPSECKEY gateway domain is not compressed (RFC 4025 §2.4)', () => {
    it('should encode gateway type 3 (domain name) with full labels', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'IPSECKEY', name: 'example.com' }],
            answers: [{
                type: 'IPSECKEY',
                name: 'example.com',
                ttl: 300,
                data: {
                    precedence: 10,
                    algorithm: 0,
                    gateway: 'example.com',
                    publicKey: Buffer.alloc(0)
                }
            }],
            authorities: [],
            additionals: []
        });

        const buf = response.buffer;
        const rdataStart = findRdataStart(buf);
        // IPSECKEY fixed prefix: precedence(1) gatewayType(1) algorithm(1)
        const gatewayStart = rdataStart + 3;

        assert.notStrictEqual(buf[gatewayStart] & 0xc0, 0xc0,
            'IPSECKEY gateway domain must not begin with a compression pointer');
    });
});

describe('SVCB SvcParam strict-monotonic key order (RFC 9460 §2.2, §7)', () => {
    // Hand-crafted SVCB response packet. Layout:
    //   header(12) | qname "example.com"(13) | qtype SVCB(2) | qclass IN(2)
    //   | aname=ptr(2) | atype(2) | aclass(2) | ttl(4) | rdlength(2)
    //   | priority(2) | target "svc.example.com" uncompressed(17) | SvcParams
    const packetWithSvcParams = (svcParams: number[], rdataLen: number): Buffer => {
        const head = Buffer.from([
            0x00, 0x01, // id
            0x80, 0x00, // flags: response
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // counts
            // qname "example.com"
            0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
            0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x40, 0x00, 0x01, // qtype SVCB, qclass IN
            // answer
            0xc0, 0x0c, // aname pointer
            0x00, 0x40, 0x00, 0x01, // atype, aclass
            0x00, 0x00, 0x00, 0x00, // ttl
            (rdataLen >> 8) & 0xff, rdataLen & 0xff, // rdlength
            // priority
            0x00, 0x01,
            // target "svc.example.com" uncompressed
            0x03, 0x73, 0x76, 0x63,
            0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
            0x03, 0x63, 0x6f, 0x6d, 0x00
        ]);
        return Buffer.concat([head, Buffer.from(svcParams)]);
    };

    it('decoder rejects out-of-order SvcParamKeys (key 3 before key 1)', () => {
        const svcParams = [
            0x00, 0x03, 0x00, 0x02, 0x01, 0xbb, // key=3 port=443
            0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x32 // key=1 alpn="h2"
        ];
        const buf = packetWithSvcParams(svcParams, 2 + 17 + 6 + 7);
        assert.throws(
            () => new Packet(buf),
            /strictly increasing order per RFC 9460/i
        );
    });

    it('decoder rejects duplicate SvcParamKeys (key 1 twice)', () => {
        const svcParams = [
            0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x32, // key=1 alpn="h2"
            0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x33 // key=1 alpn="h3" (dup)
        ];
        const buf = packetWithSvcParams(svcParams, 2 + 17 + 7 + 7);
        assert.throws(
            () => new Packet(buf),
            /strictly increasing order per RFC 9460/i
        );
    });

    it('encoder emits mandatory key 0 with two 16-bit values (RFC 9460 §7)', () => {
        const data = {
            priority: 1,
            target: 'example.com',
            parameters: { 0: [1, 3], 1: ['h2'], 3: [443] }
        };
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{ type: 'SVCB', name: 'example.com', ttl: 0, data }],
            authorities: [],
            additionals: []
        });
        const buf = response.buffer;
        const rdataStart = findRdataStart(buf);
        // Walk: priority(2) + target "example.com" uncompressed(13) = 15 bytes
        const firstKeyOffset = rdataStart + 2 + 13;

        assert.strictEqual(buf.readUInt16BE(firstKeyOffset), 0,
            'mandatory key (0) must appear first because keys are sorted ascending');
        assert.strictEqual(buf.readUInt16BE(firstKeyOffset + 2), 4,
            'mandatory length must be 4 (two 16-bit values)');
        assert.strictEqual(buf.readUInt16BE(firstKeyOffset + 4), 1,
            'first mandatory entry must be SvcParamKey 1 (alpn)');
        assert.strictEqual(buf.readUInt16BE(firstKeyOffset + 6), 3,
            'second mandatory entry must be SvcParamKey 3 (port)');
    });

    it('round-trips a mandatory list as number[]', () => {
        const data = {
            priority: 1,
            target: 'example.com',
            parameters: { 0: [1, 3], 1: ['h2'], 3: [443] }
        };
        const decoded = buildResponsePacket('SVCB', 'example.com', data);
        const out = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
        assert.deepStrictEqual(out.parameters[0], [1, 3]);
    });
});

describe('SVCB encoder RFC 9460 / 9461 emit-side conformance', () => {
    // The Packet constructor builds the in-memory model only; the SVCB
    // encoder runs lazily on `.buffer` access. Each test materializes
    // `.buffer` to drive the encoder and asserts the thrown Error.message
    // matches the RFC citation.
    const buildPacketWithParams = (parameters: Record<number, unknown[]>) => () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 0,
                data: { priority: 1, target: 'svc.example.com', parameters }
            }],
            authorities: [],
            additionals: []
        });
        return p.buffer;
    };

    describe('key 0 mandatory: §8 non-empty / strictly increasing / no dupes / no self-ref', () => {
        it('rejectsempty []', () => {
            assert.throws(buildPacketWithParams({ 0: [] }), /RFC 9460 §8/);
        });

        it('rejectsunsorted [3, 1]', () => {
            assert.throws(buildPacketWithParams({ 0: [3, 1] }), /RFC 9460 §8/);
        });

        it('rejectsduplicate [1, 1]', () => {
            assert.throws(buildPacketWithParams({ 0: [1, 1] }), /RFC 9460 §8/);
        });

        it('rejectsself-reference [0]', () => {
            assert.throws(buildPacketWithParams({ 0: [0] }), /RFC 9460 §8/);
        });

        it('accepts[1, 3, 7] (strictly increasing, no self-ref)', () => {
            assert.doesNotThrow(buildPacketWithParams({ 0: [1, 3, 7], 1: ['h2'], 3: [443], 7: ['/q'] }));
        });

        it('rejects[3] when listed key 3 is absent (RFC 9460 §8)', () => {
            // mandatory lists key 3 but no port (key 3) SvcParam is present.
            assert.throws(buildPacketWithParams({ 0: [3] }),
                /lists key 3 which is not present.*RFC 9460 §8/);
        });

        it('accepts[3] when key 3 (port) is present', () => {
            assert.doesNotThrow(buildPacketWithParams({ 0: [3], 3: [443] }));
        });
    });

    describe('key 1 alpn: §7.1.1 at least one', () => {
        it('rejectsempty []', () => {
            assert.throws(buildPacketWithParams({ 1: [] }), /RFC 9460 §7\.1\.1/);
        });
    });

    describe('key 3 port: §7.2 single value', () => {
        it('rejectsmulti [80, 443]', () => {
            assert.throws(buildPacketWithParams({ 3: [80, 443] }), /RFC 9460 §7\.2/);
        });

        it('rejectsempty []', () => {
            assert.throws(buildPacketWithParams({ 3: [] }), /RFC 9460 §7\.2/);
        });

        it('acceptssingle [443]', () => {
            assert.doesNotThrow(buildPacketWithParams({ 3: [443] }));
        });
    });

    describe('key 4 ipv4hint: §7.3 non-empty', () => {
        it('rejectsempty []', () => {
            assert.throws(buildPacketWithParams({ 4: [] }), /RFC 9460 §7\.3/);
        });
    });

    describe('key 6 ipv6hint: §7.3 non-empty', () => {
        it('rejectsempty []', () => {
            assert.throws(buildPacketWithParams({ 6: [] }), /RFC 9460 §7\.3/);
        });
    });

    describe('key 7 dohpath: RFC 9461 §5 single value', () => {
        it('rejectsmulti [/a, /b]', () => {
            assert.throws(buildPacketWithParams({ 7: ['/a', '/b'] }), /RFC 9461 §5/);
        });

        it('rejectsempty []', () => {
            assert.throws(buildPacketWithParams({ 7: [] }), /RFC 9461 §5/);
        });

        it('acceptssingle [/dns-query]', () => {
            assert.doesNotThrow(buildPacketWithParams({ 7: ['/dns-query'] }));
        });
    });
});

describe('SVCB target is not compressed (RFC 9460 §2.2)', () => {
    it('should encode SVCB target with full labels', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 300,
                data: {
                    priority: 1,
                    target: 'example.com',
                    parameters: {}
                }
            }],
            authorities: [],
            additionals: []
        });

        const buf = response.buffer;
        const rdataStart = findRdataStart(buf);
        // SVCB fixed prefix: priority(2)
        const targetStart = rdataStart + 2;

        assert.notStrictEqual(buf[targetStart] & 0xc0, 0xc0,
            'SVCB target must not begin with a compression pointer');
    });
});

describe('RFC 5452 §9.1 reply validation', () => {
    // Bind a UDP socket on a loopback ephemeral port and return the chosen
    // port. Attaches a noop error listener so a transient socket error after
    // bind cannot crash the process before the test's `finally` closes it.
    const bindLoopback = async (socket: ReturnType<typeof createSocket>): Promise<number> => {
        await new Promise<void>((resolve, reject) => {
            socket.once('error', reject);
            socket.bind(0, '127.0.0.1', () => resolve());
        });
        socket.on('error', () => { /* noop: prevent unhandled-error crash */ });
        return (socket.address() as any).port;
    };

    describe('UDP source-port mismatch rejection (RFC 5452 §9.1)', () => {
        it('should ignore a UDP datagram from an unexpected source port', async () => {
            // Bind two sockets on the loopback. The expected server replies
            // with a matching response from its own port; a second socket
            // with a different bound port races a non-matching response.
            // The library MUST drop the off-port packet on the rinfo port
            // mismatch and accept the matching response.
            const expectedSocket = createSocket('udp4');
            const offPortSocket = createSocket('udp4');

            try {
                const expectedPort = await bindLoopback(expectedSocket);
                await bindLoopback(offPortSocket);

                let mismatchedSent = false;

                expectedSocket.on('message', (msg, rinfo) => {
                    const query = new Packet(msg);

                    // Off-port socket races first with a non-matching response.
                    if (!mismatchedSent) {
                        mismatchedSent = true;
                        const mismatched = new Packet({
                            id: query.id,
                            type: 1,
                            questions: query.questions,
                            answers: [{
                                type: 'A',
                                name: query.questions[0].name,
                                ttl: 1,
                                data: '6.6.6.6'
                            }],
                            authorities: [],
                            additionals: []
                        });
                        offPortSocket.send(mismatched.buffer, rinfo.port, rinfo.address);
                    }

                    // Expected-port reply with a different IP.
                    setTimeout(() => {
                        const reply = new Packet({
                            id: query.id,
                            type: 1,
                            questions: query.questions,
                            answers: [{
                                type: 'A',
                                name: query.questions[0].name,
                                ttl: 300,
                                data: '1.2.3.4'
                            }],
                            authorities: [],
                            additionals: []
                        });
                        expectedSocket.send(reply.buffer, rinfo.port, rinfo.address);
                    }, 25);
                });

                const [response, error] = await lookup(
                    { type: 'A', name: 'example.com' },
                    { host: '127.0.0.1', port: expectedPort, transport: 'udp', timeout: 1500 }
                );

                assert.ifError(error);
                assert.ok(response, 'matching response should arrive');
                assert.strictEqual(response.answers.length, 1);
                assert.strictEqual(response.answers[0].data, '1.2.3.4',
                    'lookup() must accept the expected-port reply, not the off-port one');
            } finally {
                expectedSocket.close();
                offPortSocket.close();
            }
        });
    });

    describe('Question section mismatch rejection (RFC 5452 §9.1)', () => {
        it('should drop a UDP response whose question name does not match', async () => {
            const server = createSocket('udp4');

            try {
                const port = await bindLoopback(server);

                server.on('message', (msg, rinfo) => {
                    const query = new Packet(msg);
                    const wrong = new Packet({
                        id: query.id,
                        type: 1,
                        questions: [{ type: 'A', name: 'mismatch.example' }],
                        answers: [{ type: 'A', name: 'mismatch.example', ttl: 1, data: '6.6.6.6' }],
                        authorities: [],
                        additionals: []
                    });
                    server.send(wrong.buffer, rinfo.port, rinfo.address);
                });

                const [response, error] = await lookup(
                    { type: 'A', name: 'expected.example' },
                    { host: '127.0.0.1', port, transport: 'udp', timeout: 600 }
                );

                assert.strictEqual(response, undefined,
                    'lookup() must not return a response with mismatched question');
                assert.ok(error, 'should surface a timeout error');
                assert.match(error!.message, /timed out/i);
            } finally {
                server.close();
            }
        });
    });

    describe('QR-bit reject (RFC 1035 §4.1.1)', () => {
        it('should drop a UDP datagram whose QR bit is 0', async () => {
            const server = createSocket('udp4');

            try {
                const port = await bindLoopback(server);

                server.on('message', (msg, rinfo) => {
                    const incoming = new Packet(msg);
                    // Build a reply with the SAME id and SAME question but
                    // QR=0 (i.e. shaped like a query). lookup() must reject
                    // it on the QR check before the id+question checks even run.
                    const qrZero = new Packet({
                        id: incoming.id,
                        type: 0,
                        questions: incoming.questions,
                        answers: [],
                        authorities: [],
                        additionals: []
                    });
                    server.send(qrZero.buffer, rinfo.port, rinfo.address);
                });

                const [response, error] = await lookup(
                    { type: 'A', name: 'example.com' },
                    { host: '127.0.0.1', port, transport: 'udp', timeout: 600 }
                );

                assert.strictEqual(response, undefined,
                    'lookup() must not return a response whose wire QR bit is 0');
                assert.ok(error, 'should surface a timeout error');
                assert.match(error!.message, /timed out/i);
            } finally {
                server.close();
            }
        });

        it('TCP transport surfaces an explicit error on QR=0 reply', async () => {
            const { Server } = await import('node:net');
            const tcp = new Server();

            try {
                const port = await new Promise<number>((resolve, reject) => {
                    tcp.once('error', reject);
                    tcp.listen(0, '127.0.0.1', () => {
                        const addr = tcp.address();
                        if (addr && typeof addr === 'object') return resolve(addr.port);
                        reject(new Error('no port'));
                    });
                });

                tcp.on('connection', socket => {
                    socket.once('data', chunk => {
                        // Strip the 2-byte length prefix before parsing the
                        // incoming query so we can mirror its id and question.
                        const incoming = new Packet(chunk.subarray(2));
                        const qrZero = new Packet({
                            id: incoming.id,
                            type: 0,
                            questions: incoming.questions,
                            answers: [],
                            authorities: [],
                            additionals: []
                        });
                        const body = qrZero.buffer;
                        const framed = Buffer.alloc(2 + body.length);
                        framed.writeUInt16BE(body.length, 0);
                        body.copy(framed, 2);
                        socket.write(framed);
                    });
                });

                const [response, error] = await lookup(
                    { type: 'A', name: 'example.com' },
                    { host: '127.0.0.1', port, transport: 'tcp', timeout: 600 }
                );

                assert.strictEqual(response, undefined,
                    'TCP lookup() must not return a response whose wire QR bit is 0');
                assert.ok(error, 'TCP path must surface an error on QR=0');
                assert.match(error!.message, /QR bit/i,
                    'TCP path must surface the new QR-rejection error message');
            } finally {
                tcp.close();
            }
        });
    });
});

describe('CAA tag length bounds (RFC 8659 §4.1)', () => {
    it('encode rejects an empty tag', () => {
        const writer = new Writer();
        assert.throws(
            () => CAA.encode(writer, { flags: 0, tag: '', value: 'example.com', issuerCritical: false }),
            /CAA tag length must be 1-255 octets/i
        );
    });

    it('encode accepts a 16-character tag (RFC 8659 dropped the obsolete 1-15 cap)', () => {
        const writer = new Writer();
        const tag = 'a'.repeat(16);
        assert.doesNotThrow(
            () => CAA.encode(writer, { flags: 0, tag, value: 'example.com', issuerCritical: false })
        );
    });

    it('encode accepts a 255-character tag at the upper boundary', () => {
        const writer = new Writer();
        const tag = 'a'.repeat(255);
        assert.doesNotThrow(
            () => CAA.encode(writer, { flags: 0, tag, value: 'example.com', issuerCritical: false })
        );
    });

    it('encode rejects a 256-character tag (single-octet length-prefix max)', () => {
        const writer = new Writer();
        const tag = 'a'.repeat(256);
        assert.throws(
            () => CAA.encode(writer, { flags: 0, tag, value: 'example.com', issuerCritical: false }),
            /CAA tag length must be 1-255 octets/i
        );
    });

    it('decode accepts RDATA whose tag length is 16', () => {
        const wire = new Writer();
        const tag = Buffer.from('a'.repeat(16), 'utf8');
        const value = Buffer.from('example.com', 'utf8');

        // RDATA: flags(1) + tag_length(1) + tag(16) + value(11) = 29 bytes
        wire.uint16_t(1 + 1 + tag.length + value.length, true);
        wire.uint8_t(0); // flags
        wire.uint8_t(tag.length); // tag length = 16 (now in spec)
        wire.bytes(tag);
        wire.bytes(value);

        const reader = new Reader(wire.buffer);
        const decoded = CAA.decode(reader);
        assert.strictEqual(decoded.tag, 'a'.repeat(16));
        assert.strictEqual(decoded.value, 'example.com');
    });
});

describe('CAA tag charset enforcement (RFC 8659 §4.1)', () => {
    it('encode rejects tags containing bytes outside [A-Za-z0-9]', () => {
        const cases: Array<{ tag: string; byteHex: string; label: string }> = [
            { tag: 'iss ue', byteHex: '0x20', label: 'space' },
            { tag: 'issue!', byteHex: '0x21', label: '"!"' },
            { tag: 'iss;ue', byteHex: '0x3b', label: '";"' },
            { tag: 'iss\x00ue', byteHex: '0x00', label: 'NUL' },
            { tag: 'issue=evil', byteHex: '0x3d', label: '"="' },
            { tag: 'ISS_UE', byteHex: '0x5f', label: '"_"' }
        ];
        for (const { tag, byteHex, label } of cases) {
            assert.throws(
                () => CAA.encode(new Writer(), { flags: 0, tag, value: 'example.com', issuerCritical: false }),
                new RegExp(`CAA tag MUST contain only \\[A-Za-z0-9\\] per RFC 8659 §4.1.*${byteHex}`),
                `encode must reject ${label} (${byteHex})`
            );
        }
    });

    it('decode rejects wire RDATA whose tag byte sequence contains forbidden octets', () => {
        // Wire-construct CAA RDATA with a chosen tag byte sequence so the
        // decoder is exercised with bytes the encoder would have rejected.
        const buildWire = (tagBytes: Buffer): Buffer => {
            const value = Buffer.from('example.com', 'utf8');
            const wire = new Writer();
            wire.uint16_t(1 + 1 + tagBytes.length + value.length, true);
            wire.uint8_t(0);
            wire.uint8_t(tagBytes.length);
            wire.bytes(tagBytes);
            wire.bytes(value);
            return wire.buffer;
        };
        const cases: Array<{ tagBytes: number[]; byteHex: string; label: string }> = [
            { tagBytes: [0x69, 0x73, 0x73, 0x00, 0x75, 0x65], byteHex: '0x00', label: 'NUL inside tag' },
            { tagBytes: [0x69, 0x73, 0x73, 0x3B, 0x75, 0x65], byteHex: '0x3b', label: 'semicolon inside tag' },
            { tagBytes: [0xFF], byteHex: '0xff', label: 'high-bit 0xFF' }
        ];
        for (const { tagBytes, byteHex, label } of cases) {
            assert.throws(
                () => CAA.decode(new Reader(buildWire(Buffer.from(tagBytes)))),
                new RegExp(`CAA tag MUST contain only \\[A-Za-z0-9\\] per RFC 8659 §4.1.*${byteHex}`),
                `decode must reject ${label} (${byteHex})`
            );
        }
    });

    it('encode accepts tags inside the [A-Za-z0-9] charset', () => {
        for (const tag of ['issue', 'IsSuE123']) {
            assert.doesNotThrow(
                () => CAA.encode(new Writer(), { flags: 0, tag, value: 'letsencrypt.org', issuerCritical: false }),
                `encode must accept "${tag}"`
            );
        }
    });
});

describe('EUI48 / EUI64 wire length is fixed (RFC 7043 §3, §4)', () => {
    it('EUI48.encode rejects a 5-byte MAC', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44'),
            /EUI48 address must be 6 octets/i
        );
    });

    it('EUI48.encode rejects a 7-byte MAC', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44:55:66'),
            /EUI48 address must be 6 octets/i
        );
    });

    it('EUI48.decode rejects a wire RDATA length of 5', () => {
        const wire = new Writer();
        wire.uint16_t(5, true);
        wire.bytes(Buffer.alloc(5, 0x11));
        const reader = new Reader(wire.buffer);
        assert.throws(() => EUI48.decode(reader), /EUI48 RDATA length must be 6 octets/i);
    });

    it('EUI64.encode rejects a 7-byte address', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI64.encode(writer, '00:11:22:33:44:55:66'),
            /EUI64 address must be 8 octets/i
        );
    });

    it('EUI64.decode rejects a wire RDATA length of 9', () => {
        const wire = new Writer();
        wire.uint16_t(9, true);
        wire.bytes(Buffer.alloc(9, 0x11));
        const reader = new Reader(wire.buffer);
        assert.throws(() => EUI64.decode(reader), /EUI64 RDATA length must be 8 octets/i);
    });

    it('EUI48 round-trip remains correct at the canonical 6-octet length', () => {
        const writer = new Writer();
        EUI48.encode(writer, '00:11:22:33:44:55');
        const reader = new Reader(writer.buffer);
        assert.strictEqual(EUI48.decode(reader), '00:11:22:33:44:55');
    });

    it('EUI64 round-trip remains correct at the canonical 8-octet length', () => {
        const writer = new Writer();
        EUI64.encode(writer, '00:11:22:33:44:55:66:77');
        const reader = new Reader(writer.buffer);
        assert.strictEqual(EUI64.decode(reader), '00:11:22:33:44:55:66:77');
    });
});

describe('A / AAAA wire length is fixed (RFC 1035 §3.4.1, RFC 3596 §2.2)', () => {
    it('A.decode rejects a wire RDATA length of 3', () => {
        const wire = new Writer();
        wire.uint16_t(3, true);
        wire.bytes(Buffer.from([1, 2, 3]));
        const reader = new Reader(wire.buffer);
        assert.throws(() => A.decode(reader), /A RDATA length must be 4 octets/i);
    });

    it('A.decode rejects a wire RDATA length of 5', () => {
        const wire = new Writer();
        wire.uint16_t(5, true);
        wire.bytes(Buffer.from([1, 2, 3, 4, 5]));
        const reader = new Reader(wire.buffer);
        assert.throws(() => A.decode(reader), /A RDATA length must be 4 octets/i);
    });

    it('AAAA.decode rejects a wire RDATA length of 15', () => {
        const wire = new Writer();
        wire.uint16_t(15, true);
        wire.bytes(Buffer.alloc(15, 0xab));
        const reader = new Reader(wire.buffer);
        assert.throws(() => AAAA.decode(reader), /AAAA RDATA length must be 16 octets/i);
    });

    it('AAAA.decode rejects a wire RDATA length of 17', () => {
        const wire = new Writer();
        wire.uint16_t(17, true);
        wire.bytes(Buffer.alloc(17, 0xab));
        const reader = new Reader(wire.buffer);
        assert.throws(() => AAAA.decode(reader), /AAAA RDATA length must be 16 octets/i);
    });
});

describe('OPT placement and count rules (RFC 6891 §6.1.1)', () => {
    const optData = {
        udpPayloadSize: 4096,
        rcode: 0,
        eDnsVersion: 0,
        flags: 0,
        do: false,
        options: new Map<number, Buffer[]>()
    };

    // Build a legal wire packet with N OPT records (in additionals), then
    // patch the header section counts to relocate OPTs into another section.
    // The OPT RR's wire format is independent of which section it lands in;
    // only the header counts say where it "belongs", and the encoder will not
    // build misplaced bytes for us.
    const buildOptInSection = (section: 'answer' | 'authority' | 'additional', count = 1): Buffer => {
        const legal = new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [{ type: 'OPT', name: '', ttl: 0, data: optData }]
        });
        let buf = Buffer.from(legal.buffer);
        if (count > 1) {
            const rrBytes = buf.subarray(12);
            const parts: Buffer[] = [buf];
            for (let i = 1; i < count; i++) parts.push(rrBytes);
            buf = Buffer.concat(parts);
        }
        // Header layout: id(2) flags(2) QDCOUNT(2) ANCOUNT(2) NSCOUNT(2) ARCOUNT(2)
        const counts: Record<typeof section, [number, number, number]> = {
            answer: [count, 0, 0],
            authority: [0, count, 0],
            additional: [0, 0, count]
        };
        const [an, ns, ar] = counts[section];
        buf.writeUInt16BE(an, 6);
        buf.writeUInt16BE(ns, 8);
        buf.writeUInt16BE(ar, 10);
        return buf;
    };

    it('decoder rejects a wire packet with two OPT records in additionals', () => {
        const buf = buildOptInSection('additional', 2);

        assert.throws(
            () => new Packet(buf),
            /multiple OPT RRs in DNS message/i
        );
    });

    it('decoder rejects a wire packet with a single OPT in the answer section', () => {
        const buf = buildOptInSection('answer');

        assert.throws(
            () => new Packet(buf),
            /OPT RR in answer section.*RFC 6891 §6\.1\.1/
        );
    });

    it('decoder rejects a wire packet with a single OPT in the authority section', () => {
        const buf = buildOptInSection('authority');

        assert.throws(
            () => new Packet(buf),
            /OPT RR in authority section.*RFC 6891 §6\.1\.1/
        );
    });

    it('encoder rejects OPT in answer section per RFC 6891 §6.1.1', () => {
        const pkt = new Packet({
            id: 0x1,
            type: 1,
            questions: [],
            answers: [{ type: 'OPT', name: '', ttl: 0, data: optData }],
            authorities: [],
            additionals: []
        });

        assert.throws(() => pkt.buffer, /OPT RR in answer section.*RFC 6891 §6\.1\.1/);
    });

    it('encoder rejects OPT in authority section per RFC 6891 §6.1.1', () => {
        const pkt = new Packet({
            id: 0x1,
            type: 1,
            questions: [],
            answers: [],
            authorities: [{ type: 'OPT', name: '', ttl: 0, data: optData }],
            additionals: []
        });

        assert.throws(() => pkt.buffer, /OPT RR in authority section.*RFC 6891 §6\.1\.1/);
    });

    it('encoder rejects multiple OPT RRs in additionals per RFC 6891 §6.1.1', () => {
        const pkt = new Packet({
            id: 0x1,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [
                { type: 'OPT', name: '', ttl: 0, data: optData },
                { type: 'OPT', name: '', ttl: 0, data: optData }
            ]
        });

        assert.throws(() => pkt.buffer, /multiple OPT RRs in DNS message/i);
    });

    it('Packet still accepts a wire packet with exactly one OPT record', () => {
        const packet = new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [
                { type: 'OPT', name: '', ttl: 0, data: optData }
            ]
        });

        const decoded = new Packet(packet.buffer);
        assert.strictEqual(decoded.additionals.length, 1);
        assert.strictEqual(decoded.additionals[0].type, 'OPT');
    });

    it('OPT value fields round-trip per RFC 6891 §6.1.2 wire layout', () => {
        // CLASS field carries udpPayloadSize, TTL field carries rcode + version
        // + DO/Z flags. Verify that the encoder + decoder agree on every
        // value-bearing field, not just the type identifier.
        const packet = new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [
                {
                    type: 'OPT',
                    name: '',
                    ttl: 0,
                    data: {
                        udpPayloadSize: 4096,
                        rcode: 0,
                        eDnsVersion: 0,
                        flags: 0,
                        do: true,
                        options: new Map<number, Buffer[]>([
                            [10, [Buffer.from([0xaa, 0xbb, 0xcc])]]
                        ])
                    }
                }
            ]
        });

        const decoded = new Packet(packet.buffer);
        const opt = decoded.additionals[0].data as OPT.Record;

        assert.strictEqual(opt.udpPayloadSize, 4096);
        assert.strictEqual(opt.rcode, 0);
        assert.strictEqual(opt.eDnsVersion, 0);
        assert.strictEqual(opt.do, true);
        assert.ok(opt.options.has(10));
        const values = opt.options.get(10)!;
        assert.strictEqual(values.length, 1);
        assert.deepStrictEqual([...values[0]], [0xaa, 0xbb, 0xcc]);
    });
});

describe('OPT preserves duplicate option codes per RFC 6891 §6.1.2', () => {
    it('round-trips two OPTION-DATA values under the same OPTION-CODE', () => {
        const first = Buffer.from([0xaa, 0xbb]);
        const second = Buffer.from([0xcc, 0xdd, 0xee]);
        const third = Buffer.from([0x11]);

        const packet = new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [
                {
                    type: 'OPT',
                    name: '',
                    ttl: 0,
                    data: {
                        udpPayloadSize: 4096,
                        rcode: 0,
                        eDnsVersion: 0,
                        flags: 0,
                        do: true,
                        options: new Map<number, Buffer[]>([
                            [10, [first, second]],
                            [11, [third]]
                        ])
                    }
                }
            ]
        });

        const decoded = new Packet(packet.buffer);
        const opt = decoded.additionals[0].data as OPT.Record;

        const tens = opt.options.get(10)!;
        assert.strictEqual(tens.length, 2,
            'duplicate OPTION-CODE 10 must preserve both wire instances');
        assert.deepStrictEqual([...tens[0]], [...first]);
        assert.deepStrictEqual([...tens[1]], [...second]);

        const elevens = opt.options.get(11)!;
        assert.strictEqual(elevens.length, 1);
        assert.deepStrictEqual([...elevens[0]], [...third]);

        const round = new Packet(new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [{ type: 'OPT', name: '', ttl: 0, data: opt }]
        }).buffer);
        const roundOpt = round.additionals[0].data as OPT.Record;
        assert.strictEqual(roundOpt.options.get(10)!.length, 2);
        assert.deepStrictEqual([...roundOpt.options.get(10)![0]], [...first]);
        assert.deepStrictEqual([...roundOpt.options.get(10)![1]], [...second]);
        assert.strictEqual(roundOpt.options.get(11)!.length, 1);
    });

    it('emits nothing for a code whose value array is empty', () => {
        const packet = new Packet({
            id: 0x1234,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [
                {
                    type: 'OPT',
                    name: '',
                    ttl: 0,
                    data: {
                        udpPayloadSize: 4096,
                        rcode: 0,
                        eDnsVersion: 0,
                        flags: 0,
                        do: false,
                        options: new Map<number, Buffer[]>([
                            [10, []],
                            [11, [Buffer.from([0x42])]]
                        ])
                    }
                }
            ]
        });

        const decoded = new Packet(packet.buffer);
        const opt = decoded.additionals[0].data as OPT.Record;

        assert.strictEqual(opt.options.has(10), false,
            'an empty Buffer[] for code 10 must not emit anything on the wire');
        assert.strictEqual(opt.options.get(11)!.length, 1);
        assert.deepStrictEqual([...opt.options.get(11)![0]], [0x42]);
    });
});

describe('TSIG / SIG(0) last-RR placement (RFC 6891 §6.1.1, RFC 8945 §5.2, RFC 2931 §3.1)', () => {
    const tsigData: TSIG.Record = {
        algorithm: 'hmac-sha256.',
        signed: 1700000000,
        fudge: 300,
        mac: Buffer.alloc(32, 0xaa),
        originalId: 0x4321,
        error: 0,
        other: Buffer.alloc(0)
    };

    const sigData = { payload: Buffer.alloc(8, 0), type: 24 };

    // Builds a wire DNS packet whose additional section is exactly the
    // sequence of records given, in order. Each RR is encoded with a fresh
    // compression index so no inter-record name pointers exist; the result
    // can be safely reordered by the caller. The encoder's normal placement
    // validation is bypassed because we go directly through Answer.encode
    // rather than Packet.buffer.
    const buildPacketWire = (
        rrs: Answer.Type[],
        section: 'answer' | 'authority' | 'additional' = 'additional'
    ): Buffer => {
        const w = new Writer();
        w.uint16_t(0x4321, true); // id
        w.uint16_t(0x8000, true); // flags: QR=1
        w.uint16_t(1, true); // QDCOUNT
        w.uint16_t(section === 'answer' ? rrs.length : 0, true); // ANCOUNT
        w.uint16_t(section === 'authority' ? rrs.length : 0, true); // NSCOUNT
        w.uint16_t(section === 'additional' ? rrs.length : 0, true); // ARCOUNT

        new Question('example.com', 'A', 'IN', false)
            .encode(w, Name.newCompressionIndex());

        for (const a of rrs) {
            const ans = a instanceof Answer
                ? a
                : new Answer(a.name, a.type, a.class ?? 'IN', a.ttl, a.data, a.flush ?? false);
            ans.encode(w, Name.newCompressionIndex());
        }

        return w.buffer;
    };

    const tsigRR: Answer.Object = {
        name: 'key.example.com',
        type: 'TSIG',
        ttl: 0,
        data: tsigData
    };
    const aRR: Answer.Object = {
        name: 'host.example.com',
        type: 'A',
        ttl: 300,
        data: '1.2.3.4'
    };
    const sigRR: Answer.Object = {
        name: '.',
        type: 'SIG',
        ttl: 0,
        data: sigData
    };

    it('decoder rejects [TSIG, A] in additionals', () => {
        const buf = buildPacketWire([tsigRR, aRR]);
        assert.throws(
            () => new Packet(buf),
            /TSIG.*last|RFC 8945 §5\.2/i
        );
    });

    it('decoder accepts [A, TSIG] in additionals', () => {
        const buf = buildPacketWire([aRR, tsigRR]);
        const decoded = new Packet(buf);
        assert.strictEqual(decoded.additionals.length, 2);
        assert.strictEqual(decoded.additionals[0].type, 'A');
        assert.strictEqual(decoded.additionals[1].type, 'TSIG');
    });

    it('decoder rejects [TSIG, TSIG] in additionals', () => {
        const buf = buildPacketWire([tsigRR, tsigRR]);
        assert.throws(
            () => new Packet(buf),
            /multiple TSIG/i
        );
    });

    it('encoder rejects [TSIG, A] per RFC 8945 §5.2', () => {
        const pkt = new Packet({
            id: 0x4321,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [tsigRR, aRR]
        });
        assert.throws(() => pkt.buffer, /TSIG.*last|RFC 8945 §5\.2/i);
    });

    it('encoder rejects [TSIG, TSIG] per RFC 8945 §5.2', () => {
        const pkt = new Packet({
            id: 0x4321,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [tsigRR, tsigRR]
        });
        assert.throws(() => pkt.buffer, /multiple TSIG/i);
    });

    it('encoder accepts [A, TSIG] and the order round-trips', () => {
        const pkt = new Packet({
            id: 0x4321,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [aRR, tsigRR]
        });
        const decoded = new Packet(pkt.buffer);
        assert.strictEqual(decoded.additionals.length, 2);
        assert.strictEqual(decoded.additionals[0].type, 'A');
        assert.strictEqual(decoded.additionals[1].type, 'TSIG');
    });

    it('decoder rejects [SIG, A] in additionals', () => {
        const buf = buildPacketWire([sigRR, aRR]);
        assert.throws(
            () => new Packet(buf),
            /SIG\(0\).*last|RFC 2931 §3\.1/i
        );
    });

    it('decoder accepts [A, SIG] in additionals', () => {
        const buf = buildPacketWire([aRR, sigRR]);
        const decoded = new Packet(buf);
        assert.strictEqual(decoded.additionals.length, 2);
        assert.strictEqual(decoded.additionals[0].type, 'A');
        assert.strictEqual(decoded.additionals[1].type, 'SIG');
    });

    it('decoder rejects [SIG, SIG] in additionals', () => {
        const buf = buildPacketWire([sigRR, sigRR]);
        assert.throws(
            () => new Packet(buf),
            /multiple SIG\(0\)/i
        );
    });

    const crossSectionCases: Array<{
        rr: Answer.Object;
        section: 'answer' | 'authority';
        pattern: RegExp;
    }> = [
        { rr: tsigRR, section: 'answer', pattern: /TSIG RR in answer section|RFC 8945 §5\.2/i },
        { rr: tsigRR, section: 'authority', pattern: /TSIG RR in authority section|RFC 8945 §5\.2/i },
        { rr: sigRR, section: 'answer', pattern: /SIG\(0\) RR in answer section|RFC 2931 §3\.1/i },
        { rr: sigRR, section: 'authority', pattern: /SIG\(0\) RR in authority section|RFC 2931 §3\.1/i }
    ];

    for (const { rr, section, pattern } of crossSectionCases) {
        it(`decoder rejects ${rr.type} in ${section} section`, () => {
            const buf = buildPacketWire([rr], section);
            assert.throws(() => new Packet(buf), pattern);
        });

        it(`encoder rejects ${rr.type} in ${section === 'answer' ? 'answers' : 'authorities'}`, () => {
            const pkt = new Packet({
                id: 0x4321,
                type: 1,
                questions: [],
                answers: section === 'answer' ? [rr] : [],
                authorities: section === 'authority' ? [rr] : [],
                additionals: []
            });
            assert.throws(() => pkt.buffer, pattern);
        });
    }
});

describe('LOC version is zero (RFC 1876 §2)', () => {
    const buildLocRecord = (version: number) => ({
        version,
        size: 0,
        horizontalPrecision: 0,
        verticalPrecision: 0,
        latitude: 0,
        longitude: 0,
        altitude: 0
    });

    it('encode rejects version 1', () => {
        const writer = new Writer();
        assert.throws(
            () => LOC.encode(writer, buildLocRecord(1)),
            /LOC version must be 0 per RFC 1876 §2/i
        );
    });

    it('encode rejects version 255', () => {
        const writer = new Writer();
        assert.throws(
            () => LOC.encode(writer, buildLocRecord(255)),
            /LOC version must be 0 per RFC 1876 §2/i
        );
    });

    it('decode rejects a wire RDATA whose first byte is 0x01', () => {
        const wire = new Writer();
        wire.uint16_t(16, true); // RDATA length
        wire.uint8_t(1); // version (out of spec)
        wire.uint8_t(0); // size
        wire.uint8_t(0); // horizontal precision
        wire.uint8_t(0); // vertical precision
        wire.uint32_t(0x80000000); // latitude
        wire.uint32_t(0x80000000); // longitude
        wire.uint32_t(0); // altitude
        const reader = new Reader(wire.buffer);
        assert.throws(() => LOC.decode(reader), /LOC version must be 0 per RFC 1876 §2/i);
    });

    it('encode and decode still round-trip at version 0', () => {
        const writer = new Writer();
        LOC.encode(writer, buildLocRecord(0));
        const reader = new Reader(writer.buffer);
        const decoded = LOC.decode(reader);
        assert.strictEqual(decoded.version, 0);
    });
});

describe('Name.decode accumulates wire-byte length when traversing compression pointers (RFC 1035 §4.1.4)', () => {
    // Build a wire packet that uses a mid-name pointer: a literal label then a
    // 0xC0 pointer that resolves to a previously-written suffix. Verify the
    // decoder reconstructs the full name correctly with byte-accurate
    // bookkeeping.
    it('correctly reassembles a name composed of one literal label plus a pointer to a suffix', () => {
        const wire = new Writer();

        // Header (12 bytes) — minimal Q/A counts so we can locate names.
        wire.uint16_t(0x4242, true); // id
        wire.uint16_t(0, true); // flags
        wire.uint16_t(1, true); // QDCOUNT
        wire.uint16_t(1, true); // ANCOUNT
        wire.uint16_t(0, true); // NSCOUNT
        wire.uint16_t(0, true); // ARCOUNT

        // Question name: shared.example.com terminated by 0x00
        const writeLabel = (w: Writer, s: string) => {
            w.uint8_t(s.length);
            w.bytes(Buffer.from(s, 'ascii'));
        };

        const qNameOffset = wire.length;
        writeLabel(wire, 'shared');
        writeLabel(wire, 'example');
        const exampleSuffixOffset = wire.length; // points at 'example' label of question name's suffix
        // already emitted shared, example so suffix 'example.com' starts at exampleSuffixOffset
        // BUT we want a pointer to 'example.com' so we record offset just before 'example'
        const suffixOffsetForPointer = exampleSuffixOffset - 1 - 'example'.length; // start of 'example' label
        writeLabel(wire, 'com');
        wire.uint8_t(0); // qname terminator

        wire.uint16_t(1, true); // qtype = A
        wire.uint16_t(1, true); // qclass = IN

        // Answer name: literal label 'a' followed by a pointer to 'example.com'
        // suffix in the question name. Wire bytes: [1, 'a', 0xC0, ptr]
        writeLabel(wire, 'a');
        // Pointer to 'example' label start
        const pointer = 0xC000 | suffixOffsetForPointer;
        wire.uint16_t(pointer, true);

        // Answer fixed fields
        wire.uint16_t(1, true); // type = A
        wire.uint16_t(1, true); // class = IN
        wire.uint32_t(300); // ttl
        wire.uint16_t(4, true); // rdlength
        wire.bytes(Buffer.from([1, 2, 3, 4])); // rdata

        const decoded = new Packet(wire.buffer);
        assert.strictEqual(decoded.questions[0].name, 'shared.example.com');
        assert.strictEqual(decoded.answers[0].name, 'a.example.com');
        assert.strictEqual(qNameOffset, 12,
            'question name starts immediately after the 12-byte header');
    });

    it('round-trips a packet with shared-suffix names through the encoder + decoder', () => {
        const response = new Packet({
            id: 0x4242,
            type: 1,
            questions: [{ type: 'CNAME', name: 'shared.example.com' }],
            answers: [{ type: 'CNAME', name: 'a.example.com', ttl: 300, data: 'b.example.com' }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.questions[0].name, 'shared.example.com');
        assert.strictEqual(decoded.answers[0].name, 'a.example.com');
        assert.strictEqual(decoded.answers[0].data, 'b.example.com');
    });
});

describe('RClass(name) preserves the full ID for UNKNOWN.<n> (RFC 1035 §3.2.4, RFC 6762 §10.2)', () => {
    it('UNKNOWN.32769 retains its high bit when constructed from a string name', () => {
        const klass = new RClass('UNKNOWN.32769' as any);
        assert.strictEqual(klass.id, 32769);
        assert.strictEqual(klass.flushOrQu, false,
            'flushOrQu must default to false when constructed from a name; the high bit lives only in the wire form');
    });

    it('UNKNOWN.32769 with explicit flushOrQu true stores the bit as supplied', () => {
        const klass = new RClass('UNKNOWN.32769' as any, true);
        assert.strictEqual(klass.id, 32769);
        assert.strictEqual(klass.flushOrQu, true);
    });

    it('Numeric path still parses 0x8001 as id=1 with flushOrQu=true', () => {
        const klass = new RClass(0x8001);
        assert.strictEqual(klass.id, 1);
        assert.strictEqual(klass.name, 'IN');
        assert.strictEqual(klass.flushOrQu, true);
    });

    it('Wire form (RFC 6762 §10.2) caps the class at 15 bits; constructor keeps the higher id in memory', () => {
        // The RFC 6762 §10.2 wire format reserves the high bit of the CLASS
        // field for flush/QU and so a 16-bit name-derived id with bit 15 set
        // necessarily collapses to a 15-bit class on the wire. The constructor
        // preserves the in-memory id; the wire serialization is lossy by
        // protocol design, not by this fix. Verify both halves of that
        // contract.
        const original = new RClass('UNKNOWN.32769' as any);
        assert.strictEqual(original.id, 32769);
        assert.strictEqual(original.flushOrQu, false);

        const decoded = RClass.from(original.buffer);
        assert.strictEqual(decoded.id, 1, 'wire CLASS field is 15-bit + flushOrQu');
        assert.strictEqual(decoded.flushOrQu, false);
    });

    it('Known classes (IN, CH, HS, NONE, ANY) are unaffected by the string-path change', () => {
        for (const name of ['IN', 'CH', 'HS', 'NONE', 'ANY'] as const) {
            const klass = new RClass(name);
            assert.strictEqual(klass.name, name);
            assert.strictEqual(klass.flushOrQu, false);
        }
    });
});

describe('Encoders tolerate undefined optional Buffer fields', () => {
    it('HIP encoder does not throw when hit or publicKey is undefined (RFC 8005 §5)', () => {
        const writer1 = new Writer();
        assert.doesNotThrow(() => HIP.encode(writer1, {
            publicKeyAlgorithm: 2,
            hit: undefined as any,
            publicKey: Buffer.alloc(32, 0xAA),
            rendezvousServers: []
        }));

        const writer2 = new Writer();
        assert.doesNotThrow(() => HIP.encode(writer2, {
            publicKeyAlgorithm: 2,
            hit: Buffer.alloc(16, 0xBB),
            publicKey: undefined as any,
            rendezvousServers: []
        }));
    });

    it('TSIG encoder does not throw when mac or other is undefined (RFC 8945 §4.2)', () => {
        const writer1 = new Writer();
        assert.doesNotThrow(() => TSIG.encode(writer1, {
            algorithm: 'hmac-sha256.',
            signed: 0,
            fudge: 300,
            mac: undefined as any,
            originalId: 1,
            error: 0,
            other: Buffer.alloc(0)
        }));

        const writer2 = new Writer();
        assert.doesNotThrow(() => TSIG.encode(writer2, {
            algorithm: 'hmac-sha256.',
            signed: 0,
            fudge: 300,
            mac: Buffer.alloc(32, 0xCC),
            originalId: 1,
            error: 0,
            other: undefined as any
        }));
    });

    it('TKEY encoder does not throw when key or other is undefined (RFC 2930 §2)', () => {
        const writer1 = new Writer();
        assert.doesNotThrow(() => TKEY.encode(writer1, {
            algorithm: 'gss-tsig.',
            inception: 0,
            expiration: 0,
            mode: 1,
            error: 0,
            key: undefined as any,
            other: Buffer.alloc(0)
        }));

        const writer2 = new Writer();
        assert.doesNotThrow(() => TKEY.encode(writer2, {
            algorithm: 'gss-tsig.',
            inception: 0,
            expiration: 0,
            mode: 1,
            error: 0,
            key: Buffer.alloc(32, 0xDD),
            other: undefined as any
        }));
    });

    it('NSEC3 encoder does not throw when salt is undefined (RFC 5155 §3.1.5)', () => {
        // RFC 5155 §3.1.5 / §3.1.4: salt may have length 0 (empty); the
        // encoder treats `undefined` salt as "absent / zero-length" and
        // emits Salt Length = 0 with no salt bytes.
        const writer = new Writer();
        assert.doesNotThrow(() => NSEC3.encode(writer, {
            algorithm: 1,
            flags: 0,
            iterations: 10,
            salt: undefined as any,
            nextDomain: Buffer.alloc(20, 0xEE),
            types: new Set<RTYPE>(['A'])
        }));
    });

    it('NSEC3 encoder rejects undefined or empty nextDomain (RFC 5155 §3.1.6)', () => {
        // RFC 5155 §3.1.6 says hash length "ranging in value from 1 to
        // 255 octets"; zero-length nextDomain is malformed.
        const w1 = new Writer();
        assert.throws(() => NSEC3.encode(w1, {
            algorithm: 1,
            flags: 0,
            iterations: 10,
            salt: Buffer.alloc(8, 0xAB),
            nextDomain: undefined as any,
            types: new Set<RTYPE>(['A'])
        }), /1-255 octets per RFC 5155 §3\.1\.6/);

        const w2 = new Writer();
        assert.throws(() => NSEC3.encode(w2, {
            algorithm: 1,
            flags: 0,
            iterations: 10,
            salt: Buffer.alloc(8, 0xAB),
            nextDomain: Buffer.alloc(0),
            types: new Set<RTYPE>(['A'])
        }), /1-255 octets per RFC 5155 §3\.1\.6/);
    });

    it('NSEC3PARAM encoder does not throw when salt is undefined (RFC 5155 §4)', () => {
        const writer = new Writer();
        assert.doesNotThrow(() => NSEC3PARAM.encode(writer, {
            algorithm: 1,
            flags: 0,
            iterations: 10,
            salt: undefined as any
        }));
    });
});

describe('RType.nameToId rejects unrecognized names (RFC 1035 §3.2.2 / RFC 6895 §3.2)', () => {
    it('throws on a name that is neither a known type nor an UNKNOWN.<n> form', () => {
        assert.throws(() => RType.nameToId('NOT_A_TYPE' as any), /Unknown RTYPE/i);
    });

    it('still resolves UNKNOWN.<n> to the parsed numeric id', () => {
        assert.strictEqual(RType.nameToId('UNKNOWN.65535' as any), 65535);
    });

    it('still resolves known types (A, AAAA, MX) to their canonical ids', () => {
        assert.strictEqual(RType.nameToId('A'), 1);
        assert.strictEqual(RType.nameToId('AAAA'), 28);
        assert.strictEqual(RType.nameToId('MX'), 15);
    });
});

describe('RClass.nameToId rejects unrecognized names (RFC 1035 §3.2.4)', () => {
    it('throws on a name that is neither a known class nor an UNKNOWN.<n> form', () => {
        assert.throws(() => RClass.nameToId('NOT_A_CLASS' as any), /Unknown RCLASS/i);
    });

    it('still resolves UNKNOWN.<n> to the parsed numeric id', () => {
        assert.strictEqual(RClass.nameToId('UNKNOWN.32768' as any), 32768);
    });

    it('still resolves known classes (IN, CH, HS, NONE, ANY) to their canonical ids', () => {
        assert.strictEqual(RClass.nameToId('IN'), 1);
        assert.strictEqual(RClass.nameToId('CH'), 3);
        assert.strictEqual(RClass.nameToId('HS'), 4);
        assert.strictEqual(RClass.nameToId('NONE'), 254);
        assert.strictEqual(RClass.nameToId('ANY'), 255);
    });
});

describe('TypeBitMap window order (RFC 4034 §4.1.2)', () => {
    // Build a minimal NSEC RDATA wire packet whose type bitmap contains the
    // supplied (window, byte) pairs in the order given. The first byte of
    // each window's bitmap has bit 0 set (the high bit), which marks
    // ((window << 8) | 0) as a present type. Two windows are sufficient to
    // exercise the ordering check.
    const buildNsecWireWithWindows = (
        windows: Array<{ window: number; firstByte: number }>
    ): Buffer => {
        const buf = Buffer.alloc(256);
        let p = 0;

        // Header: 1 answer, no questions, QR=1
        buf.writeUInt16BE(0x0001, p); p += 2;
        buf.writeUInt16BE(0x8000, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;

        // Answer name = root, type NSEC (47), class IN, ttl 0
        buf[p++] = 0;
        buf.writeUInt16BE(47, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt32BE(0, p); p += 4;

        const rdLenOff = p; p += 2;
        const rdataStart = p;

        // nextDomain = root
        buf[p++] = 0;

        // Type bitmap windows in caller-supplied order
        for (const { window, firstByte } of windows) {
            buf.writeUInt8(window, p); p += 1;
            buf.writeUInt8(1, p); p += 1; // bitmap length 1
            buf.writeUInt8(firstByte, p); p += 1;
        }

        buf.writeUInt16BE(p - rdataStart, rdLenOff);
        return buf.subarray(0, p);
    };

    it('decoder rejects two windows in descending order', () => {
        const wire = buildNsecWireWithWindows([
            { window: 1, firstByte: 0x80 }, // type 256 (URI)
            { window: 0, firstByte: 0x80 } // type 0 — out of order
        ]);
        assert.throws(
            () => new Packet(wire),
            /window 0 not greater than previous window 1.*RFC 4034 §4\.1\.2/
        );
    });

    it('decoder rejects two identical window numbers', () => {
        const wire = buildNsecWireWithWindows([
            { window: 0, firstByte: 0x80 },
            { window: 0, firstByte: 0x40 }
        ]);
        assert.throws(
            () => new Packet(wire),
            /window 0 not greater than previous window 0.*RFC 4034 §4\.1\.2/
        );
    });

    it('decoder accepts two windows in strictly ascending order', () => {
        const wire = buildNsecWireWithWindows([
            { window: 0, firstByte: 0x80 }, // type 0
            { window: 1, firstByte: 0x80 } // type 256 (URI)
        ]);
        const decoded = new Packet(wire);
        assert.strictEqual(decoded.answers[0].type, 'NSEC');
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has('URI'),
            'window 1 first bit should decode to URI (type 256)');
        assert.ok(data.types.has('UNKNOWN.0' as RTYPE),
            'window 0 first bit should decode to type 0 (UNKNOWN.0)');
    });
});

describe('TypeBitMap pseudo-type handling (RFC 4034 §4.1.2)', () => {
    // Derive (id, name) pairs from the production set so the test stays in
    // sync with DNS_PSEUDO_RTYPES automatically.
    const pseudoTypes: Array<[number, RTYPE]> = [...DNS_PSEUDO_RTYPES]
        .sort((a, b) => a - b)
        .map(id => [id, RType.idToName(id)]);

    // Hand-build a minimal NSEC response whose RDATA carries a 32-byte
    // window-0 bitmap. Caller specifies which type ids to set; type ids must
    // all lie in window 0 (i.e. < 256).
    const buildNsecWireWithTypeIds = (typeIds: number[]): Buffer => {
        const buf = Buffer.alloc(256);
        let p = 0;

        // Header: id=1, QR=1, ANCOUNT=1
        buf.writeUInt16BE(0x0001, p); p += 2;
        buf.writeUInt16BE(0x8000, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;

        // Answer name = root, type NSEC (47), class IN, ttl 0
        buf[p++] = 0;
        buf.writeUInt16BE(47, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt32BE(0, p); p += 4;

        const rdLenOff = p; p += 2;
        const rdataStart = p;

        // nextDomain = root
        buf[p++] = 0;

        // Compose a single window-0 bitmap whose length covers the highest
        // requested type id (so e.g. type 255 forces 32 bytes).
        const bitmap = new Array<number>(32).fill(0);
        let highestByte = -1;

        for (const id of typeIds) {
            if (id < 0 || id > 255) {
                throw new Error(`test helper: type ${id} not in window 0`);
            }
            const byteIndex = id >> 3;
            const bitIndex = id & 0x7;
            bitmap[byteIndex] |= 1 << (7 - bitIndex);
            if (byteIndex > highestByte) highestByte = byteIndex;
        }

        const bitmapLength = highestByte + 1;
        buf.writeUInt8(0, p); p += 1; // window 0
        buf.writeUInt8(bitmapLength, p); p += 1;
        for (let i = 0; i < bitmapLength; i++) {
            buf.writeUInt8(bitmap[i], p); p += 1;
        }

        buf.writeUInt16BE(p - rdataStart, rdLenOff);
        return buf.subarray(0, p);
    };

    it('decoder drops pseudo-type bits but keeps real types from the same bitmap', () => {
        // Wire claims A (1), OPT (41), and TSIG (250).
        const wire = buildNsecWireWithTypeIds([1, 41, 250]);
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has('A'),
            'real type A must survive the pseudo-type filter');
        assert.ok(!data.types.has('OPT'),
            'OPT bit (41) must be silently dropped per RFC 4034 §4.1.2');
        assert.ok(!data.types.has('TSIG'),
            'TSIG bit (250) must be silently dropped per RFC 4034 §4.1.2');
    });

    it('decoder accepts a wire bitmap whose only set bits are pseudo-types (empty types set)', () => {
        const wire = buildNsecWireWithTypeIds([41, 249, 250, 251, 252, 253, 254, 255]);
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.strictEqual(data.types.size, 0,
            'a bitmap of only pseudo-type bits must decode to an empty types set');
    });

    for (const [id, name] of pseudoTypes) {
        it(`decoder drops pseudo-type ${name} (${id}) from a mixed bitmap`, () => {
            const wire = buildNsecWireWithTypeIds([1, id]);
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { types: Set<RTYPE> };
            assert.ok(data.types.has('A'),
                `A must remain when paired with pseudo-type ${name}`);
            assert.ok(!data.types.has(name),
                `pseudo-type ${name} must be filtered per RFC 4034 §4.1.2`);
        });
    }

    const pseudoTypeRegex = /FORMERR.*pseudo-type.*RFC 4034 §4\.1\.2/;

    it('NSEC encode throws when types Set contains a pseudo-type', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC',
                name: 'example.com',
                ttl: 300,
                data: {
                    nextDomain: 'next.example.com',
                    types: new Set<RTYPE>(['A', 'OPT'])
                }
            }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => packet.buffer, pseudoTypeRegex);
    });

    it('NSEC3 encode throws when types Set contains a pseudo-type', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC3',
                name: 'example.com',
                ttl: 300,
                data: {
                    algorithm: 1,
                    flags: 0,
                    iterations: 0,
                    salt: Buffer.alloc(0),
                    nextDomain: Buffer.alloc(20),
                    types: new Set<RTYPE>(['A', 'TSIG'])
                }
            }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => packet.buffer, pseudoTypeRegex);
    });

    it('CSYNC encode throws when types Set contains a pseudo-type', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'CSYNC',
                name: 'example.com',
                ttl: 300,
                data: {
                    serial: 0,
                    flags: 0,
                    types: new Set<RTYPE>(['A', 'TSIG'])
                }
            }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => packet.buffer, pseudoTypeRegex);
    });

    it('NSEC encode of valid-only types still round-trips (regression guard)', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC',
                name: 'example.com',
                ttl: 300,
                data: {
                    nextDomain: 'next.example.com',
                    types: new Set<RTYPE>(['A', 'AAAA', 'NS'])
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has('A'));
        assert.ok(data.types.has('AAAA'));
        assert.ok(data.types.has('NS'));
    });

    // Parametrized encoder throw coverage symmetric with the decoder loop
    // at line 3853, expanded across all three RDATA types that route through
    // TypeBitMap.encodeRTypes (RFC 4034 §4.1.2 sender obligation).
    for (const [id, name] of pseudoTypes) {
        it(`NSEC encode throws on pseudo-type ${name} (${id})`, () => {
            const packet = new Packet({
                id: 1,
                type: 1,
                questions: [],
                answers: [{
                    type: 'NSEC',
                    name: 'example.com',
                    ttl: 300,
                    data: {
                        nextDomain: 'next.example.com',
                        types: new Set<RTYPE>(['A', name])
                    }
                }],
                authorities: [],
                additionals: []
            });
            assert.throws(() => packet.buffer, pseudoTypeRegex);
        });

        it(`NSEC3 encode throws on pseudo-type ${name} (${id})`, () => {
            const packet = new Packet({
                id: 1,
                type: 1,
                questions: [],
                answers: [{
                    type: 'NSEC3',
                    name: 'example.com',
                    ttl: 300,
                    data: {
                        algorithm: 1,
                        flags: 0,
                        iterations: 0,
                        salt: Buffer.alloc(0),
                        nextDomain: Buffer.alloc(20),
                        types: new Set<RTYPE>(['A', name])
                    }
                }],
                authorities: [],
                additionals: []
            });
            assert.throws(() => packet.buffer, pseudoTypeRegex);
        });

        it(`CSYNC encode throws on pseudo-type ${name} (${id})`, () => {
            const packet = new Packet({
                id: 1,
                type: 1,
                questions: [],
                answers: [{
                    type: 'CSYNC',
                    name: 'example.com',
                    ttl: 300,
                    data: {
                        serial: 0,
                        flags: 0,
                        types: new Set<RTYPE>(['A', name])
                    }
                }],
                authorities: [],
                additionals: []
            });
            assert.throws(() => packet.buffer, pseudoTypeRegex);
        });
    }

    it('NSEC3 encode of valid-only types still round-trips (regression guard)', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC3',
                name: 'example.com',
                ttl: 300,
                data: {
                    algorithm: 1,
                    flags: 0,
                    iterations: 0,
                    salt: Buffer.alloc(0),
                    nextDomain: Buffer.alloc(20),
                    types: new Set<RTYPE>(['A', 'AAAA', 'NS'])
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has('A'));
        assert.ok(data.types.has('AAAA'));
        assert.ok(data.types.has('NS'));
    });

    it('CSYNC encode of valid-only types still round-trips (regression guard)', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'CSYNC',
                name: 'example.com',
                ttl: 300,
                data: {
                    serial: 0,
                    flags: 0,
                    types: new Set<RTYPE>(['A', 'AAAA', 'NS'])
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has('A'));
        assert.ok(data.types.has('AAAA'));
        assert.ok(data.types.has('NS'));
    });

    it('NSEC encode of empty types Set round-trips to empty Set', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC',
                name: 'example.com',
                ttl: 300,
                data: {
                    nextDomain: 'next.example.com',
                    types: new Set<RTYPE>()
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.strictEqual(data.types.size, 0);
    });

    it('NSEC3 encode of empty types Set round-trips to empty Set', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC3',
                name: 'example.com',
                ttl: 300,
                data: {
                    algorithm: 1,
                    flags: 0,
                    iterations: 0,
                    salt: Buffer.alloc(0),
                    nextDomain: Buffer.alloc(20),
                    types: new Set<RTYPE>()
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.strictEqual(data.types.size, 0);
    });

    it('CSYNC encode of empty types Set round-trips to empty Set', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'CSYNC',
                name: 'example.com',
                ttl: 300,
                data: {
                    serial: 0,
                    flags: 0,
                    types: new Set<RTYPE>()
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.strictEqual(data.types.size, 0);
    });
});

describe('TypeBitMap direct encoder API (RFC 4034 §4.1.2)', () => {
    const pseudoTypeRegex = /FORMERR.*pseudo-type.*RFC 4034 §4\.1\.2/;
    const windowRangeRegex = /Type bitmap window number out of range/;

    it('TypeBitMap.encode throws when numeric-ID Set contains a pseudo-type (OPT=41)', () => {
        const writer = new Writer();
        assert.throws(
            () => TypeBitMap.encode(writer, new Set<number>([1, 41])),
            pseudoTypeRegex
        );
    });

    it('TypeBitMap.encode round-trips a numeric-ID Set of real types', () => {
        const writer = new Writer();
        TypeBitMap.encode(writer, new Set<number>([1, 28]));
        const decoded = TypeBitMap.decode(new Reader(writer.buffer));
        assert.ok(decoded.has(1));
        assert.ok(decoded.has(28));
        assert.strictEqual(decoded.size, 2);
    });

    it('TypeBitMap.encodeRTypes throws when RTYPE Set contains a pseudo-type (OPT)', () => {
        const writer = new Writer();
        assert.throws(
            () => TypeBitMap.encodeRTypes(writer, new Set<RTYPE>(['A', 'OPT'])),
            pseudoTypeRegex
        );
    });

    it('TypeBitMap.encodeRTypes round-trips an RTYPE Set of real types', () => {
        const writer = new Writer();
        TypeBitMap.encodeRTypes(writer, new Set<RTYPE>(['A', 'AAAA']));
        const decoded = TypeBitMap.decodeAsRTypes(new Reader(writer.buffer));
        assert.ok(decoded.has('A'));
        assert.ok(decoded.has('AAAA'));
        assert.strictEqual(decoded.size, 2);
    });

    for (const id of [...DNS_PSEUDO_RTYPES].sort((a, b) => a - b)) {
        it(`TypeBitMap.encode throws on numeric pseudo-type ID ${id}`, () => {
            const writer = new Writer();
            assert.throws(
                () => TypeBitMap.encode(writer, new Set<number>([1, id])),
                pseudoTypeRegex
            );
        });
    }

    it('TypeBitMap.encode throws when a type id forces window number >= 256', () => {
        const writer = new Writer();
        assert.throws(
            () => TypeBitMap.encode(writer, new Set<number>([65536])),
            windowRangeRegex
        );
    });
});

describe('TypeBitMap multi-window encode (RFC 4034 §4.1.2)', () => {
    it('encodes a Set spanning windows 0 and 1 via NSEC and round-trips', () => {
        const packet = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'NSEC',
                name: 'example.com',
                ttl: 300,
                data: {
                    nextDomain: 'next.example.com',
                    types: new Set<RTYPE>(['A', 'URI'])
                }
            }],
            authorities: [],
            additionals: []
        });
        const wire = packet.buffer;
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has('A'));
        assert.ok(data.types.has('URI'));
    });

    it('TypeBitMap.encodeRTypes emits sorted windows for {A, URI} (window 0 then window 1)', () => {
        const writer = new Writer();
        TypeBitMap.encodeRTypes(writer, new Set<RTYPE>(['A', 'URI']));
        const reader = new Reader(writer.buffer);
        const w0 = reader.uint8_t().toJSNumber();
        const len0 = reader.uint8_t().toJSNumber();
        reader.bytes(len0);
        const w1 = reader.uint8_t().toJSNumber();
        const len1 = reader.uint8_t().toJSNumber();
        reader.bytes(len1);
        assert.strictEqual(w0, 0, 'first window must be 0 (A=1)');
        assert.strictEqual(w1, 1, 'second window must be 1 (URI=256)');
        assert.strictEqual(reader.unreadBytes, 0, 'no trailing bytes after two windows');
    });

    it('TypeBitMap.encodeRTypes round-trips a high-window type (TA=32768, window 128)', () => {
        const writer = new Writer();
        TypeBitMap.encodeRTypes(writer, new Set<RTYPE>(['TA']));
        const decoded = TypeBitMap.decodeAsRTypes(new Reader(writer.buffer));
        assert.ok(decoded.has('TA'),
            'TA (id 32768, window 128) must survive encode/decode');
        assert.strictEqual(decoded.size, 1);
    });
});

describe('TypeBitMap decode boundaries (RFC 4034 §4.1.2)', () => {
    // Build a single-window NSEC RDATA wire with a caller-controlled `length`
    // byte and exactly `bitmapBytes.length` bitmap octets so length/bitmap
    // divergence is reachable (lets length=0 with zero data bytes and
    // length=33 with 33 data bytes both be constructed).
    const buildNsecWireWithRawWindow = (
        window: number,
        length: number,
        bitmapBytes: Buffer
    ): Buffer => {
        const buf = Buffer.alloc(256);
        let p = 0;

        // Header: id=1, QR=1, ANCOUNT=1
        buf.writeUInt16BE(0x0001, p); p += 2;
        buf.writeUInt16BE(0x8000, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;

        // Answer name = root, type NSEC (47), class IN, ttl 0
        buf[p++] = 0;
        buf.writeUInt16BE(47, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt32BE(0, p); p += 4;

        const rdLenOff = p; p += 2;
        const rdataStart = p;

        // nextDomain = root
        buf[p++] = 0;

        // Window header + bitmap bytes (length byte decoupled from data length)
        buf.writeUInt8(window, p); p += 1;
        buf.writeUInt8(length, p); p += 1;
        bitmapBytes.copy(buf, p);
        p += bitmapBytes.length;

        buf.writeUInt16BE(p - rdataStart, rdLenOff);
        return buf.subarray(0, p);
    };

    const lengthRangeRegex = /TypeBitMap window length:.*out of range \(must be 1-32\)/;

    it('decoder rejects bitmap length 0 (below DNS_MIN_TYPE_BITMAP_LENGTH=1)', () => {
        const wire = buildNsecWireWithRawWindow(0, 0, Buffer.alloc(0));
        assert.throws(() => new Packet(wire), lengthRangeRegex);
    });

    it('decoder accepts bitmap length 32 (DNS_MAX_TYPE_BITMAP_LENGTH)', () => {
        // Each byte = 0x80 sets bit position 7, i.e. type ids
        // 0, 8, 16, ..., 248. None of those collide with DNS_PSEUDO_RTYPES
        // (41, 249-255), so the decoder accepts and returns 32 types.
        const wire = buildNsecWireWithRawWindow(0, 32, Buffer.alloc(32, 0x80));
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.strictEqual(data.types.size, 32,
            'a 32-byte bitmap of 0x80 octets must decode to 32 types');
    });

    it('decoder rejects bitmap length 33 (above DNS_MAX_TYPE_BITMAP_LENGTH=32)', () => {
        const wire = buildNsecWireWithRawWindow(0, 33, Buffer.alloc(33, 0));
        assert.throws(() => new Packet(wire), lengthRangeRegex);
    });

    it('decoder accepts window number 255 (max legal uint8 window)', () => {
        const wire = buildNsecWireWithRawWindow(255, 1, Buffer.from([0x80]));
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { types: Set<RTYPE> };
        assert.ok(data.types.has(RType.idToName(65280)),
            'window 255 first bit must decode to type id 65280');
    });
});

describe('EUI48 / EUI64 encode rejects non-canonical hex parts (RFC 7043 §3.2 / §4.2)', () => {
    it('EUI48.encode rejects a non-hex part ("GG")', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44:GG'),
            /invalid hex octet "GG".*two hex digits/i
        );
    });

    it('EUI48.encode rejects a part that mixes hex and non-hex ("1G")', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44:1G'),
            /invalid hex octet "1G".*two hex digits/i
        );
    });

    it('EUI48.encode rejects a three-digit out-of-range part ("100")', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44:100'),
            /invalid hex octet "100".*two hex digits/i
        );
    });

    it('EUI48.encode rejects single-digit parts ("0:1:2:3:4:5")', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '0:1:2:3:4:5'),
            /invalid hex octet "0".*two hex digits/i
        );
    });

    it('EUI48.encode rejects a negative part ("-1")', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44:-1'),
            /invalid hex octet "-1".*two hex digits/i
        );
    });

    it('EUI48.encode rejects an empty part ("00:11:22:33:44:")', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI48.encode(writer, '00:11:22:33:44:'),
            /invalid hex octet "".*two hex digits/i
        );
    });

    it('EUI64.encode inherits strict hex validation', () => {
        const writer = new Writer();
        assert.throws(
            () => EUI64.encode(writer, '00:11:22:33:44:55:66:GG'),
            /invalid hex octet "GG".*two hex digits/i
        );
    });

    it('EUI48.encode accepts uppercase hex', () => {
        const writer = new Writer();
        assert.doesNotThrow(() => EUI48.encode(writer, 'AA:BB:CC:DD:EE:FF'));
        const reader = new Reader(writer.buffer);
        assert.strictEqual(
            (EUI48.decode(reader) as string).toLowerCase(),
            'aa:bb:cc:dd:ee:ff');
    });
});

describe('CAA value preserves opaque non-UTF-8 octets (RFC 8659 §4.2)', () => {
    it('decode populates value_raw with exact opaque bytes', () => {
        const opaque = Buffer.from([0xff, 0xfe, 0x80, 0x00, 0xc0]);
        const tag = Buffer.from('issue', 'utf8');

        const wire = new Writer();
        wire.uint16_t(1 + 1 + tag.length + opaque.length, true);
        wire.uint8_t(0); // flags
        wire.uint8_t(tag.length);
        wire.bytes(tag);
        wire.bytes(opaque);

        const decoded = CAA.decode(new Reader(wire.buffer));
        assert.ok(decoded.value_raw, 'decode must populate value_raw');
        assert.strictEqual(
            Buffer.compare(decoded.value_raw!, opaque), 0,
            'value_raw must equal the opaque value bytes verbatim');
    });

    it('round-trip via value_raw preserves non-UTF-8 octets bijectively', () => {
        const value_raw = Buffer.from([0xff, 0xfe, 0x80, 0x00, 0xc0]);
        const writer = new Writer();
        CAA.encode(writer, {
            flags: 0,
            tag: 'issue',
            value: '',
            value_raw,
            issuerCritical: false
        });

        const decoded = CAA.decode(new Reader(writer.buffer));
        assert.strictEqual(decoded.tag, 'issue');
        assert.ok(decoded.value_raw, 'round-trip must preserve value_raw');
        assert.strictEqual(
            Buffer.compare(decoded.value_raw!, value_raw), 0,
            'round-trip value_raw must equal the original opaque bytes');
    });

    it('encoder without value_raw still emits the same wire bytes for ASCII values', () => {
        const writer = new Writer();
        CAA.encode(writer, {
            flags: 0,
            tag: 'issue',
            value: 'letsencrypt.org',
            issuerCritical: false
        });

        const decoded = CAA.decode(new Reader(writer.buffer));
        assert.strictEqual(decoded.tag, 'issue');
        assert.strictEqual(decoded.value, 'letsencrypt.org');
    });

    it('encoder prefers value_raw over value when both are present', () => {
        const value_raw = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
        const writer = new Writer();
        CAA.encode(writer, {
            flags: 0,
            tag: 'issue',
            value: 'this-utf8-string-must-be-ignored',
            value_raw,
            issuerCritical: false
        });

        const decoded = CAA.decode(new Reader(writer.buffer));
        assert.strictEqual(
            Buffer.compare(decoded.value_raw!, value_raw), 0,
            'value_raw takes precedence; the UTF-8 value must NOT be encoded');
    });
});

describe('lookup rejects empty questions array', () => {
    it('lookup([]) rejects synchronously with a clear error', async () => {
        await assert.rejects(
            () => lookup([]),
            /lookup requires at least one question/i
        );
    });

    it('lookup([], { transport: "tcp" }) rejects before transport selection', async () => {
        await assert.rejects(
            () => lookup([], { transport: 'tcp', host: '1.1.1.1' }),
            /lookup requires at least one question/i
        );
    });
});

// SVCB decoder-side wire-length conformance (RFC 9460 §7.2 / §7.3 / §8).
// The encoder rejects malformed shapes before serialization, so to exercise
// the decoder strictness we construct the wire bytes by hand.
describe('SVCB decoder wire-length conformance (RFC 9460 §7.2 / §7.3 / §8)', () => {
    // SVCB target "svc.example.com" uncompressed (RFC 9460 §2.2).
    const TARGET = Buffer.from([
        0x03, 0x73, 0x76, 0x63,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00
    ]);
    const buildSvcbResponse = (svcParams: number[]): Buffer => {
        const rdataBody = Buffer.concat([
            Buffer.from([0x00, 0x01]), // priority = 1
            TARGET,
            Buffer.from(svcParams)
        ]);
        return buildAnswerWire(0x0040, rdataBody);
    };

    describe('key 3 port: §7.2 wire value MUST be exactly 2 octets', () => {
        it('decoder rejects parameterLength=0', () => {
            const buf = buildSvcbResponse([0x00, 0x03, 0x00, 0x00]);
            assert.throws(() => new Packet(buf), /SvcParamKey 3 \(port\).*RFC 9460 §7\.2/);
        });

        it('decoder rejects parameterLength=4 (too long)', () => {
            const buf = buildSvcbResponse(
                [0x00, 0x03, 0x00, 0x04, 0x01, 0xbb, 0x00, 0x00]);
            assert.throws(() => new Packet(buf), /SvcParamKey 3 \(port\).*RFC 9460 §7\.2/);
        });
    });

    describe('key 4 ipv4hint: §7.3 stride MUST be a non-zero multiple of 4', () => {
        it('decoder rejects parameterLength=0', () => {
            const buf = buildSvcbResponse([0x00, 0x04, 0x00, 0x00]);
            assert.throws(() => new Packet(buf), /SvcParamKey 4 \(ipv4hint\).*RFC 9460 §7\.3/);
        });

        it('decoder rejects parameterLength=5 (not a multiple of 4)', () => {
            const buf = buildSvcbResponse(
                [0x00, 0x04, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05]);
            assert.throws(() => new Packet(buf), /SvcParamKey 4 \(ipv4hint\).*RFC 9460 §7\.3/);
        });
    });

    describe('key 6 ipv6hint: §7.3 stride MUST be a non-zero multiple of 16', () => {
        it('decoder rejects parameterLength=0', () => {
            const buf = buildSvcbResponse([0x00, 0x06, 0x00, 0x00]);
            assert.throws(() => new Packet(buf), /SvcParamKey 6 \(ipv6hint\).*RFC 9460 §7\.3/);
        });

        it('decoder rejects parameterLength=17 (not a multiple of 16)', () => {
            const buf = buildSvcbResponse([
                0x00, 0x06, 0x00, 0x11,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11
            ]);
            assert.throws(() => new Packet(buf), /SvcParamKey 6 \(ipv6hint\).*RFC 9460 §7\.3/);
        });
    });

    describe('key 0 mandatory: §8 decoder-side stride / order / self-ref', () => {
        it('decoder rejects parameterLength=3 (stride must be a multiple of 2)', () => {
            const buf = buildSvcbResponse(
                [0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x02]);
            assert.throws(() => new Packet(buf), /SvcParamKey 0 \(mandatory\).*RFC 9460 §8/);
        });

        it('decoder rejects descending listed keys', () => {
            const buf = buildSvcbResponse(
                [0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x03]);
            assert.throws(() => new Packet(buf), /strictly increasing.*RFC 9460 §8/);
        });

        it('decoder rejects key 0 self-reference in listed keys', () => {
            const buf = buildSvcbResponse(
                [0x00, 0x00, 0x00, 0x02, 0x00, 0x00]);
            assert.throws(() => new Packet(buf), /MUST NOT include itself.*RFC 9460 §8/);
        });

        it('decoder rejects a mandatory list referencing an absent key (RFC 9460 §8)', () => {
            // mandatory=[3] but the RR carries no port (key 3) SvcParam.
            // RFC 9460 §8: "listed keys MUST also appear in the SvcParams."
            const buf = buildSvcbResponse([0x00, 0x00, 0x00, 0x02, 0x00, 0x03]);
            assert.throws(() => new Packet(buf),
                /lists key 3 which is not present.*RFC 9460 §8/);
        });
    });
});

describe('SVCB AliasMode (RFC 9460 §2.4.2)', () => {
    it('encoder rejects priority=0 with non-empty SvcParams', () => {
        const buildAliasWithParams = () => {
            const p = new Packet({
                id: 1,
                type: 1,
                questions: [{ type: 'SVCB', name: 'example.com' }],
                answers: [{
                    type: 'SVCB',
                    name: 'example.com',
                    ttl: 0,
                    data: { priority: 0, target: 'svc.example.com', parameters: { 1: ['h2'] } }
                }],
                authorities: [],
                additionals: []
            });
            return p.buffer;
        };
        assert.throws(buildAliasWithParams, /AliasMode.*MUST NOT carry SvcParams.*RFC 9460 §2\.4\.2/);
    });

    it('encoder accepts priority=0 with empty SvcParams (canonical AliasMode)', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 0,
                data: { priority: 0, target: 'svc.example.com', parameters: {} }
            }],
            authorities: [],
            additionals: []
        });
        assert.doesNotThrow(() => p.buffer);
    });
});

// DS / CDS share the same DS.decode/encode under RFC 7344 §3.1, so the
// per-algorithm digest-length check must fire for both record types.
describe('DS / CDS digest length per algorithm (RFC 3658 §2.4, RFC 4509 §2.2, RFC 6605 §2.2)', () => {
    const buildDsLikeResponse = (
        atype: number,
        digestType: number,
        digestLength: number
    ): Buffer => {
        const rdataBody = Buffer.concat([
            Buffer.from([0x30, 0x39]), // keyTag = 12345
            Buffer.from([0x08]), // algorithm = 8 (RSA/SHA-256)
            Buffer.from([digestType & 0xff]),
            Buffer.alloc(digestLength, 0xab)
        ]);
        return buildAnswerWire(atype, rdataBody);
    };

    for (const [name, atype] of [['DS', 43], ['CDS', 59]] as const) {
        it(`${name} decoder rejects SHA-1 digest of 19 octets (expected 20)`, () => {
            const buf = buildDsLikeResponse(atype, 1, 19);
            assert.throws(() => new Packet(buf), /digest length must be 20.*digestType=1.*RFC 3658 §2\.4/);
        });

        it(`${name} decoder rejects SHA-256 digest of 31 octets (expected 32)`, () => {
            const buf = buildDsLikeResponse(atype, 2, 31);
            assert.throws(() => new Packet(buf), /digest length must be 32.*digestType=2.*RFC 4509 §2\.2/);
        });

        it(`${name} decoder rejects SHA-384 digest of 47 octets (expected 48)`, () => {
            const buf = buildDsLikeResponse(atype, 4, 47);
            assert.throws(() => new Packet(buf), /digest length must be 48.*digestType=4.*RFC 6605 §2\.2/);
        });

        it(`${name} decoder accepts unknown digestType with arbitrary length (forward-compat)`, () => {
            const buf = buildDsLikeResponse(atype, 99, 7);
            assert.doesNotThrow(() => new Packet(buf));
        });
    }
});

// TLSA / SMIMEA share the wire-format value space per RFC 8162 §2.
describe('TLSA / SMIMEA bounds (RFC 6698 §2.1.{1,2,3}, RFC 8162 §2)', () => {
    const buildCertAssocResponse = (
        atype: number,
        usage: number,
        selector: number,
        matchingType: number
    ): Buffer => {
        const rdataBody = Buffer.from([
            usage & 0xff, selector & 0xff, matchingType & 0xff,
            0xde, 0xad, 0xbe, 0xef
        ]);
        return buildAnswerWire(atype, rdataBody);
    };

    for (const [name, atype, citation] of [
        ['TLSA', 52, 'RFC 6698'],
        ['SMIMEA', 53, 'RFC 8162']
    ] as const) {
        it(`${name} decoder rejects Certificate Usage = 4 (out of range)`, () => {
            const buf = buildCertAssocResponse(atype, 4, 0, 0);
            assert.throws(() => new Packet(buf),
                new RegExp(`${name} Certificate Usage.*${citation}`));
        });

        it(`${name} decoder rejects Selector = 2 (out of range)`, () => {
            const buf = buildCertAssocResponse(atype, 0, 2, 0);
            assert.throws(() => new Packet(buf),
                new RegExp(`${name} Selector.*${citation}`));
        });

        it(`${name} decoder rejects Matching Type = 3 (out of range)`, () => {
            const buf = buildCertAssocResponse(atype, 0, 0, 3);
            assert.throws(() => new Packet(buf),
                new RegExp(`${name} Matching Type.*${citation}`));
        });
    }
});

describe('SSHFP bounds (RFC 4255 §3.1.{1,2})', () => {
    const buildSshfpResponse = (algorithm: number, hash: number): Buffer => {
        const rdataBody = Buffer.from([
            algorithm & 0xff, hash & 0xff,
            0xde, 0xad, 0xbe, 0xef
        ]);
        return buildAnswerWire(0x002c, rdataBody);
    };

    it('decoder rejects algorithm = 0 (reserved)', () => {
        const buf = buildSshfpResponse(0, 1);
        assert.throws(() => new Packet(buf), /algorithm 0 is reserved.*RFC 4255 §3\.1\.1/);
    });

    it('decoder rejects fingerprint type = 0 (reserved)', () => {
        const buf = buildSshfpResponse(1, 0);
        assert.throws(() => new Packet(buf), /fingerprint type 0 is reserved.*RFC 4255 §3\.1\.2/);
    });

    it('decoder accepts unknown algorithm > 4 (forward-compat)', () => {
        const buf = buildSshfpResponse(7, 1);
        assert.doesNotThrow(() => new Packet(buf));
    });
});

describe('NAPTR flags MUST be alphanumeric (RFC 3403 §4.1)', () => {
    const buildNaptrPacket = (flags_raw: Buffer) => () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'NAPTR', name: 'example.com' }],
            answers: [{
                type: 'NAPTR',
                name: 'example.com',
                ttl: 0,
                data: {
                    order: 100,
                    preference: 10,
                    flags: '',
                    flags_raw,
                    service: 'SIP+D2U',
                    regexp: '',
                    replacement: 'sip.example.com'
                }
            }],
            authorities: [],
            additionals: []
        });
        return p.buffer;
    };

    it('encoder rejects an exclamation-mark flag byte (0x21)', () => {
        assert.throws(buildNaptrPacket(Buffer.from([0x21])),
            /NAPTR flags.*\[A-Za-z0-9\].*RFC 3403 §4\.1/);
    });

    it('encoder rejects a high-bit flag byte (0x80)', () => {
        assert.throws(buildNaptrPacket(Buffer.from([0x80])),
            /NAPTR flags.*\[A-Za-z0-9\].*RFC 3403 §4\.1/);
    });

    it('encoder accepts mixed-case alphanumeric flags ("U" / "s" / "P" / "0")', () => {
        for (const f of ['U', 's', 'P', '0']) {
            assert.doesNotThrow(buildNaptrPacket(Buffer.from(f, 'utf8')));
        }
    });
});

describe('Wire-name total length (RFC 1035 §2.3.4)', () => {
    it('encoder rejects a composed name exceeding 255 octets', () => {
        // Four 63-octet labels + "example.com" → 64*4 + 12 + 1 (null) = 269 > 255.
        // The first label that crosses 255 octets in writeLabel triggers the throw.
        const longLabel = 'a'.repeat(63);
        const longName = `${longLabel}.${longLabel}.${longLabel}.${longLabel}.example.com`;
        assert.throws(
            () => buildResponsePacket('A', longName, '1.2.3.4'),
            /name.*255|too long/i
        );
    });

    it('decoder rejects compression-pointer expansion that exceeds 255 octets', () => {
        // qname expanded wire form = 64+64+64+61+1 = 254 octets.
        // aname = <10-octet label> + pointer to qname.
        // Expanded total = 11 + 254 = 265 octets, which is > 255.
        const labelA = 'a'.repeat(63);
        const labelB = 'b'.repeat(63);
        const labelC = 'c'.repeat(63);
        const labelD = 'd'.repeat(60);
        const qname = `${labelA}.${labelB}.${labelC}.${labelD}`;

        // Hand-craft a packet that has a valid qname and an aname that prefixes
        // a small label then jumps via compression pointer to qname's start.
        // The expanded total exceeds 255 once the prefix is added.
        const head = Buffer.alloc(12);
        head.writeUInt16BE(1, 0); // id
        head.writeUInt16BE(0x8000, 2); // QR=1
        head.writeUInt16BE(1, 4); // qdcount
        head.writeUInt16BE(1, 6); // ancount

        // qname: <63 a><63 b><63 c><60 d><null>
        const qnameBuf = Buffer.alloc(64 * 3 + 61 + 1);
        let p = 0;
        for (const lbl of [labelA, labelB, labelC]) {
            qnameBuf[p++] = 63;
            qnameBuf.write(lbl, p, 'utf8');
            p += 63;
        }
        qnameBuf[p++] = 60;
        qnameBuf.write(labelD, p, 'utf8');
        p += 60;
        qnameBuf[p] = 0;
        const qnameOffset = head.length;

        const qtail = Buffer.alloc(4);
        qtail.writeUInt16BE(1, 0); // qtype A
        qtail.writeUInt16BE(1, 2); // qclass IN

        // aname: <10-octet label> + pointer to qname (qname expanded is 254
        // octets, so total = 11 + 254 = 265 > 255).
        const aname = Buffer.alloc(13);
        aname[0] = 10;
        aname.write('eeeeeeeeee', 1, 'utf8');
        aname[11] = 0xc0;
        aname[12] = qnameOffset & 0xff;

        const atail = Buffer.alloc(10);
        atail.writeUInt16BE(1, 0); // atype A
        atail.writeUInt16BE(1, 2); // aclass IN
        atail.writeUInt32BE(0, 4); // ttl
        atail.writeUInt16BE(4, 8); // rdlength
        const rdata = Buffer.from([1, 2, 3, 4]);

        const wire = Buffer.concat([head, qnameBuf, qtail, aname, atail, rdata]);
        assert.throws(() => new Packet(wire), /name.*too long|exceed/i);
    });
});

describe('HINFO oversize CPU/OS strings (RFC 1035 §3.3)', () => {
    const buildHinfoPacket = (cpu_raw: Buffer, os_raw: Buffer) => () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'HINFO', name: 'example.com' }],
            answers: [{
                type: 'HINFO',
                name: 'example.com',
                ttl: 0,
                data: { cpu: '', cpu_raw, os: '', os_raw }
            }],
            authorities: [],
            additionals: []
        });
        return p.buffer;
    };

    it('encoder rejects a 256-byte cpu_raw character-string', () => {
        assert.throws(buildHinfoPacket(Buffer.alloc(256, 0x41), Buffer.from('Linux', 'utf8')),
            /string.*255|too long/i);
    });

    it('encoder rejects a 256-byte os_raw character-string', () => {
        assert.throws(buildHinfoPacket(Buffer.from('x86_64', 'utf8'), Buffer.alloc(256, 0x41)),
            /string.*255|too long/i);
    });

    it('encoder accepts the 255-octet boundary on both fields', () => {
        assert.doesNotThrow(buildHinfoPacket(Buffer.alloc(255, 0x41), Buffer.alloc(255, 0x42)));
    });
});

describe('generateTransactionId distribution (RFC 5452 §9.2)', () => {
    // Chi-square goodness-of-fit on 100,000 samples binned into 64 buckets of
    // width 1024 (64 * 1024 = 65536). Under the null hypothesis (uniform
    // 16-bit RNG) the test statistic is χ² distributed with df = 63.
    // Critical value at α = 0.001 is ≈ 103.44, so a correct CSPRNG fails the
    // test with probability < 0.1 % per run. crypto.randomInt is the Node
    // CSPRNG so the practical flake rate is far below that bound.
    it('passes a chi-square goodness-of-fit at α = 0.001 (df = 63)', () => {
        const SAMPLES = 100_000;
        const BUCKETS = 64;
        const BUCKET_WIDTH = 65536 / BUCKETS;
        const EXPECTED = SAMPLES / BUCKETS;
        const CRITICAL = 103.44; // χ²(63) at α = 0.001

        const counts = new Array<number>(BUCKETS).fill(0);
        for (let i = 0; i < SAMPLES; i++) {
            const id = generateTransactionId();
            const bucket = Math.floor(id / BUCKET_WIDTH);
            counts[bucket]++;
        }

        let chiSquare = 0;
        for (let i = 0; i < BUCKETS; i++) {
            const diff = counts[i] - EXPECTED;
            chiSquare += (diff * diff) / EXPECTED;
        }

        assert.ok(chiSquare < CRITICAL,
            `chi-square = ${chiSquare.toFixed(2)} exceeds critical ${CRITICAL} ` +
            `(df = ${BUCKETS - 1}, α = 0.001); RNG distribution is not uniform`);
    });
});

describe('MX cross-RR compression interplay (RFC 1035 §3.3.9)', () => {
    it('round-trips MX-then-NS with non-overlapping owner names', () => {
        // The MX exchange field is an RFC 1035 §3.3.9 domain name in RDATA;
        // RFC 1035 permits compression for these (MX predates RFC 3597). NS
        // RDATA also allows it. With non-overlapping owner names, the second
        // RR's compression index must not corrupt the first RR's exchange.
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'MX', name: 'example.com' }],
            answers: [
                {
                    type: 'MX',
                    name: 'example.com',
                    ttl: 300,
                    data: { preference: 10, exchange: 'mx.mailhost.example.org' }
                },
                {
                    type: 'NS',
                    name: 'unrelated.example.net',
                    ttl: 300,
                    data: 'ns1.dns.example.net'
                }
            ],
            authorities: [],
            additionals: []
        });

        const decoded = new Packet(response.buffer);
        assert.strictEqual(decoded.answers.length, 2);

        const mx = decoded.answers[0];
        assert.strictEqual(mx.type, 'MX');
        assert.strictEqual(mx.name, 'example.com');
        assert.deepStrictEqual(
            mx.data,
            { preference: 10, exchange: 'mx.mailhost.example.org' });

        const ns = decoded.answers[1];
        assert.strictEqual(ns.type, 'NS');
        assert.strictEqual(ns.name, 'unrelated.example.net');
        assert.strictEqual(ns.data, 'ns1.dns.example.net');
    });
});

describe('Packet section counts cap encode symmetrically with decode', () => {
    // Decoder rejects sections with > DNS_MAX_SECTION_COUNT (100) records.
    // The encoder enforces the same cap so the library cannot emit wire
    // bytes it would itself reject.
    const buildAnswers = (count: number) =>
        Array.from({ length: count }, (_, i) => ({
            type: 'A' as const,
            name: 'example.com',
            ttl: 300,
            data: `10.0.0.${i % 256}`
        }));

    it('encoder rejects > 100 answers', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: buildAnswers(200),
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /Answer count exceeds limit/i);
    });

    it('encoder rejects > 100 authorities', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [],
            authorities: buildAnswers(101),
            additionals: []
        });
        assert.throws(() => p.buffer, /Authority count exceeds limit/i);
    });

    it('encoder rejects > 100 additionals', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: buildAnswers(101)
        });
        assert.throws(() => p.buffer, /Additional count exceeds limit/i);
    });

    it('encoder rejects > 100 questions', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: Array.from({ length: 200 }, () =>
                ({ type: 'A' as const, name: 'example.com' })),
            answers: [],
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /Question count exceeds limit/i);
    });

    it('encoder accepts the 100-record boundary on each section', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: buildAnswers(100),
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(p.buffer);
        assert.strictEqual(decoded.answers.length, 100);
    });
});

describe('Name encoder rejects empty internal labels (RFC 1035 §3.1)', () => {
    // RFC 1035 §3.1 reserves the zero-length label for the root terminator.
    // A zero-length label in the middle of a name would terminate the wire
    // name prematurely on decode, silently dropping any trailing labels.
    // Both compression-aware and uncompressed encoder paths must reject.

    it('Packet encoder rejects an answer name containing a double dot', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{ type: 'A', name: 'a..b.example.com', ttl: 300, data: '1.2.3.4' }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /zero-length labels are reserved/i);
    });

    it('SRV encoder rejects a target containing a double dot (encode_uncompressed path)', () => {
        // SRV target uses Name.encode_uncompressed per RFC 2782 + RFC 3597 §4.
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'SRV',
                name: 'example.com',
                ttl: 300,
                data: { priority: 10, weight: 20, port: 5060, target: 'sip..example.com' }
            }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /zero-length labels are reserved/i);
    });

    it('CNAME encoder rejects a target containing a double dot (compress path)', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{ type: 'CNAME', name: 'a.example.com', ttl: 300, data: 'b..example.com' }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /zero-length labels are reserved/i);
    });

    it('encoder still accepts a trailing dot (root marker) on a normal name', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{ type: 'A', name: 'example.com.', ttl: 300, data: '1.2.3.4' }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(p.buffer);
        assert.strictEqual(decoded.answers[0].name, 'example.com');
    });
});

describe('Name encoder rejects empty mailbox local-part (RFC 1035 §3.1 / §8)', () => {
    // Both encoder paths that interpret a mailbox per RFC 1035 §8 must reject
    // an empty local-part. Name.compress (used by SOA rname) already enforces
    // this; Name.encode_uncompressed (used by RP mbox) is the matching path.

    it('SOA encoder rejects an empty mailbox local-part in rname', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'SOA',
                name: 'example.com',
                ttl: 300,
                data: {
                    mname: 'ns1.example.com',
                    rname: '@example.com',
                    serial: 1,
                    refresh: 1,
                    retry: 1,
                    expire: 1,
                    minimum: 1
                }
            }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /mailbox local-part MUST contain at least one octet/i);
    });

    it('RP encoder rejects an empty mailbox local-part in mbox', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'RP',
                name: 'example.com',
                ttl: 300,
                data: { mbox: '@example.com', txt: 'info.example.com' }
            }],
            authorities: [],
            additionals: []
        });
        assert.throws(() => p.buffer, /mailbox local-part MUST contain at least one octet/i);
    });

    it('RP encoder still accepts a normal mailbox local-part', () => {
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'RP',
                name: 'example.com',
                ttl: 300,
                data: { mbox: 'admin@example.com', txt: 'info.example.com' }
            }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(p.buffer);
        const data = decoded.answers[0].data as { mbox: string; txt: string };
        assert.strictEqual(data.mbox, 'admin@example.com');
        assert.strictEqual(data.txt, 'info.example.com');
    });

    it('RP encoder accepts a mailbox without an @ (already-domain-shaped form)', () => {
        // RFC 1035 §8: an RP mbox passed without '@' is treated as an
        // already-domain-shaped form on encode and is decoded back through
        // the mailbox-aware Name.decode (which always rejoins the first
        // label with '@'). Verify the encode succeeds; the decoded mbox
        // surface form follows the mailbox-rejoin contract.
        const p = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'RP',
                name: 'example.com',
                ttl: 300,
                data: { mbox: 'admin.example.com', txt: 'info.example.com' }
            }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(p.buffer);
        const data = decoded.answers[0].data as { mbox: string; txt: string };
        assert.strictEqual(data.mbox, 'admin@example.com');
        assert.strictEqual(data.txt, 'info.example.com');
    });
});

describe('HTTPS shares the SVCB §8 mandatory-presence rule (RFC 9460 §8)', () => {
    // HTTPS (type 65) delegates wholly to the SVCB codec, so the RFC 9460 §8
    // self-consistency rule ("listed keys MUST also appear in the SvcParams")
    // must fire for HTTPS as well as SVCB.
    const buildHttps = (parameters: Record<number, unknown[]>) => () => new Packet({
        id: 1,
        type: 1,
        questions: [{ type: 'HTTPS', name: 'example.com' }],
        answers: [{
            type: 'HTTPS',
            name: 'example.com',
            ttl: 0,
            data: { priority: 1, target: 'svc.example.com', parameters }
        }],
        authorities: [],
        additionals: []
    }).buffer;

    it('rejects an HTTPS mandatory list referencing an absent key (RFC 9460 §8)', () => {
        assert.throws(buildHttps({ 0: [1] }),
            /lists key 1 which is not present.*RFC 9460 §8/);
    });

    it('round-trips an HTTPS record whose mandatory key is present', () => {
        const wire = buildHttps({ 0: [1], 1: ['h2'] })();
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
        assert.deepStrictEqual(data.parameters[0], [1]);
        assert.deepStrictEqual(data.parameters[1], ['h2']);
    });
});

describe('Name decoder compression-pointer safety (RFC 1035 §4.1.4)', () => {
    // The name decoder defends against the classic DNS compression-pointer
    // hazards with three independent guards: a visited-offset Set (cyclic
    // detection), DNS_MAX_POINTER_DEPTH=16 (depth bound), and backward-only +
    // in-bounds validatePointerOffset. These tests lock that contract.

    it('rejects a cyclic compression pointer (revisited offset)', () => {
        // [len=1 'a'][pointer -> offset 0]. Decoding 'a' then following the
        // pointer back to offset 0 re-enters an already-visited offset.
        const buf = Buffer.from([0x01, 0x61, 0xC0, 0x00]);
        assert.throws(() => Name.decode(new Reader(buf)),
            /cyclic compression pointer/i);
    });

    it('rejects a pointer chain deeper than DNS_MAX_POINTER_DEPTH (16)', () => {
        // 0x00 terminator at offset 0, then a chain of 18 backward pointers:
        // pointer_k at offset (2k-1) points to offset (2k-3); pointer_1 -> 0.
        // All offsets are distinct, so the depth guard (not the cyclic guard)
        // fires when the chain is followed from the top pointer down.
        const SIZE = 18;
        const buf = Buffer.alloc(1 + SIZE * 2);
        buf[0] = 0x00;
        for (let k = 1; k <= SIZE; k++) {
            const off = 2 * k - 1;
            const target = k === 1 ? 0 : 2 * k - 3;
            buf[off] = 0xC0 | ((target >> 8) & 0x3F);
            buf[off + 1] = target & 0xFF;
        }
        const reader = new Reader(buf);
        reader.reset(2 * SIZE - 1); // enter at the top (deepest) pointer
        assert.throws(() => Name.decode(reader),
            /compression depth exceeded|max 16/i);
    });

    it('handles a pointer into the 12-byte header without crashing or looping', () => {
        // Characterizes the audit's I-2 observation: the decoder permits a
        // backward pointer that targets the header (more lenient than RFC 1035
        // §4.1.4 intent) but it stays bounded. The question name is a pointer
        // to offset 6 (ANCOUNT high byte = 0x00 here), which decodes as the
        // root (empty) name rather than crashing or looping.
        const buf = Buffer.from([
            0x00, 0x01, // id
            0x00, 0x00, // flags
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0 (offset 6 = 0x00)
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            0xC0, 0x06, // qname: pointer -> offset 6
            0x00, 0x01, // qtype = A
            0x00, 0x01 // qclass = IN
        ]);
        let packet: Packet | undefined;
        assert.doesNotThrow(() => { packet = new Packet(buf); });
        assert.strictEqual(packet!.questions.length, 1);
        assert.strictEqual(packet!.questions[0].name, '');
    });
});
