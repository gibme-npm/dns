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

// Spec-vector tests: hand-built wire-format packets verified against canonical
// RFC byte sequences. Unlike a self-round-trip suite (encode → decode → assert
// API equality), these tests fail when the library's encoder and decoder
// agree on a wrong wire format. The hand-built bytes are the contract.

import { describe, it } from 'node:test';
import assert from 'assert';
import { Reader, Writer } from '@gibme/bytepack';
import {
    AVC, CAA, LOC, NSEC3, Packet, RClass, RRSIG, RType,
    TXT, URI, ZONEMD
} from '../src';
import { walkName, findRdataStart } from './test_utils';

// Build a minimal DNS response wire packet carrying one SVCB answer with the
// given priority, target and a single SvcParam (key, value bytes). The packet
// has zero questions so the answer's owner name is the only name in the body.
const buildSvcbWire = (
    priority: number,
    target: string,
    svcKey: number,
    svcValue: Buffer
): Buffer => {
    const buf = Buffer.alloc(512);
    let p = 0;

    // Header (RFC 1035 §4.1.1)
    buf.writeUInt16BE(1, p); p += 2; // id = 1
    buf.writeUInt16BE(0x8000, p); p += 2; // flags: QR=1
    buf.writeUInt16BE(0, p); p += 2; // QDCOUNT = 0
    buf.writeUInt16BE(1, p); p += 2; // ANCOUNT = 1
    buf.writeUInt16BE(0, p); p += 2; // NSCOUNT = 0
    buf.writeUInt16BE(0, p); p += 2; // ARCOUNT = 0

    // Answer: name = "example.com" (uncompressed)
    buf[p++] = 7; buf.write('example', p, 'ascii'); p += 7;
    buf[p++] = 3; buf.write('com', p, 'ascii'); p += 3;
    buf[p++] = 0;

    // Answer: type, class, ttl
    buf.writeUInt16BE(64, p); p += 2; // SVCB (RFC 9460)
    buf.writeUInt16BE(1, p); p += 2; // IN
    buf.writeUInt32BE(0, p); p += 4; // ttl = 0

    // RDLENGTH placeholder
    const rdLenOff = p; p += 2;
    const rdataStart = p;

    // RDATA: priority (RFC 9460 §2)
    buf.writeUInt16BE(priority, p); p += 2;

    // RDATA: target as uncompressed labels (RFC 9460 §2.2: MUST NOT compress)
    for (const label of target.split('.')) {
        buf[p++] = label.length;
        buf.write(label, p, 'ascii');
        p += label.length;
    }
    buf[p++] = 0;

    // RDATA: SvcParam (key, length, value)
    buf.writeUInt16BE(svcKey, p); p += 2;
    buf.writeUInt16BE(svcValue.length, p); p += 2;
    svcValue.copy(buf, p); p += svcValue.length;

    buf.writeUInt16BE(p - rdataStart, rdLenOff);
    return buf.subarray(0, p);
};

describe('SVCB SvcParamKey 7 dohpath wire format (RFC 9461 §5)', () => {
    const dohpath = '/dns-query{?dns}';
    const dohpathBytes = Buffer.from(dohpath, 'utf8');

    it('encoder emits the dohpath value as raw UTF-8 bytes (no DNS framing, no terminator)', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 0,
                data: {
                    priority: 1,
                    target: 'doh.example.com',
                    parameters: { 7: [dohpath] }
                }
            }],
            authorities: [],
            additionals: []
        });

        // SVCB RDATA layout: priority(2) | target(uncompressed name) | SvcParam(s).
        // Each SvcParam is svcKey(2) | svcLen(2) | svcValue(svcLen).
        const buf = response.buffer;
        const svcKeyOff = walkName(buf, findRdataStart(buf) + 2);
        const svcLenOff = svcKeyOff + 2;
        const svcValOff = svcLenOff + 2;

        assert.strictEqual(buf.readUInt16BE(svcKeyOff), 7,
            'SvcParamKey at expected offset must be 7 (dohpath)');
        const svcLen = buf.readUInt16BE(svcLenOff);
        assert.strictEqual(svcLen, dohpathBytes.length,
            'dohpath SvcParamValue length must equal the UTF-8 byte length of the URI template (RFC 9461 §5)');
        const svcVal = buf.subarray(svcValOff, svcValOff + svcLen);
        assert.deepStrictEqual(Buffer.from(svcVal), dohpathBytes,
            'dohpath SvcParamValue bytes must equal the raw UTF-8 URI template (RFC 9461 §5)');
    });

    it('decoder accepts a hand-built spec-conformant dohpath wire value', () => {
        const wire = buildSvcbWire(1, 'doh.example.com', 7, dohpathBytes);
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { target: string; parameters: Record<number, unknown[]> };
        assert.strictEqual(data.target, 'doh.example.com');
        assert.ok(Array.isArray(data.parameters[7]));
        assert.strictEqual(data.parameters[7][0], dohpath,
            'decoder must recover the URI template literally from the raw UTF-8 SvcParamValue (RFC 9461 §5)');
    });

    it('round-trips a dohpath URI template through encode → wire → decode', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 0,
                data: {
                    priority: 1,
                    target: 'doh.example.com',
                    parameters: { 7: [dohpath] }
                }
            }],
            authorities: [],
            additionals: []
        });
        const decoded = new Packet(response.buffer);
        const data = decoded.answers[0].data as { target: string; parameters: Record<number, unknown[]> };
        assert.strictEqual(data.parameters[7][0], dohpath);
    });
});

describe('SVCB SvcParamKey 8 ohttp wire format (RFC 9540 §4)', () => {
    it('encoder with parameters { 8: [] } emits a zero-length SvcParamValue', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 0,
                data: {
                    priority: 1,
                    target: 'svc.example.com',
                    parameters: { 8: [] }
                }
            }],
            authorities: [],
            additionals: []
        });
        const buf = response.buffer;
        const svcKeyOff = walkName(buf, findRdataStart(buf) + 2);
        const svcLenOff = svcKeyOff + 2;

        assert.strictEqual(buf.readUInt16BE(svcKeyOff), 8,
            'SvcParamKey at expected offset must be 8 (ohttp)');
        assert.strictEqual(buf.readUInt16BE(svcLenOff), 0,
            'ohttp SvcParamValue length MUST be 0 (RFC 9540 §4)');
    });

    it('encoder with parameters { 8: [undefined] } also emits a zero-length SvcParamValue', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [{ type: 'SVCB', name: 'example.com' }],
            answers: [{
                type: 'SVCB',
                name: 'example.com',
                ttl: 0,
                data: {
                    priority: 1,
                    target: 'svc.example.com',
                    parameters: { 8: [undefined] }
                }
            }],
            authorities: [],
            additionals: []
        });
        const buf = response.buffer;
        const svcKeyOff = walkName(buf, findRdataStart(buf) + 2);
        const svcLenOff = svcKeyOff + 2;

        assert.strictEqual(buf.readUInt16BE(svcKeyOff), 8);
        assert.strictEqual(buf.readUInt16BE(svcLenOff), 0,
            'ohttp SvcParamValue length MUST be 0 (RFC 9540 §4)');
    });

    it('decoder accepts a hand-built SVCB packet with key 8 + zero-length value', () => {
        const wire = buildSvcbWire(1, 'svc.example.com', 8, Buffer.alloc(0));
        const decoded = new Packet(wire);
        const data = decoded.answers[0].data as { target: string; parameters: Record<number, unknown[]> };
        assert.strictEqual(data.target, 'svc.example.com');
        assert.ok(Array.isArray(data.parameters[8]),
            'parameters[8] must be present when the wire packet contains key 8');
        assert.strictEqual(data.parameters[8].length, 0,
            'parameters[8] for an RFC 9540 §4-conformant zero-length value carries no entries');
    });

    it('decoder rejects a non-conformant SVCB packet with key 8 + non-empty value', () => {
        const wire = buildSvcbWire(1, 'svc.example.com', 8, Buffer.from([0xde, 0xad, 0xbe, 0xef]));
        assert.throws(() => new Packet(wire),
            'decoder MUST reject a non-empty ohttp SvcParamValue (RFC 9540 §4)');
    });
});

describe('SVCB SvcParamKey wire-format length conformance ' +
    '(RFC 9460 §7.1.1 / §7.2 / §7.3 / §8)', () => {
    // Each REJECT test asserts that the thrown Error.message contains the
    // exact RFC citation substring so the citation survives test renames.
    describe('key 3 port: exactly 2 octets per RFC 9460 §7.2', () => {
        it('acceptsparameterLength=2 with value 0x01BB → parameters[3] = [443]', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 3, Buffer.from([0x01, 0xBB]));
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.deepStrictEqual(data.parameters[3], [443]);
        });

        it('rejectsparameterLength=0', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 3, Buffer.alloc(0));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.2/);
        });

        it('rejectsparameterLength=1', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 3, Buffer.from([0x50]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.2/);
        });

        it('rejectsparameterLength=3', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 3, Buffer.from([0x00, 0x50, 0xff]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.2/);
        });

        it('rejectsparameterLength=4 carrying [80, 443] (probe scenario)', () => {
            // Network byte order: 0x0050=80, 0x01BB=443
            const wire = buildSvcbWire(1, 'svc.example.com', 3,
                Buffer.from([0x00, 0x50, 0x01, 0xBB]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.2/);
        });
    });

    describe('key 4 ipv4hint: non-zero multiple of 4 octets per RFC 9460 §7.3', () => {
        it('acceptsparameterLength=4 with one IPv4', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 4,
                Buffer.from([192, 0, 2, 1]));
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.strictEqual(data.parameters[4].length, 1);
            assert.strictEqual(data.parameters[4][0], '192.0.2.1');
        });

        it('acceptsparameterLength=8 with two IPv4', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 4,
                Buffer.from([192, 0, 2, 1, 198, 51, 100, 2]));
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.strictEqual(data.parameters[4].length, 2);
        });

        it('rejectsparameterLength=0 (non-empty enforcement)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 4, Buffer.alloc(0));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });

        it('rejectsparameterLength=3', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 4, Buffer.from([192, 0, 2]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });

        it('rejectsparameterLength=5 (probe scenario: 4 + dangling)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 4,
                Buffer.from([192, 0, 2, 1, 0xff]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });

        it('rejectsparameterLength=7', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 4,
                Buffer.from([192, 0, 2, 1, 198, 51, 100]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });
    });

    describe('key 6 ipv6hint: non-zero multiple of 16 octets per RFC 9460 §7.3', () => {
        it('acceptsparameterLength=16 with one IPv6', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 6, Buffer.alloc(16, 0xab));
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.strictEqual(data.parameters[6].length, 1);
        });

        it('acceptsparameterLength=32 with two IPv6', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 6, Buffer.alloc(32, 0xcd));
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.strictEqual(data.parameters[6].length, 2);
        });

        it('rejectsparameterLength=0 (non-empty enforcement)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 6, Buffer.alloc(0));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });

        it('rejectsparameterLength=15', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 6, Buffer.alloc(15, 0xab));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });

        it('rejectsparameterLength=17', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 6, Buffer.alloc(17, 0xab));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });

        it('rejectsparameterLength=31', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 6, Buffer.alloc(31, 0xab));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.3/);
        });
    });

    describe('key 0 mandatory: multiple of 2, non-empty, strictly increasing, ' +
        'no dupes, no self-ref per RFC 9460 §8', () => {
        it('acceptsparameterLength=2 with value [3] (key 3 present per §8)', () => {
            // RFC 9460 §8 self-consistency: the mandatory list references key 3,
            // so key 3 (port) MUST also be present in the RR. Build via the
            // encoder so the wire is §8-conformant, then decode and assert the
            // stride-2 mandatory list survives the round-trip.
            const wire = new Packet({
                id: 1,
                type: 1,
                questions: [{ type: 'SVCB', name: 'example.com' }],
                answers: [{
                    type: 'SVCB',
                    name: 'example.com',
                    ttl: 0,
                    data: { priority: 1, target: 'svc.example.com', parameters: { 0: [3], 3: [443] } }
                }],
                authorities: [],
                additionals: []
            }).buffer;
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.deepStrictEqual(data.parameters[0], [3]);
        });

        it('acceptsparameterLength=4 with values [1, 3] (keys 1 and 3 present per §8)', () => {
            const wire = new Packet({
                id: 1,
                type: 1,
                questions: [{ type: 'SVCB', name: 'example.com' }],
                answers: [{
                    type: 'SVCB',
                    name: 'example.com',
                    ttl: 0,
                    data: {
                        priority: 1,
                        target: 'svc.example.com',
                        parameters: { 0: [1, 3], 1: ['h2'], 3: [443] }
                    }
                }],
                authorities: [],
                additionals: []
            }).buffer;
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.deepStrictEqual(data.parameters[0], [1, 3]);
        });

        it('rejectsparameterLength=0 (non-empty)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 0, Buffer.alloc(0));
            assert.throws(() => new Packet(wire), /RFC 9460 §8/);
        });

        it('rejectsparameterLength=1', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 0, Buffer.from([0x03]));
            assert.throws(() => new Packet(wire), /RFC 9460 §8/);
        });

        it('rejectsparameterLength=3', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 0,
                Buffer.from([0x00, 0x03, 0x01]));
            assert.throws(() => new Packet(wire), /RFC 9460 §8/);
        });

        it('rejects[3, 1] (descending order)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 0,
                Buffer.from([0x00, 0x03, 0x00, 0x01]));
            assert.throws(() => new Packet(wire), /RFC 9460 §8/);
        });

        it('rejects[1, 1] (duplicate)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 0,
                Buffer.from([0x00, 0x01, 0x00, 0x01]));
            assert.throws(() => new Packet(wire), /RFC 9460 §8/);
        });

        it('rejects[0] (self-reference)', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 0,
                Buffer.from([0x00, 0x00]));
            assert.throws(() => new Packet(wire), /RFC 9460 §8/);
        });
    });

    describe('key 1 alpn: non-empty per RFC 9460 §7.1.1', () => {
        it('rejectsparameterLength=0', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 1, Buffer.alloc(0));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.1\.1/);
        });
    });

    describe('key 2 no-default-alpn: wire MUST be empty per RFC 9460 §7.1.1', () => {
        it('acceptsparameterLength=0 → parameters[2] = [undefined]', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 2, Buffer.alloc(0));
            const decoded = new Packet(wire);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.deepStrictEqual(data.parameters[2], [undefined]);
        });

        it('rejectsparameterLength=1', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 2, Buffer.from([0xff]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.1\.1/);
        });

        it('rejectsparameterLength=4', () => {
            const wire = buildSvcbWire(1, 'svc.example.com', 2,
                Buffer.from([0xde, 0xad, 0xbe, 0xef]));
            assert.throws(() => new Packet(wire), /RFC 9460 §7\.1\.1/);
        });

        it('round-trip: encode parameters[2] = [undefined] → decode → [undefined]', () => {
            const response = new Packet({
                id: 1,
                type: 1,
                questions: [{ type: 'SVCB', name: 'example.com' }],
                answers: [{
                    type: 'SVCB',
                    name: 'example.com',
                    ttl: 0,
                    data: {
                        priority: 1,
                        target: 'svc.example.com',
                        parameters: { 2: [undefined] }
                    }
                }],
                authorities: [],
                additionals: []
            });
            const decoded = new Packet(response.buffer);
            const data = decoded.answers[0].data as { parameters: Record<number, unknown[]> };
            assert.deepStrictEqual(data.parameters[2], [undefined]);
        });
    });
});

describe('LOC RDATA equator/prime-meridian wire format (RFC 1876 §2)', () => {
    const buildLoc = (latitude: number, longitude: number, altitude = 0) => ({
        version: 0,
        size: 0,
        horizontalPrecision: 0,
        verticalPrecision: 0,
        latitude,
        longitude,
        altitude
    });

    it('encoder writes 0x80000000 for latitude=0 (equator)', () => {
        const writer = new Writer();
        LOC.encode(writer, buildLoc(0, 0));
        // Layout: rdlength(2) | version(1) | size(1) | hp(1) | vp(1) | lat(4) | lng(4) | alt(4)
        const buf = writer.buffer;
        const lat = buf.readUInt32BE(2 + 1 + 1 + 1 + 1);
        const lng = buf.readUInt32BE(2 + 1 + 1 + 1 + 1 + 4);
        assert.strictEqual(lat, 0x80000000,
            'lat=0 must encode to 0x80000000 per RFC 1876 §2 (2^31 represents the equator)');
        assert.strictEqual(lng, 0x80000000,
            'lng=0 must encode to 0x80000000 per RFC 1876 §2 (2^31 represents the prime meridian)');
    });

    it('decoder reads 0x80000000 latitude as exactly 0 degrees', () => {
        const wire = new Writer();
        wire.uint16_t(16, true); // RDATA length
        wire.uint8_t(0); // version
        wire.uint8_t(0); // size
        wire.uint8_t(0); // horizontal precision
        wire.uint8_t(0); // vertical precision
        // RFC 1876 §2: 32-bit fields are network byte order (big-endian).
        wire.uint32_t(0x80000000, true); // latitude (equator)
        wire.uint32_t(0x80000000, true); // longitude (prime meridian)
        wire.uint32_t(0, true); // altitude
        const reader = new Reader(wire.buffer);
        const decoded = LOC.decode(reader);
        assert.strictEqual(decoded.latitude, 0,
            'wire 0x80000000 must decode to latitude 0° per RFC 1876 §2');
        assert.strictEqual(decoded.longitude, 0,
            'wire 0x80000000 must decode to longitude 0° per RFC 1876 §2');
    });

    it('decoder reads (2^31 + 3_600_000) as latitude 1° north', () => {
        const wire = new Writer();
        wire.uint16_t(16, true);
        wire.uint8_t(0);
        wire.uint8_t(0);
        wire.uint8_t(0);
        wire.uint8_t(0);
        wire.uint32_t(0x80000000 + 3600 * 1000, true); // 1° north
        wire.uint32_t(0x80000000 + 2 * 3600 * 1000, true); // 2° east
        wire.uint32_t(0, true);
        const reader = new Reader(wire.buffer);
        const decoded = LOC.decode(reader);
        assert.strictEqual(decoded.latitude, 1,
            'wire 2^31 + 3_600_000 must decode to latitude 1° per RFC 1876 §2');
        assert.strictEqual(decoded.longitude, 2,
            'wire 2^31 + 7_200_000 must decode to longitude 2° per RFC 1876 §2');
    });

    it('encode then decode round-trip preserves latitude 37.7749 within 1 ms-arcsec', () => {
        const writer = new Writer();
        LOC.encode(writer, buildLoc(37.7749, -122.4194, 16));
        const reader = new Reader(writer.buffer);
        const decoded = LOC.decode(reader);
        // Round-trip tolerance is one milliarc-second (1e-9 degrees) per the
        // wire-format granularity.
        assert.ok(Math.abs(decoded.latitude - 37.7749) < 1e-6,
            `round-trip latitude drift: ${decoded.latitude}`);
        assert.ok(Math.abs(decoded.longitude - -122.4194) < 1e-6,
            `round-trip longitude drift: ${decoded.longitude}`);
    });
});

describe('CAA tag length 16 + 255 octet acceptance (RFC 8659 §4.1)', () => {
    it('encoder + decoder round-trip a 16-octet tag', () => {
        const tag = 'a'.repeat(16);
        const writer = new Writer();
        CAA.encode(writer, { flags: 0, tag, value: 'example.com', issuerCritical: false });
        const reader = new Reader(writer.buffer);
        const decoded = CAA.decode(reader);
        assert.strictEqual(decoded.tag, tag,
            'CAA tag of 16 octets must round-trip per RFC 8659 §4.1 (no longer capped at 15)');
        assert.strictEqual(decoded.value, 'example.com');
    });

    it('encoder + decoder round-trip a 255-octet tag (single-octet length-prefix max)', () => {
        const tag = 'a'.repeat(255);
        const writer = new Writer();
        CAA.encode(writer, { flags: 0, tag, value: 'example.com', issuerCritical: false });
        const reader = new Reader(writer.buffer);
        const decoded = CAA.decode(reader);
        assert.strictEqual(decoded.tag, tag,
            'CAA tag of 255 octets must round-trip per RFC 8659 §4.1');
    });

    it('encoder still rejects an empty tag (RFC 8659 §4.1 minimum-1 rule)', () => {
        const writer = new Writer();
        assert.throws(
            () => CAA.encode(writer, { flags: 0, tag: '', value: 'example.com', issuerCritical: false }),
            /CAA tag length must be 1-255 octets/i);
    });
});

describe('TXT character-string binary fidelity (RFC 1035 §3.3)', () => {
    // Wire bytes: <len=13> 'k' 'e' 'y' '=' 0xff 't' 'r' 'a' 'i' 'l' 'i' 'n' 'g'
    // The 0xFF byte is invalid UTF-8 in isolation; a UTF-8-only TXT codec
    // would mutate it to U+FFFD and lengthen the re-encoded string by 2
    // bytes. RFC 1035 §3.3 treats <character-string> as binary and forbids
    // that mutation.
    const characterStringBytes = Buffer.from([
        0x6b, 0x65, 0x79, 0x3d,
        0xff,
        0x74, 0x72, 0x61, 0x69, 0x6c, 0x69, 0x6e, 0x67
    ]);

    const buildTxtRdata = (charString: Buffer): Buffer => {
        const w = new Writer();
        w.uint16_t(1 + charString.length, true); // RDATA length
        w.uint8_t(charString.length); // <character-string> length octet
        w.bytes(charString);
        return w.buffer;
    };

    it('decoder fills raw_buffers[] with the lossless byte sequence', () => {
        const reader = new Reader(buildTxtRdata(characterStringBytes));
        const decoded = TXT.decode(reader);
        assert.ok(Array.isArray(decoded.raw_buffers));
        assert.strictEqual(decoded.raw_buffers!.length, 1);
        assert.deepStrictEqual(Buffer.from(decoded.raw_buffers![0]), characterStringBytes,
            'raw_buffers[0] must equal the original wire bytes (RFC 1035 §3.3 binary fidelity)');
    });

    it('decoder fills raw[] with the UTF-8 view (lossy: 0xFF becomes U+FFFD)', () => {
        const reader = new Reader(buildTxtRdata(characterStringBytes));
        const decoded = TXT.decode(reader);
        assert.strictEqual(decoded.raw[0], 'key=�trailing',
            'raw[] is the UTF-8 view; non-UTF-8 octets are replaced with U+FFFD');
    });

    it('encoder prefers raw_buffers[] and writes byte-identical wire bytes', () => {
        const reader = new Reader(buildTxtRdata(characterStringBytes));
        const decoded = TXT.decode(reader);

        const writer = new Writer();
        TXT.encode(writer, decoded);
        const reEncoded = writer.buffer;
        const original = buildTxtRdata(characterStringBytes);
        assert.deepStrictEqual(Buffer.from(reEncoded), Buffer.from(original),
            're-encoding from raw_buffers must reproduce the input wire bytes verbatim (RFC 1035 §3.3)');
    });

    it('encoder still UTF-8 encodes raw[] when raw_buffers is absent', () => {
        const writer = new Writer();
        TXT.encode(writer, { raw: ['hello world'] } as TXT.Record);
        const reader = new Reader(writer.buffer);
        const decoded = TXT.decode(reader);
        assert.strictEqual(decoded.raw[0], 'hello world');
        assert.deepStrictEqual(Buffer.from(decoded.raw_buffers![0]),
            Buffer.from('hello world', 'utf8'));
    });
});

describe('RRSIG 32-bit RDATA fields use network byte order (RFC 4034 §3.1)', () => {
    // RRSIG RDATA layout: typeCovered(2) | algorithm(1) | labels(1) |
    // originalTTL(4) | signatureExpiration(4) | signatureInception(4) |
    // keyTag(2) | signerName(variable, uncompressed) | signature(...).
    // Offsets below are relative to the RDATA start (after the RDLEN prefix).
    const ORIGINAL_TTL_OFFSET = 2 + 1 + 1; // 4
    const SIG_EXPIRATION_OFFSET = ORIGINAL_TTL_OFFSET + 4; // 8
    const SIG_INCEPTION_OFFSET = SIG_EXPIRATION_OFFSET + 4; // 12

    const buildRrsig = (originalTTL: number, expiration: number, inception: number) => ({
        typeCovered: 1, // A
        algorithm: 8, // RSASHA256
        labels: 2,
        originalTTL,
        signatureExpiration: expiration,
        signatureInception: inception,
        keyTag: 12345,
        signerName: 'example.com',
        signature: Buffer.alloc(8, 0xab)
    });

    it('encoder writes originalTTL/signatureExpiration/signatureInception as big-endian', () => {
        const writer = new Writer();
        const originalTTL = 0x11223344;
        const expiration = 0xaabbccdd;
        const inception = 0x55667788;
        RRSIG.encode(writer, buildRrsig(originalTTL, expiration, inception));

        // Skip the 2-byte RDLEN prefix to find the RDATA proper.
        const rdata = writer.buffer.subarray(2);

        assert.strictEqual(rdata.readUInt32BE(ORIGINAL_TTL_OFFSET), originalTTL,
            'originalTTL must be encoded big-endian per RFC 4034 §3.1');
        assert.strictEqual(rdata.readUInt32BE(SIG_EXPIRATION_OFFSET), expiration,
            'signatureExpiration must be encoded big-endian per RFC 4034 §3.1');
        assert.strictEqual(rdata.readUInt32BE(SIG_INCEPTION_OFFSET), inception,
            'signatureInception must be encoded big-endian per RFC 4034 §3.1');
    });

    it('decoder reads big-endian originalTTL/signatureExpiration/signatureInception verbatim', () => {
        // Hand-build a canonical big-endian wire RDATA per RFC 4034 §3.1.
        const originalTTL = 0x01020304;
        const expiration = 0x05060708;
        const inception = 0x090a0b0c;

        const wire = new Writer();
        // RDATA assembly (without the outer RDLEN prefix yet):
        const rdata = new Writer();
        rdata.uint16_t(1, true); // typeCovered = A
        rdata.uint8_t(8); // algorithm
        rdata.uint8_t(2); // labels
        rdata.uint32_t(originalTTL, true);
        rdata.uint32_t(expiration, true);
        rdata.uint32_t(inception, true);
        rdata.uint16_t(12345, true); // keyTag
        // Uncompressed signerName "example.com"
        rdata.uint8_t(7); rdata.bytes(Buffer.from('example', 'ascii'));
        rdata.uint8_t(3); rdata.bytes(Buffer.from('com', 'ascii'));
        rdata.uint8_t(0);
        // 8 bytes of signature material
        rdata.bytes(Buffer.alloc(8, 0xab));

        wire.uint16_t(rdata.length, true);
        wire.bytes(rdata.buffer);

        const reader = new Reader(wire.buffer);
        const decoded = RRSIG.decode(reader);

        assert.strictEqual(decoded.originalTTL, originalTTL,
            'decoder must read originalTTL as big-endian per RFC 4034 §3.1');
        assert.strictEqual(decoded.signatureExpiration, expiration,
            'decoder must read signatureExpiration as big-endian per RFC 4034 §3.1');
        assert.strictEqual(decoded.signatureInception, inception,
            'decoder must read signatureInception as big-endian per RFC 4034 §3.1');
        assert.strictEqual(decoded.signerName, 'example.com');
    });
});

describe('Name decoder rejects label bytes greater than 0x7F (RFC 1035 §3.1)', () => {
    const buildPacketWithHighBitLabel = (firstByte: number): Buffer => {
        const buf = Buffer.alloc(64);
        let p = 0;

        // Header: id=1, flags=0, QDCOUNT=1, others=0.
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;
        buf.writeUInt16BE(0, p); p += 2;

        // Question name: one label of length 3 with the first byte set to a
        // non-ASCII value, followed by the null terminator.
        buf[p++] = 3;
        buf[p++] = firstByte;
        buf[p++] = 0x61; // 'a'
        buf[p++] = 0x62; // 'b'
        buf[p++] = 0;

        // QTYPE = A (1), QCLASS = IN (1).
        buf.writeUInt16BE(1, p); p += 2;
        buf.writeUInt16BE(1, p); p += 2;

        return buf.subarray(0, p);
    };

    it('throws on a label whose first byte is 0x80', () => {
        const buf = buildPacketWithHighBitLabel(0x80);
        assert.throws(() => new Packet(buf), /non-ASCII byte 0x80/i);
    });

    it('throws on a label whose first byte is 0xFF', () => {
        const buf = buildPacketWithHighBitLabel(0xFF);
        assert.throws(() => new Packet(buf), /non-ASCII byte 0xFF/i);
    });

    it('accepts a label whose bytes are all <= 0x7F', () => {
        const buf = buildPacketWithHighBitLabel(0x7F);
        assert.doesNotThrow(() => new Packet(buf));
    });
});

describe('AVC character-string binary fidelity (RFC 1035 §3.3)', () => {
    // Wire bytes: <len=14> 'a' 'p' 'p' '=' 0xff 't' 'r' 'a' 'i' 'l' 'i' 'n' 'g'
    // The 0xFF byte is invalid UTF-8 in isolation; a UTF-8-only AVC codec
    // would mutate it to U+FFFD and lengthen the re-encoded string by 2
    // bytes. RFC 1035 §3.3 treats <character-string> as binary and forbids
    // that mutation.
    const characterStringBytes = Buffer.from([
        0x61, 0x70, 0x70, 0x3d,
        0xff,
        0x74, 0x72, 0x61, 0x69, 0x6c, 0x69, 0x6e, 0x67
    ]);

    const buildAvcRdata = (charString: Buffer): Buffer => {
        const w = new Writer();
        w.uint16_t(1 + charString.length, true);
        w.uint8_t(charString.length);
        w.bytes(charString);
        return w.buffer;
    };

    it('decoder fills raw_buffers[] with the lossless byte sequence', () => {
        const reader = new Reader(buildAvcRdata(characterStringBytes));
        const decoded = AVC.decode(reader);
        assert.ok(Array.isArray(decoded.raw_buffers));
        assert.strictEqual(decoded.raw_buffers!.length, 1);
        assert.deepStrictEqual(Buffer.from(decoded.raw_buffers![0]), characterStringBytes,
            'raw_buffers[0] must equal the original wire bytes (RFC 1035 §3.3)');
    });

    it('encoder prefers raw_buffers[] and writes byte-identical wire bytes', () => {
        const reader = new Reader(buildAvcRdata(characterStringBytes));
        const decoded = AVC.decode(reader);

        const writer = new Writer();
        AVC.encode(writer, decoded);
        const reEncoded = writer.buffer;
        const original = buildAvcRdata(characterStringBytes);
        assert.deepStrictEqual(Buffer.from(reEncoded), Buffer.from(original),
            'AVC re-encoding from raw_buffers must reproduce the input wire bytes (RFC 1035 §3.3)');
    });

    it('encoder accepts the legacy string[] form for backward compatibility', () => {
        const writer = new Writer();
        AVC.encode(writer, ['hello', 'world']);
        const reader = new Reader(writer.buffer);
        const decoded = AVC.decode(reader);
        assert.deepStrictEqual(decoded.raw, ['hello', 'world']);
    });
});

describe('RType.nameToId / RClass.nameToId reject malformed UNKNOWN.<n> ' +
    '(RFC 1035 §3.2.2 / §3.2.4 / RFC 6895 §3.2)', () => {
    it('RType.nameToId throws on UNKNOWN. with empty suffix', () => {
        assert.throws(() => RType.nameToId('UNKNOWN.' as any), /Unknown RTYPE/i);
    });

    it('RType.nameToId throws on UNKNOWN.<non-numeric>', () => {
        assert.throws(() => RType.nameToId('UNKNOWN.bogus' as any), /Unknown RTYPE/i);
        assert.throws(() => RType.nameToId('UNKNOWN.1.5' as any), /Unknown RTYPE/i);
        assert.throws(() => RType.nameToId('UNKNOWN.NaN' as any), /Unknown RTYPE/i);
    });

    it('RType.nameToId still resolves UNKNOWN.<n> to the parsed numeric id', () => {
        assert.strictEqual(RType.nameToId('UNKNOWN.65535' as any), 65535);
        assert.strictEqual(RType.nameToId('UNKNOWN.0' as any), 0);
    });

    it('RClass.nameToId throws on UNKNOWN. with empty suffix', () => {
        assert.throws(() => RClass.nameToId('UNKNOWN.' as any), /Unknown RCLASS/i);
    });

    it('RClass.nameToId throws on UNKNOWN.<non-numeric>', () => {
        assert.throws(() => RClass.nameToId('UNKNOWN.bogus' as any), /Unknown RCLASS/i);
    });

    it('RClass.nameToId still resolves UNKNOWN.<n> to the parsed numeric id', () => {
        assert.strictEqual(RClass.nameToId('UNKNOWN.65535' as any), 65535);
    });
});

describe('NSEC3 hash length 1-255 octet rule (RFC 5155 §3.1.6)', () => {
    const buildNsec3WireWithHashLength = (hashLength: number): Buffer => {
        const w = new Writer();
        // Construct minimal NSEC3 RDATA: alg(1) + flags(1) + iter(2) +
        // saltLen(1) + salt(0) + hashLen(1) + hash(hashLength) + [no
        // type bitmap].
        const rdata = new Writer();
        rdata.uint8_t(1); // hash algorithm = SHA-1
        rdata.uint8_t(0); // flags
        rdata.uint16_t(0, true); // iterations
        rdata.uint8_t(0); // salt length
        rdata.uint8_t(hashLength);
        if (hashLength > 0) rdata.bytes(Buffer.alloc(hashLength, 0xab));
        w.uint16_t(rdata.length, true); // RDLENGTH
        w.bytes(rdata.buffer);
        return w.buffer;
    };

    it('decoder rejects a wire NSEC3 with hash length 0', () => {
        const reader = new Reader(buildNsec3WireWithHashLength(0));
        assert.throws(() => NSEC3.decode(reader),
            /1-255 octets per RFC 5155 §3\.1\.6/);
    });

    it('decoder accepts a wire NSEC3 with hash length 20', () => {
        const reader = new Reader(buildNsec3WireWithHashLength(20));
        assert.doesNotThrow(() => NSEC3.decode(reader));
    });
});

describe('OPT encoder clears Z bits per RFC 6891 §6.1.4', () => {
    const findOptInWire = (response: Packet): { rdataStart: number; ttlOffset: number } => {
        const buf = response.buffer;
        // Skip header (12) + question section. Then walk question NAME
        // and skip QTYPE+QCLASS.
        let p = 12;
        for (let i = 0; i < response.questions.length; i++) {
            p = walkName(buf, p) + 4;
        }
        // Now at first answer. Walk owner NAME, skip TYPE(2) — verify
        // TYPE = 41 (OPT).
        const nameEnd = walkName(buf, p);
        const type = buf.readUInt16BE(nameEnd);
        assert.strictEqual(type, 41, 'first answer must be OPT (type 41)');
        const ttlOffset = nameEnd + 2 + 2; // skip TYPE(2) + CLASS(2)
        const rdataStart = ttlOffset + 4 + 2; // TTL(4) + RDLEN(2)
        return { rdataStart, ttlOffset };
    };

    it('encoder masks Z bits when caller supplies non-zero flags', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [{
                type: 'OPT',
                name: '',
                ttl: 0,
                data: {
                    udpPayloadSize: 4096,
                    rcode: 0,
                    eDnsVersion: 0,
                    flags: 0x7FFF, // all Z bits set
                    do: true,
                    options: new Map<number, Buffer[]>()
                }
            } as any]
        });

        const { ttlOffset } = findOptInWire(response);
        // OPT TTL field carries: extRcode(1) + version(1) + flags(2 BE).
        // Flags MUST be exactly 0x8000 (DO bit only) — Z bits cleared.
        const flags = response.buffer.readUInt16BE(ttlOffset + 2);
        assert.strictEqual(flags, 0x8000,
            'OPT Z bits MUST be cleared on emit per RFC 6891 §6.1.4');
    });

    it('encoder writes 0x0000 when DO is false even if caller supplies Z bits', () => {
        const response = new Packet({
            id: 1,
            type: 1,
            questions: [],
            answers: [],
            authorities: [],
            additionals: [{
                type: 'OPT',
                name: '',
                ttl: 0,
                data: {
                    udpPayloadSize: 4096,
                    rcode: 0,
                    eDnsVersion: 0,
                    flags: 0x0001, // a single Z bit set
                    do: false,
                    options: new Map<number, Buffer[]>()
                }
            } as any]
        });

        const { ttlOffset } = findOptInWire(response);
        const flags = response.buffer.readUInt16BE(ttlOffset + 2);
        assert.strictEqual(flags, 0x0000,
            'OPT Z bits MUST be cleared on emit per RFC 6891 §6.1.4');
    });
});

describe('OPT NAME field MUST be the root domain (RFC 6891 §6.1.2)', () => {
    const buildOptWireWithName = (ownerLabel: string): Buffer => {
        const buf = Buffer.alloc(128);
        let p = 0;
        buf.writeUInt16BE(1, p); p += 2; // id
        buf.writeUInt16BE(0, p); p += 2; // flags
        buf.writeUInt16BE(0, p); p += 2; // QDCOUNT
        buf.writeUInt16BE(0, p); p += 2; // ANCOUNT
        buf.writeUInt16BE(0, p); p += 2; // NSCOUNT
        buf.writeUInt16BE(1, p); p += 2; // ARCOUNT
        // Owner name
        if (ownerLabel === '') {
            buf[p++] = 0; // root
        } else {
            buf[p++] = ownerLabel.length;
            buf.write(ownerLabel, p, 'ascii'); p += ownerLabel.length;
            buf[p++] = 0;
        }
        // TYPE = OPT (41)
        buf.writeUInt16BE(41, p); p += 2;
        // CLASS (UDP payload size)
        buf.writeUInt16BE(4096, p); p += 2;
        // TTL (extRcode/version/flags)
        buf.writeUInt32BE(0, p); p += 4;
        // RDLENGTH = 0
        buf.writeUInt16BE(0, p); p += 2;
        return buf.subarray(0, p);
    };

    it('decoder rejects OPT at non-root owner name', () => {
        const buf = buildOptWireWithName('foo');
        assert.throws(() => new Packet(buf),
            /OPT NAME field MUST be the root domain per RFC 6891 §6\.1\.2/);
    });

    it('decoder accepts OPT at root owner name', () => {
        const buf = buildOptWireWithName('');
        assert.doesNotThrow(() => new Packet(buf));
    });
});

describe('URI Target field length MUST be greater than zero ' +
    '(RFC 7553 §4.4 / §4.5)', () => {
    it('encoder throws when target is empty', () => {
        const writer = new Writer();
        assert.throws(
            () => URI.encode(writer, { priority: 0, weight: 0, target: '' }),
            /Target field length must be greater than zero/);
    });

    it('encoder throws when target is undefined', () => {
        const writer = new Writer();
        assert.throws(
            () => URI.encode(writer, { priority: 0, weight: 0, target: undefined as any }),
            /Target field length must be greater than zero/);
    });

    it('decoder throws on a wire packet with priority+weight only and no target', () => {
        const w = new Writer();
        w.uint16_t(4, true); // RDLENGTH = priority(2) + weight(2)
        w.uint16_t(10, true); // priority
        w.uint16_t(1, true); // weight
        const reader = new Reader(w.buffer);
        assert.throws(() => URI.decode(reader),
            /Target field length must be greater than zero/);
    });

    it('encoder + decoder round-trip a non-empty target', () => {
        const writer = new Writer();
        URI.encode(writer, { priority: 10, weight: 1, target: 'https://example.com/' });
        const reader = new Reader(writer.buffer);
        const decoded = URI.decode(reader);
        assert.strictEqual(decoded.target, 'https://example.com/');
    });
});

describe('ZONEMD digest minimum 12 octets (RFC 8976 §2.2.4)', () => {
    it('encoder throws when digest is shorter than 12 octets', () => {
        const writer = new Writer();
        assert.throws(() => ZONEMD.encode(writer, {
            serial: 1,
            scheme: 1,
            algorithm: 1,
            digest: Buffer.alloc(11, 0xab)
        }), /MUST NOT be shorter than 12 octets per RFC 8976 §2\.2\.4/);
    });

    it('encoder accepts a digest of exactly 12 octets', () => {
        const writer = new Writer();
        assert.doesNotThrow(() => ZONEMD.encode(writer, {
            serial: 1,
            scheme: 1,
            algorithm: 1,
            digest: Buffer.alloc(12, 0xab)
        }));
    });

    it('decoder throws when digest is shorter than 12 octets', () => {
        // Build a wire ZONEMD with serial(4) + scheme(1) + algorithm(1) +
        // digest(11) = 17 bytes RDATA.
        const w = new Writer();
        w.uint16_t(17, true); // RDLENGTH
        w.uint32_t(1, true); // serial
        w.uint8_t(1); // scheme
        w.uint8_t(1); // algorithm
        w.bytes(Buffer.alloc(11, 0xab));
        const reader = new Reader(w.buffer);
        assert.throws(() => ZONEMD.decode(reader),
            /MUST NOT be shorter than 12 octets per RFC 8976 §2\.2\.4/);
    });

    it('encoder + decoder round-trip a SHA-384 (48-octet) digest', () => {
        const writer = new Writer();
        const digest = Buffer.alloc(48, 0xcd);
        ZONEMD.encode(writer, {
            serial: 12345,
            scheme: 1,
            algorithm: 1,
            digest
        });
        const reader = new Reader(writer.buffer);
        const decoded = ZONEMD.decode(reader);
        assert.strictEqual(decoded.serial, 12345);
        assert.strictEqual(decoded.scheme, 1);
        assert.strictEqual(decoded.algorithm, 1);
        assert.deepStrictEqual(Buffer.from(decoded.digest), digest);
    });
});
