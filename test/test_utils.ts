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

// Walks one wire-format DNS name starting at `offset` and returns the offset
// of the first byte AFTER the name. Handles all three RFC 1035 §4.1.4 cases:
//   - 0x00 terminator (end of name)
//   - 0xC0..0xFF compression pointer (consumes 2 bytes total, terminates name)
//   - 0x01..0x3F label length (consumes 1 + len bytes, then continues)
// A compression pointer can appear at ANY position within a name — not just
// the first byte — so the literal-label loop must check the high bits on
// every iteration.
export const walkName = (buf: Buffer, offset: number): number => {
    while (true) {
        const b = buf[offset];
        if (b === 0) return offset + 1;
        if ((b & 0xc0) === 0xc0) return offset + 2;
        offset += 1 + b;
    }
};

// Layout: header(12) | qname | qtype(2) | qclass(2) | aname | atype(2) |
//         aclass(2) | ttl(4) | rdlength(2) | rdata
// Returns the byte offset of the first RDATA byte of the first answer.
// Assumes exactly one question and at least one answer in the packet.
export const findRdataStart = (buf: Buffer): number => {
    let offset = walkName(buf, 12);
    offset += 4; // qtype + qclass
    offset = walkName(buf, offset);
    offset += 10; // atype + aclass + ttl + rdlength
    return offset;
};

// Builds a minimal QR=1 response packet with one question and one answer
// for owner name "example.com", carrying the supplied RDATA verbatim. The
// answer name is encoded as a compression pointer (0xC00C) back to the
// question's "example.com" at offset 12. Used by negative tests that need
// to inject malformed RDATA the encoder would otherwise reject.
export const buildAnswerWire = (atype: number, rdataBody: Buffer): Buffer => {
    const head = Buffer.from([
        0x00, 0x01, // id
        0x80, 0x00, // flags: response (QR=1)
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // qd=1, an=1, ns=0, ar=0
        // qname "example.com"
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00,
        (atype >> 8) & 0xff, atype & 0xff, 0x00, 0x01, // qtype, qclass IN
        // answer
        0xc0, 0x0c, // aname pointer to qname
        (atype >> 8) & 0xff, atype & 0xff, 0x00, 0x01, // atype, aclass IN
        0x00, 0x00, 0x00, 0x00, // ttl
        (rdataBody.length >> 8) & 0xff, rdataBody.length & 0xff
    ]);
    return Buffer.concat([head, rdataBody]);
};
