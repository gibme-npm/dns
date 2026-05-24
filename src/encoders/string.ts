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
import { DNS_MAX_STRING_LENGTH, ValidationErrors } from '../constants/validation';
import { validateBufferLength } from '../utils/validation';

/**
 * Encoder for DNS character-strings as defined in RFC 1035 §3.3.
 *
 * Per RFC 1035 §3.3 a `<character-string>` is a length-prefixed sequence of
 * arbitrary octets (0-255 bytes); it is "treated as binary information."
 * Decoding therefore returns a `Buffer` so that non-UTF-8 byte sequences
 * survive a decode/encode round-trip without being mutated to U+FFFD.
 * Callers wanting a string view convert explicitly with
 * `decoded.toString('utf8')` (or `'binary'` for a bijective Latin-1 view).
 *
 * The encoder accepts either a `Buffer` (pass-through, lossless) or a
 * `string` (UTF-8 encoded for backward compatibility with existing
 * ASCII-only callers).
 */
export class String {
    /**
     * Decodes a length-prefixed character-string from the provided byte
     * stream and returns the raw octets as a Buffer.
     *
     * @param reader
     */
    public static decode (reader: Reader): Buffer {
        // Validate buffer has length byte
        validateBufferLength(reader, 1, 'String length byte');

        const length = reader.uint8_t().toJSNumber();

        // Validate length doesn't exceed maximum
        if (length > DNS_MAX_STRING_LENGTH) {
            throw new Error(ValidationErrors.STRING_TOO_LONG(length));
        }

        // Validate buffer has string data
        validateBufferLength(reader, length, 'String data');

        // Copy the bytes so the returned Buffer is independent of the
        // underlying reader's backing storage.
        return Buffer.from(reader.bytes(length));
    }

    /**
     * Encodes a length-prefixed character-string into the provided Writer.
     * `Buffer` inputs are written verbatim; `string` inputs are UTF-8
     * encoded. Either way the on-wire byte length must not exceed 255.
     *
     * @param writer
     * @param data Buffer (lossless) or string (UTF-8 encoded)
     */
    public static encode (writer: Writer, data: Buffer | string): void {
        const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');

        // Validate byte length doesn't exceed maximum
        if (bytes.length > DNS_MAX_STRING_LENGTH) {
            throw new Error(ValidationErrors.STRING_TOO_LONG(bytes.length));
        }

        writer.uint8_t(bytes.length);
        writer.bytes(bytes);
    }
}
