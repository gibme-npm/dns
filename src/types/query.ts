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

import { Packet } from './packet';

/**
 * Specialized DNS Packet for queries (type=0)
 *
 * Sets {@link Packet.recursion_desired} to `true` by default.
 * Omits answer, authority, and additional sections from the constructor.
 */
export class Query extends Packet {
    /**
     * Constructs a new DNS Query packet
     * @param bufferOrParams
     */
    public constructor (
        bufferOrParams?: Buffer | Partial<Omit<Packet.Object, 'type' | 'answers' | 'authorities' | 'additionals'>>
    ) {
        super(bufferOrParams);

        // Preserve the wire QR bit on Buffer construction; only force the
        // type when constructing from a parameter object (RFC 1035 §4.1.1).
        if (!Buffer.isBuffer(bufferOrParams)) {
            this.type = 0;
            this.recursion_desired = bufferOrParams?.recursion_desired ?? true;
        }
    }
}
