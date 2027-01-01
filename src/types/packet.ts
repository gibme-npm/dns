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
import { Name } from '../encoders';
import { Question } from './question';
import { Answer } from './answer';
import { OpCode } from './opcode';
import { RCode } from './rcode';
import { DNS_MIN_PACKET_SIZE, DNS_MAX_SECTION_COUNT, ValidationErrors } from '../constants/validation';

const validateSectionCounts = (
    questions: { length: number },
    answers: { length: number },
    authorities: { length: number },
    additionals: { length: number }
): void => {
    if (questions.length > DNS_MAX_SECTION_COUNT) {
        throw new Error(ValidationErrors.SECTION_COUNT_EXCEEDED('Question', questions.length));
    }
    if (answers.length > DNS_MAX_SECTION_COUNT) {
        throw new Error(ValidationErrors.SECTION_COUNT_EXCEEDED('Answer', answers.length));
    }
    if (authorities.length > DNS_MAX_SECTION_COUNT) {
        throw new Error(ValidationErrors.SECTION_COUNT_EXCEEDED('Authority', authorities.length));
    }
    if (additionals.length > DNS_MAX_SECTION_COUNT) {
        throw new Error(ValidationErrors.SECTION_COUNT_EXCEEDED('Additional', additionals.length));
    }
};

/**
 * Represents the packet type
 */
export enum PacketType {
    Query = 0,
    Response = 1
}

export class Packet {
    /**
     * A 16-bit identifier assigned by the program that generates any kind of query. This
     * identifier is copied to the corresponding reply and can be used by the requester
     * to match up replies to outstanding queries.
     */
    public id = 0;
    /**
     * A one-bit field that specifies whether this message is a query (0) or a response (1).
     */
    public type: PacketType = PacketType.Query;
    /**
     * A four-bit field that specifies the kind of query in this message. This value is set
     * by the originator of a query and copied into the response.
     */
    public opcode: OpCode = OpCode.Query;
    /**
     * Authoritative Answer - this bit is valid in responses and specifies that the
     * responding name server is an authority for the domain in a question section.
     *
     * Note that the contents of the answer section may have multiple owner names
     * because of aliases. The `AA` bit corresponds to the name which matches the
     * query name, or the first owner name in the answer section.
     */
    public authoritative_answer = false;
    /**
     * Truncated - specifies that this message was truncated due to a length greater than
     * that permitted on the transmission channel.
     */
    public truncated = false;
    /**
     * Recursion Desired - this bit may be set in a query and is copied into the response.
     * If `RD` is set, it directs the name server to pursue the query recursively. Recursive
     * query support is optional.
     */
    public recursion_desired = false;
    /**
     * Recursion Available - this bit is set or cleared in a response and denotes whether
     * recursive query support is available in the name server.
     */
    public recursion_available = false;
    /**
     * Reserved for future use. Must be zero in all queries and responses.
     */
    public z = false;
    /**
     * Authentic Data - this one-bit field indicates whether the data in the response
     * has been authenticated by the name server that provided the response.
     */
    public authentic_data = false;
    /**
     * Checking Disabled - this one-bit field tells the upstream resolvers to skip
     * DNSSEC validation and return the data as-is, regardless of whether the signature
     * validates.
     */
    public checking_disabled = false;
    /**
     * Response Code - this 4-bit field is set as part of responses.
     */
    public rcode: RCode = RCode.NoError;
    /**
     * The list of questions contained within the message
     */
    public questions: Question.Type[] = [];
    /**
     * The list of resource records contained within the message
     */
    public answers: Answer.Type[] = [];
    /**
     * The list of server resource records within the message
     */
    public authorities: Answer.Type[] = [];
    /**
     * The list of additional resource records contained within the message
     */
    public additionals: Answer.Type[] = [];

    /**
     * Constructs a new DNS packet
     * @param bufferOrParams
     */
    constructor (bufferOrParams?: Buffer | Partial<Packet.Object>) {
        if (Buffer.isBuffer(bufferOrParams)) {
            const reader = new Reader(bufferOrParams);

            // Validate minimum packet size
            if (reader.unreadBytes < DNS_MIN_PACKET_SIZE) {
                throw new Error(ValidationErrors.PACKET_TOO_SMALL(reader.unreadBytes));
            }

            try {
                this.id = reader.uint16_t(true).toJSNumber();

                const flags = reader.uint16_t(true).toJSNumber();

                this.type = (flags & 0x8000) !== 0 ? 1 : 0;

                this.opcode = (flags >> 11) & 0xf;

                this.authoritative_answer = ((flags >> 10) & 0x1) === 1;

                this.truncated = ((flags >> 9) & 0x1) === 1;

                this.recursion_desired = ((flags >> 8) & 0x1) === 1;

                this.recursion_available = ((flags >> 7) & 0x1) === 1;

                this.z = ((flags >> 6) & 0x1) === 1;

                this.authentic_data = ((flags >> 5) & 0x1) === 1;

                this.checking_disabled = ((flags >> 4) & 0x1) === 1;

                this.rcode = flags & 0xf;

                const QDCOUNT = reader.uint16_t(true).toJSNumber();

                const ANCOUNT = reader.uint16_t(true).toJSNumber();

                const NSCOUNT = reader.uint16_t(true).toJSNumber();

                const ARCOUNT = reader.uint16_t(true).toJSNumber();

                // Validate wire-side section counts against
                // DNS_MAX_SECTION_COUNT. Counts are u16 values rather than the
                // length of an already-built section, so pass synthesised
                // {length: n} stubs to the shared helper used by encode.
                validateSectionCounts(
                    { length: QDCOUNT },
                    { length: ANCOUNT },
                    { length: NSCOUNT },
                    { length: ARCOUNT }
                );

                for (let i = 0; i < QDCOUNT; i++) {
                    this.questions.push(Question.from(reader));
                }

                for (let i = 0; i < ANCOUNT; i++) {
                    this.answers.push(Answer.from(reader));
                }

                for (let i = 0; i < NSCOUNT; i++) {
                    this.authorities.push(Answer.from(reader));
                }

                for (let i = 0; i < ARCOUNT; i++) {
                    this.additionals.push(Answer.from(reader));
                }

                Packet.validatePlacementRules(this.answers, this.authorities, this.additionals);
            } catch (error) {
                // Wrap parsing errors with context
                if (error instanceof Error) {
                    throw new Error(`Failed to parse DNS packet: ${error.message}`, { cause: error });
                }
                throw error;
            }
        } else if (bufferOrParams) {
            this.load(bufferOrParams);
        }
    }

    /**
     * Section-placement rules across all sections. Enforced on both the
     * decode path and the encode path so the library cannot emit wire
     * bytes it would itself reject.
     *
     * RFC 6891 §6.1.1: OPT MUST appear only in the additional section, and
     * at most one OPT per message. Placement is checked first because
     * misplacement is already a §6.1.1 violation regardless of count.
     *
     * RFC 6891 §6.1.1 (final paragraph) + RFC 8945 §5.2: TSIG MUST be the
     * last RR in the additional section, and at most one TSIG per message.
     * A TSIG anywhere in the answer or authority section is a §5.2 FORMERR
     * regardless of position.
     *
     * RFC 6891 §6.1.1 (final paragraph) + RFC 2931 §3.1: SIG(0) MUST be the
     * last RR in the additional section. Type 24 ('SIG') outside that slot
     * is rejected as misplaced; RFC 3755 replaced legacy DNSSEC SIG (type
     * 24) with RRSIG (type 46), so any remaining type-24 record in
     * answer/authority is treated as a misplaced SIG(0).
     *
     * The TSIG and SIG(0) checks are independent: when both are present,
     * neither can occupy the last slot, so the packet is rejected.
     */
    private static validatePlacementRules (
        answers: Answer.Type[],
        authorities: Answer.Type[],
        additionals: Answer.Type[]
    ): void {
        const nonAdditional: Array<[Answer.Type[], 'answer' | 'authority']> = [
            [answers, 'answer'],
            [authorities, 'authority']
        ];
        for (const [list, section] of nonAdditional) {
            for (const a of list) {
                switch (a.type) {
                    case 'OPT': throw new Error(ValidationErrors.OPT_MISPLACED(section));
                    case 'TSIG': throw new Error(ValidationErrors.TSIG_MISPLACED(section));
                    case 'SIG': throw new Error(ValidationErrors.SIG0_MISPLACED(section));
                }
            }
        }

        let optCount = 0;
        let tsigCount = 0;
        let sigCount = 0;
        let lastTsigIndex = -1;
        let lastSigIndex = -1;
        for (let i = 0; i < additionals.length; i++) {
            switch (additionals[i].type) {
                case 'OPT': optCount++; break;
                case 'TSIG': tsigCount++; lastTsigIndex = i; break;
                case 'SIG': sigCount++; lastSigIndex = i; break;
            }
        }

        if (optCount > 1) {
            throw new Error(ValidationErrors.OPT_MULTIPLE(optCount));
        }
        if (tsigCount > 1) {
            throw new Error(ValidationErrors.TSIG_MULTIPLE(tsigCount));
        }
        if (tsigCount === 1 && lastTsigIndex !== additionals.length - 1) {
            throw new Error(ValidationErrors.TSIG_NOT_LAST(lastTsigIndex, additionals.length));
        }
        if (sigCount > 1) {
            throw new Error(ValidationErrors.SIG0_MULTIPLE(sigCount));
        }
        if (sigCount === 1 && lastSigIndex !== additionals.length - 1) {
            throw new Error(ValidationErrors.SIG0_NOT_LAST(lastSigIndex, additionals.length));
        }
    }

    /**
     * Returns the packet as a buffer
     */
    public get buffer (): Buffer {
        // Section counts are validated on both decode (constructor) and encode
        // so the library cannot emit wire bytes it would itself reject. The
        // DNS_MAX_SECTION_COUNT cap is implementation-defined and applied
        // uniformly to QDCOUNT / ANCOUNT / NSCOUNT / ARCOUNT.
        validateSectionCounts(this.questions, this.answers, this.authorities, this.additionals);

        Packet.validatePlacementRules(this.answers, this.authorities, this.additionals);

        const writer = new Writer();

        let flags = this.type === PacketType.Response ? 0x8000 : 0x0;

        flags |= (this.opcode & 0xf) << 11;

        if (this.authoritative_answer) flags |= 1 << 10;

        if (this.truncated) flags |= 1 << 9;

        if (this.recursion_desired) flags |= 1 << 8;

        if (this.recursion_available) flags |= 1 << 7;

        // RFC 1035 §4.1.1: Z bit MUST be zero on the wire; intentionally not emitted from this.z.

        if (this.authentic_data) flags |= 1 << 5;

        if (this.checking_disabled) flags |= 1 << 4;

        flags |= this.rcode & 0xf;

        writer.uint16_t(this.id, true);

        writer.uint16_t(flags, true);

        writer.uint16_t(this.questions.length, true);

        writer.uint16_t(this.answers.length, true);

        writer.uint16_t(this.authorities.length, true);

        writer.uint16_t(this.additionals.length, true);

        const index = Name.newCompressionIndex();

        const question_encoder = (question: Question.Type) => {
            if (question instanceof Question) {
                return question.encode(writer, index);
            }

            const {
                name,
                class: klass,
                type,
                qu
            } = question;

            return (new Question(name, type, klass ?? 'IN', qu ?? false)).encode(writer, index);
        };

        const answer_encoder = (answer: Answer.Type) => {
            if (answer instanceof Answer) {
                return answer.encode(writer, index);
            }

            const {
                name,
                class: klass,
                type,
                ttl,
                data,
                flush
            } = answer;

            return (new Answer(name, type, klass ?? 'IN', ttl, data, flush ?? false)).encode(writer, index);
        };

        this.questions.forEach(question_encoder);

        this.answers.forEach(answer_encoder);

        this.authorities.forEach(answer_encoder);

        this.additionals.forEach(answer_encoder);

        return writer.buffer;
    }

    /**
     * Loads the packet from the full list of available properties
     * @param params
     * @protected
     */
    protected load (params: Partial<Packet.Object> = {}) {
        const {
            id,
            type,
            opcode,
            authoritative_answer,
            truncated,
            recursion_desired,
            recursion_available,
            z,
            authentic_data,
            checking_disabled,
            rcode,
            questions,
            answers,
            authorities,
            additionals
        } = params;

        this.id = id ?? 0;
        this.type = type ?? PacketType.Query;
        this.opcode = opcode ?? OpCode.Query;
        this.authoritative_answer = authoritative_answer ?? false;
        this.truncated = truncated ?? false;
        this.recursion_desired = recursion_desired ?? false;
        this.recursion_available = recursion_available ?? false;
        this.z = z ?? false;
        this.authentic_data = authentic_data ?? false;
        this.checking_disabled = checking_disabled ?? false;
        this.rcode = rcode ?? RCode.NoError;
        this.questions = questions ?? [];
        this.answers = answers ?? [];
        this.authorities = authorities ?? [];
        this.additionals = additionals ?? [];
    }
}

export namespace Packet {
    export type Object = {
        /**
         * A 16-bit identifier assigned by the program that generates any kind of query. This
         * identifier is copied to the corresponding reply and can be used by the requester
         * to match up replies to outstanding queries.
         */
        id: number;
        /**
         * A one-bit field that specifies whether this message is a query (0) or a response (1).
         */
        type: PacketType;
        /**
         * A four-bit field that specifies the kind of query in this message. This value is set
         * by the originator of a query and copied into the response.
         */
        opcode: OpCode;
        /**
         * Authoritative Answer - this bit is valid in responses and specifies that the
         * responding name server is an authority for the domain in a question section.
         *
         * Note that the contents of the answer section may have multiple owner names
         * because of aliases. The `AA` bit corresponds to the name which matches the
         * query name, or the first owner name in the answer section.
         */
        authoritative_answer: boolean;
        /**
         * Truncation - specifies that this message was truncated due to a length greater than
         * that permitted on the transmission channel.
         */
        truncated: boolean;
        /**
         * Recursion Desired - this bit may be set in a query and is copied into the response.
         * If `RD` is set, it directs the name server to pursue the query recursively. Recursive
         * query support is optional.
         */
        recursion_desired: boolean;
        /**
         * Recursion Available - this bit is set or cleared in a response and denotes whether
         * recursive query support is available in the name server.
         */
        recursion_available: boolean;
        /**
         * Reserved for future use. Must be zero in all queries and responses.
         */
        z: boolean;
        /**
         * Authentic Data - this one-bit field indicates whether the data in the response
         * has been authenticated by the name server that provided the response.
         */
        authentic_data: boolean;
        /**
         * Checking Disabled - this one-bit field tells the upstream resolvers to skip
         * DNSSEC validation and return the data as-is, regardless of whether the signature
         * validates.
         */
        checking_disabled: boolean;
        /**
         * Response Code - this 4-bit field is set as part of responses.
         */
        rcode: RCode;
        /**
         * The list of questions contained within the message
         */
        questions: Question.Type[];
        /**
         * The list of resource records contained within the message
         */
        answers: Answer.Type[];
        /**
         * The list of server resource records within the message
         */
        authorities: Answer.Type[];
        /**
         * The list of additional resource records contained within the message
         */
        additionals: Answer.Type[];
    }

    export type Type = Packet | Object;
}
