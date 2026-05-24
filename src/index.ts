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

import { Query, Question, Response, PacketType } from './types';
import { Socket } from 'net';
import { connect as tlsConnect, type ConnectionOptions as TLSConnectionOptions, type TLSSocket } from 'tls';
import { request as httpsRequest } from 'https';
import { createSocket } from 'dgram';
import { randomInt } from 'crypto';
import { Address4, Address6 } from 'ip-address';
import { Reader, Writer } from '@gibme/bytepack';
import { DNS_MAX_TCP_MESSAGE_LENGTH, ValidationErrors } from './constants/validation';
import { questionsMatch } from './utils/validation';

export * from './types';
export * from './encoders';
export * from './constants/validation';
export * from './utils/validation';

/**
 * Generates a uniformly random 16-bit DNS transaction ID using a CSPRNG,
 * per RFC 5452 §9.2. The full [0, 65535] range is reachable.
 *
 * Used by {@link lookup} for UDP, TCP, and DoT queries. DoH queries use a
 * fixed ID of 0 per RFC 8484 §4.1 (HTTP correlates the request and response,
 * so a varying DNS ID would only fragment downstream HTTP caches); see the
 * DoH branch in `lookup()` for that path.
 */
export const generateTransactionId = (): number => randomInt(0, 65536);

/** RFC 8484 §6 media type for DNS-over-HTTPS messages. */
export const DNS_MESSAGE_CONTENT_TYPE = 'application/dns-message';

const deriveServername = (host: string, override?: string): string | undefined => {
    if (override !== undefined) return override;

    if (Address4.isValid(host) || Address6.isValid(host)) return undefined;

    return host;
};

/**
 * Transport protocols supported by {@link lookup}.
 *
 * - `udp`: classic DNS over UDP (RFC 1035). Automatically retries via TCP
 *   when the response has the truncated bit set.
 * - `tcp`: DNS over TCP with the standard 16-bit length prefix (RFC 1035 §4.2.2).
 * - `dot`: DNS over TLS (RFC 7858). Same length-prefixed framing as TCP,
 *   tunnelled inside a TLS connection (default port 853).
 * - `doh`: DNS over HTTPS (RFC 8484). Either POST or GET against a
 *   URL with `Content-Type: application/dns-message`.
 */
export type Transport = 'udp' | 'tcp' | 'dot' | 'doh';

const DEFAULT_PORTS: Record<Transport, number> = {
    udp: 53,
    tcp: 53,
    dot: 853,
    doh: 443
};

/**
 * Performs a DNS lookup of the supplied Questions.
 *
 * Default transport (`udp`) automatically switches to TCP if a UDP response
 * has the truncated bit set, preserving the historical behavior of this
 * function. `tcp`, `dot`, and `doh` transports are used directly without
 * fallback.
 *
 * The `dot` and `doh` transports both use Node's strict PKIX profile with
 * `rejectUnauthorized: true` set explicitly so that the
 * `NODE_TLS_REJECT_UNAUTHORIZED=0` environment variable cannot silently
 * downgrade either transport to an unauthenticated connection. To configure
 * additional TLS material (e.g. a custom CA bundle or pinned certificate)
 * supply `tlsOptions`; connection-derived fields (`host`/`hostname`, `port`,
 * `path`, `servername`, `ALPNProtocols`, headers, method) are always
 * controlled by `lookup` and ignore overrides from `tlsOptions`. Callers
 * that need to opt out of strict validation may set
 * `tlsOptions: { rejectUnauthorized: false }` explicitly.
 *
 * The `doh` transport additionally requires that `url` (or the URL derived
 * from `host`/`port`) use the `https://` scheme per RFC 8484 §5.
 *
 * The supplied `options` object is treated as read-only; lookup builds an
 * internal copy so that concurrent invocations sharing the same options
 * object do not race.
 *
 * @param questions
 * @param options
 */
export const lookup = async (
    questions: Question.Type | Question.Type[],
    options: Partial<{
        /** Nameserver address. IP for udp/tcp/dot; hostname or URL for doh. */
        host: string;
        /**
         * Nameserver port. Defaults: 53 (udp/tcp), 853 (dot), 443 (doh).
         */
        port: number;
        /**
         * Per-call timeout in milliseconds (applies independently to each
         * underlying transport attempt, e.g. UDP and the TCP retry).
         */
        timeout: number;
        /** Transport protocol; defaults to `udp`. */
        transport: Transport;
        /**
         * SNI / TLS server name for `dot`. Defaults to `host` if it is a
         * hostname (i.e. not an IP literal); required when `host` is an IP.
         */
        servername: string;
        /**
         * Full DoH endpoint URL (e.g. `https://1.1.1.1/dns-query`). When
         * omitted, the URL is built as `https://${host}:${port}/dns-query`.
         */
        url: string;
        /** HTTP method for DoH; defaults to `POST`. */
        method: 'GET' | 'POST';
        /**
         * Additional TLS options for `dot` and `doh` (e.g. `ca`, `cert`,
         * `key`, `rejectUnauthorized`, SPKI pinning). `rejectUnauthorized`
         * defaults to `true`. Connection-derived fields are always
         * controlled by `lookup`.
         */
        tlsOptions: TLSConnectionOptions;
    }> = {}
): Promise<[Response | undefined, Error | undefined]> => {
    if (Array.isArray(questions) && questions.length === 0) {
        throw new Error('lookup requires at least one question');
    }

    const transport: Transport = options.transport ?? 'udp';

    const opts = {
        host: options.host ?? '1.1.1.1',
        transport,
        timeout: options.timeout ?? 2000,
        port: options.port ?? DEFAULT_PORTS[transport],
        servername: options.servername,
        url: options.url,
        method: options.method,
        tlsOptions: options.tlsOptions
    };

    if (opts.transport === 'udp' || opts.transport === 'tcp' || opts.transport === 'dot') {
        if (!Address4.isValid(opts.host) && !Address6.isValid(opts.host) && opts.transport !== 'dot') {
            throw new Error('Host is not a valid IPv4 or IPv6 address');
        }
    }

    const udp_type = Address4.isValid(opts.host)
        ? 'udp4'
        : Address6.isValid(opts.host)
            ? 'udp6'
            : undefined;

    if (opts.transport === 'udp' && !udp_type) {
        throw new Error('Host is not a valid IPv4 or IPv6 address');
    }

    /**
     * Sends the query via UDP.
     *
     * Per RFC 5452 §9.1, packets that fail any of the response-matching
     * criteria (source addr/port, ID, question section) MUST be considered
     * invalid. Invalid packets are dropped silently and the socket keeps
     * listening for a conforming response until the timeout fires, rather
     * than surfacing the first non-matching reply on the wire.
     *
     * @param outgoing
     */
    const send_via_udp = async (
        outgoing: Query
    ): Promise<Response | Error> => new Promise(resolve => {
        const socket = createSocket(udp_type!);

        const expectedHost = Address4.isValid(opts.host)
            ? new Address4(opts.host).correctForm()
            : new Address6(opts.host).correctForm();

        const timeout = setTimeout(() => {
            socket.removeAllListeners();
            socket.close();
            return resolve(new Error('Request timed out.'));
        }, opts.timeout);

        const cleanup = () => {
            clearTimeout(timeout);
            socket.removeAllListeners();
            socket.close();
        };

        socket.on('error', error => {
            cleanup();
            return resolve(error);
        });

        socket.on('message', (buffer, rinfo) => {
            if (rinfo.port !== opts.port) return;

            if (rinfo.address !== expectedHost) {
                const actualHost = rinfo.family === 'IPv4'
                    ? new Address4(rinfo.address).correctForm()
                    : new Address6(rinfo.address).correctForm();

                if (actualHost !== expectedHost) return;
            }

            let message: Response;

            try {
                message = new Response(buffer);
            } catch {
                return;
            }

            // RFC 1035 §4.1.1: a response MUST have QR=1; reject query-shaped
            // messages so a sender cannot pass off a query as a response.
            if (message.type !== PacketType.Response) return;
            if (message.id !== outgoing.id) return;
            if (!questionsMatch(outgoing.questions, message.questions)) return;

            cleanup();
            return resolve(message);
        });

        socket.send(outgoing.buffer, opts.port, opts.host);
    });

    /**
     * Reads a length-prefixed DNS message off a TCP-style stream socket.
     * Shared by plain TCP and DoT. Drives off the socket's `data` events
     * (one tick per chunk) to avoid wall-clock polling latency.
     */
    const read_length_prefixed = (
        outgoing: Query,
        socket: Socket | TLSSocket,
        cleanup: () => void,
        resolve: (value: Response | Error) => void,
        reader: Reader
    ): void => {
        let length = 0;
        let settled = false;

        const finalize = (value: Response | Error): void => {
            if (settled) return;

            settled = true;
            socket.off('data', tick);
            cleanup();
            resolve(value);
        };

        const tick = (): void => {
            if (settled || socket.closed) return;

            if (length === 0 && reader.unreadBytes >= 2) {
                length = reader.uint16_t(true).toJSNumber();

                if (length > DNS_MAX_TCP_MESSAGE_LENGTH) {
                    return finalize(new Error(ValidationErrors.TCP_MESSAGE_TOO_LONG(length)));
                }
            }

            if (length !== 0 && reader.unreadBytes >= length) {
                const buffer = reader.bytes(length);

                try {
                    const message = new Response(buffer);

                    if (message.type !== PacketType.Response) {
                        return finalize(new Error(ValidationErrors.INVALID_RESPONSE_QR()));
                    }

                    if (message.id !== outgoing.id) {
                        return finalize(new Error(
                            ValidationErrors.INVALID_RESPONSE_ID(outgoing.id, message.id)));
                    }

                    if (!questionsMatch(outgoing.questions, message.questions)) {
                        return finalize(new Error(ValidationErrors.QUESTION_SECTION_MISMATCH()));
                    }

                    return finalize(message);
                } catch {
                    return finalize(new Error(ValidationErrors.MALFORMED_RESPONSE()));
                }
            }
        };

        socket.on('data', tick);

        // The reader receives data via `socket.pipe(reader)` set up by the caller,
        // so by the time we attach our listener some bytes may already be buffered.
        tick();
    };

    /**
     * Sends the query via TCP
     * @param outgoing
     */
    const send_via_tcp = async (
        outgoing: Query
    ): Promise<Response | Error> => new Promise(resolve => {
        const reader = new Reader();
        const socket = new Socket();

        const timeout = setTimeout(() => {
            socket.removeAllListeners();
            socket.destroy();
            return resolve(new Error('Request timed out.'));
        }, opts.timeout);

        const cleanup = () => {
            clearTimeout(timeout);
            socket.removeAllListeners();
            socket.destroy();
        };

        socket.setTimeout(opts.timeout)
            .on('error', error => {
                cleanup();
                return resolve(error);
            }).on('timeout', () => {
                cleanup();
                return resolve(new Error('Request timed out.'));
            }).connect({
                host: opts.host,
                port: opts.port
            }, () => {
                const message = outgoing.buffer;
                const writer = new Writer();
                writer.uint16_t(message.length, true);
                writer.bytes(message);
                socket.write(writer.buffer);
            }).pipe(reader);

        read_length_prefixed(outgoing, socket, cleanup, resolve, reader);
    });

    /**
     * Sends the query via DNS over TLS (RFC 7858)
     * @param outgoing
     */
    const send_via_dot = async (
        outgoing: Query
    ): Promise<Response | Error> => new Promise(resolve => {
        const reader = new Reader();

        // RFC 8310 §8.1 (Authentication Based on PKIX Certificate) strict
        // profile: rejectUnauthorized: true is set explicitly so the standard
        // Node PKIX path validation runs and NODE_TLS_REJECT_UNAUTHORIZED=0
        // cannot silently downgrade DoT. RFC 7858 itself permits an
        // opportunistic profile; this library opts into the stricter RFC
        // 8310 profile by default. Connection-level fields are set last so
        // user-supplied tlsOptions cannot override them by accident;
        // rejectUnauthorized may be opted out of explicitly via tlsOptions.
        const tlsArgs: TLSConnectionOptions = {
            rejectUnauthorized: true,
            ...(opts.tlsOptions ?? {}),
            host: opts.host,
            port: opts.port,
            servername: deriveServername(opts.host, opts.servername),
            ALPNProtocols: ['dot']
        };

        const socket: TLSSocket = tlsConnect(tlsArgs);

        const timeout = setTimeout(() => {
            socket.removeAllListeners();
            socket.destroy();
            return resolve(new Error('Request timed out.'));
        }, opts.timeout);

        const cleanup = () => {
            clearTimeout(timeout);
            socket.removeAllListeners();
            socket.destroy();
        };

        socket.setTimeout(opts.timeout);

        socket.on('error', error => {
            cleanup();
            return resolve(error);
        }).on('timeout', () => {
            cleanup();
            return resolve(new Error('Request timed out.'));
        }).on('secureConnect', () => {
            const message = outgoing.buffer;
            const writer = new Writer();
            writer.uint16_t(message.length, true);
            writer.bytes(message);
            socket.write(writer.buffer);
        });

        socket.pipe(reader);

        read_length_prefixed(outgoing, socket, cleanup, resolve, reader);
    });

    /**
     * Sends the query via DNS over HTTPS (RFC 8484)
     * @param outgoing
     */
    const send_via_doh = async (
        outgoing: Query
    ): Promise<Response | Error> => new Promise(resolve => {
        const method = opts.method ?? 'POST';
        const message = outgoing.buffer;

        let endpoint: URL;

        try {
            if (opts.url) {
                endpoint = new URL(opts.url);
            } else {
                const isIpv6 = Address6.isValid(opts.host);
                const hostPart = isIpv6 ? `[${opts.host}]` : opts.host;

                endpoint = new URL(`https://${hostPart}:${opts.port}/dns-query`);
            }
        } catch (error) {
            return resolve(error instanceof Error ? error : new Error(String(error)));
        }

        // RFC 8484 §5: "This protocol MUST be used with the https URI scheme."
        if (endpoint.protocol !== 'https:') {
            return resolve(new Error(
                'DoH URL must use https:// scheme per RFC 8484 §5 ' +
                `(got "${endpoint.protocol}")`));
        }

        if (method === 'GET') {
            endpoint.searchParams.set('dns', message.toString('base64url'));
        }

        const headers: Record<string, string | number> = {
            accept: DNS_MESSAGE_CONTENT_TYPE
        };

        if (method === 'POST') {
            headers['content-type'] = DNS_MESSAGE_CONTENT_TYPE;
            headers['content-length'] = message.length;
        }

        // RFC 8484 §5 mandates the https:// scheme; that in turn invokes the
        // standard Web PKI profile (RFC 2818 / RFC 6125). rejectUnauthorized:
        // true is set explicitly so NODE_TLS_REJECT_UNAUTHORIZED=0 cannot
        // silently downgrade DoH. Connection-derived fields are set last so
        // user-supplied tlsOptions cannot override them by accident;
        // rejectUnauthorized may be opted out of explicitly via tlsOptions.
        const requestOptions = {
            rejectUnauthorized: true,
            ...(opts.tlsOptions ?? {}),
            method,
            hostname: endpoint.hostname,
            port: endpoint.port || 443,
            path: `${endpoint.pathname}${endpoint.search}`,
            servername: deriveServername(endpoint.hostname, opts.servername),
            headers
        };

        const req = httpsRequest(requestOptions, res => {
            // RFC 8484 §4.2.1: any 2xx is a valid DNS response. The status
            // check runs ahead of the content-type check because non-2xx
            // responses do not carry DNS bodies, so reporting the status
            // is more informative than a content-type mismatch downstream.
            if (
                res.statusCode === undefined ||
                res.statusCode < 200 ||
                res.statusCode >= 300
            ) {
                req.destroy();
                return resolve(new Error(
                    `DoH response status ${res.statusCode} (expected 2xx)`));
            }

            // RFC 8484 §6: media type is exactly "application/dns-message".
            // Strip any RFC 7231 §3.1.1.5 parameters (e.g. "; charset=utf-8")
            // before exact-matching so subtype-prefix collisions like
            // "application/dns-message-fake" are rejected.
            const rawContentType = (res.headers['content-type'] ?? '').toLowerCase();
            const contentType = rawContentType.split(';')[0].trim();

            if (contentType !== DNS_MESSAGE_CONTENT_TYPE) {
                req.destroy();
                return resolve(new Error(
                    `DoH response has unexpected content-type "${rawContentType}" ` +
                    `(expected ${DNS_MESSAGE_CONTENT_TYPE})`));
            }

            const chunks: Buffer[] = [];
            let totalLength = 0;

            res.on('data', (chunk: Buffer) => {
                totalLength += chunk.length;

                if (totalLength > DNS_MAX_TCP_MESSAGE_LENGTH) {
                    req.destroy();
                    return resolve(new Error(ValidationErrors.TCP_MESSAGE_TOO_LONG(totalLength)));
                }

                chunks.push(chunk);
            });

            res.on('end', () => {
                const buffer = Buffer.concat(chunks, totalLength);

                try {
                    const decoded = new Response(buffer);

                    if (decoded.type !== PacketType.Response) {
                        return resolve(new Error(ValidationErrors.INVALID_RESPONSE_QR()));
                    }

                    if (decoded.id !== outgoing.id) {
                        return resolve(new Error(
                            ValidationErrors.INVALID_RESPONSE_ID(outgoing.id, decoded.id)));
                    }

                    if (!questionsMatch(outgoing.questions, decoded.questions)) {
                        return resolve(new Error(ValidationErrors.QUESTION_SECTION_MISMATCH()));
                    }

                    return resolve(decoded);
                } catch {
                    return resolve(new Error(ValidationErrors.MALFORMED_RESPONSE()));
                }
            });

            res.on('error', error => resolve(error));
        });

        const timeout = setTimeout(() => {
            req.destroy();
            return resolve(new Error('Request timed out.'));
        }, opts.timeout);

        req.on('error', error => {
            clearTimeout(timeout);
            return resolve(error);
        });

        req.on('close', () => clearTimeout(timeout));

        if (method === 'POST') {
            req.write(message);
        }

        req.end();
    });

    // RFC 8484 §4.1: DoH clients SHOULD use a DNS ID of 0 in every request,
    // because HTTP correlates the request and response and a varying DNS ID
    // would only fragment downstream HTTP caches. UDP/TCP/DoT continue to use
    // the RFC 5452 §9.2 CSPRNG ID.
    const query = new Query({
        id: opts.transport === 'doh' ? 0 : generateTransactionId(),
        questions: Array.isArray(questions) ? questions : [questions]
    });

    let reply: Response | Error;

    switch (opts.transport) {
        case 'tcp':
            reply = await send_via_tcp(query);
            break;
        case 'dot':
            reply = await send_via_dot(query);
            break;
        case 'doh':
            reply = await send_via_doh(query);
            break;
        case 'udp':
        default:
            reply = await send_via_udp(query);

            if (reply instanceof Response && reply.truncated) {
                reply = await send_via_tcp(query);
            }

            break;
    }

    if (reply instanceof Error) {
        return [undefined, reply];
    }

    return [reply, undefined];
};
