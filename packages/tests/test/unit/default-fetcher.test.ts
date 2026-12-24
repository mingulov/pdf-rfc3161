import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { DefaultFetcher } from "../../../core/src/pki/fetchers/default-fetcher.js";
import { TimestampError, TimestampErrorCode } from "../../../core/src/types.js";
import { getOCSPCircuitState, resetOCSPCircuits } from "../../../core/src/pki/ocsp-client.js";
import { getCRLCircuitState, resetCRLCircuits } from "../../../core/src/pki/crl-client.js";
import { CircuitState } from "../../../core/src/utils/circuit-breaker.js";

const mockFetch = vi.fn();
global.fetch = mockFetch;

// DefaultFetcher uses exponential backoff (`await setTimeout(...)`) between
// retries. Under fake timers those sleeps don't progress until we explicitly
// run pending timers, so retry-aware assertions wrap promises in this helper.
async function expectRejected<T>(promise: Promise<T>): Promise<unknown> {
    const captured = promise.catch((e: unknown) => e);
    await vi.runAllTimersAsync();
    return captured;
}

function okResponse(bytes: Uint8Array): Response {
    return new Response(bytes as BodyInit, { status: 200 });
}

function statusResponse(status: number, statusText: string): Response {
    return new Response("error-body", { status, statusText });
}

function abortRejection(): Error {
    const abortError = new Error("Aborted");
    abortError.name = "AbortError";
    return abortError;
}

interface AttemptInit {
    signal?: AbortSignal;
}

/**
 * Like real fetch: the pending request rejects only when the attempt
 * signal aborts (the owned deadline firing), so "deadline" tests prove
 * deadline state rather than an error name.
 */
function rejectOnAttemptAbort(): void {
    mockFetch.mockImplementation(
        (_url: string, init?: AttemptInit) =>
            new Promise<never>((_resolve, reject) => {
                const signal = init?.signal;
                if (signal?.aborted === true) {
                    reject(abortRejection());
                    return;
                }
                signal?.addEventListener("abort", () => {
                    reject(abortRejection());
                });
            })
    );
}

describe("DefaultFetcher", () => {
    let fetcher: DefaultFetcher;
    let originalFetch: typeof global.fetch;

    beforeEach(() => {
        originalFetch = globalThis.fetch;
        globalThis.fetch = mockFetch;
        vi.clearAllMocks();
        vi.useFakeTimers();
        // Default fetchers share the OCSP/CRL singleton breaker maps (S22),
        // so every case starts from a clean slate.
        resetOCSPCircuits();
        resetCRLCircuits();
        fetcher = new DefaultFetcher();
    });

    afterEach(() => {
        vi.useRealTimers();
        globalThis.fetch = originalFetch;
    });

    describe("fetchOCSP", () => {
        it("should successfully fetch OCSP response on first attempt", async () => {
            const ocspResponse = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00]);
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockResolvedValue(okResponse(ocspResponse));

            const result = await fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest);

            expect(result).toEqual(ocspResponse);
            expect(mockFetch).toHaveBeenCalledTimes(1);
            expect(mockFetch).toHaveBeenCalledWith(
                "http://ocsp.example.com",
                expect.objectContaining({
                    method: "POST",
                    headers: { "Content-Type": "application/ocsp-request" },
                    body: ocspRequest,
                })
            );
        });

        it("should retry on 5xx errors and succeed on second attempt", async () => {
            const ocspResponse = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00]);
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch
                .mockResolvedValueOnce(statusResponse(503, "Service Unavailable"))
                .mockResolvedValueOnce(okResponse(ocspResponse));

            const promise = fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest);
            await vi.runAllTimersAsync();
            const result = await promise;

            expect(result).toEqual(ocspResponse);
            expect(mockFetch).toHaveBeenCalledTimes(2);
        });

        it("should retry on network errors and succeed on third attempt", async () => {
            const ocspResponse = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00]);
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch
                .mockRejectedValueOnce(new Error("Network error"))
                .mockRejectedValueOnce(new Error("Network error"))
                .mockResolvedValueOnce(okResponse(ocspResponse));

            const promise = fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest);
            await vi.runAllTimersAsync();
            const result = await promise;

            expect(result).toEqual(ocspResponse);
            expect(mockFetch).toHaveBeenCalledTimes(3);
        });

        it("should throw TimestampError with NETWORK_ERROR after all retries exhausted", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockRejectedValue(new Error("Network error"));

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);

            expect(mockFetch).toHaveBeenCalledTimes(4); // 1 initial + 3 retries
        });

        it("should fail fast on 4xx HTTP errors without retrying", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockResolvedValue(statusResponse(400, "Bad Request"));

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.NETWORK_ERROR);

            expect(mockFetch).toHaveBeenCalledTimes(1); // Terminal: no retries
        });

        it("should treat 429 as terminal without retrying", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockResolvedValue(statusResponse(429, "Too Many Requests"));

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.NETWORK_ERROR);

            expect(mockFetch).toHaveBeenCalledTimes(1); // Terminal: no retries
        });

        it("should throw TimestampError for empty response body", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockResolvedValue(new Response(new ArrayBuffer(0), { status: 200 }));

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.INVALID_RESPONSE);
            expect(mockFetch).toHaveBeenCalledTimes(1);
        });

        it("should retry 5xx errors and throw after retries exhausted", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockResolvedValue(statusResponse(503, "Service Unavailable"));

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);

            expect(mockFetch).toHaveBeenCalledTimes(4); // All errors are retried
        });

        it("should report TIMEOUT when attempts die on the deadline", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            rejectOnAttemptAbort();

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.TIMEOUT);
        });

        it("should pass through existing TimestampError", async () => {
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);
            const originalError = new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                "Invalid response"
            );

            mockFetch.mockRejectedValue(originalError);

            const error = await expectRejected(
                fetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);
            expect(error).toEqual(originalError);
        });

        it("should use custom maxRetries from constructor", async () => {
            const twoRetriesFetcher = new DefaultFetcher({ maxRetries: 1 });
            const ocspRequest = new Uint8Array([0x01, 0x02, 0x03]);

            mockFetch.mockRejectedValue(new Error("Network error"));

            const error = await expectRejected(
                twoRetriesFetcher.fetchOCSP("http://ocsp.example.com", ocspRequest)
            );
            expect(error).toBeInstanceOf(TimestampError);

            expect(mockFetch).toHaveBeenCalledTimes(2); // 1 initial + 1 retry
        });
    });

    describe("fetchCRL", () => {
        it("should successfully fetch CRL on first attempt", async () => {
            const crlData = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00]);

            mockFetch.mockResolvedValue(okResponse(crlData));

            const result = await fetcher.fetchCRL("http://crl.example.com");

            expect(result).toEqual(crlData);
            expect(mockFetch).toHaveBeenCalledTimes(1);
            expect(mockFetch).toHaveBeenCalledWith(
                "http://crl.example.com",
                expect.objectContaining({
                    method: "GET",
                })
            );
        });

        it("should retry on 5xx errors and succeed on second attempt", async () => {
            const crlData = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00]);

            mockFetch
                .mockResolvedValueOnce(statusResponse(500, "Internal Server Error"))
                .mockResolvedValueOnce(okResponse(crlData));

            const promise = fetcher.fetchCRL("http://crl.example.com");
            await vi.runAllTimersAsync();
            const result = await promise;

            expect(result).toEqual(crlData);
            expect(mockFetch).toHaveBeenCalledTimes(2);
        });

        it("should retry on network errors and succeed on third attempt", async () => {
            const crlData = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00]);

            mockFetch
                .mockRejectedValueOnce(new Error("Network error"))
                .mockRejectedValueOnce(new Error("Network error"))
                .mockResolvedValueOnce(okResponse(crlData));

            const promise = fetcher.fetchCRL("http://crl.example.com");
            await vi.runAllTimersAsync();
            const result = await promise;

            expect(result).toEqual(crlData);
            expect(mockFetch).toHaveBeenCalledTimes(3);
        });

        it("should throw TimestampError with NETWORK_ERROR after all retries exhausted", async () => {
            mockFetch.mockRejectedValue(new Error("Network error"));

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toBeInstanceOf(TimestampError);

            expect(mockFetch).toHaveBeenCalledTimes(4); // 1 initial + 3 retries
        });

        it("should fail fast on 4xx HTTP errors without retrying", async () => {
            mockFetch.mockResolvedValue(statusResponse(404, "Not Found"));

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.NETWORK_ERROR);

            expect(mockFetch).toHaveBeenCalledTimes(1); // Terminal: no retries
        });

        it("should treat 408 as terminal without retrying", async () => {
            mockFetch.mockResolvedValue(statusResponse(408, "Request Timeout"));

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.NETWORK_ERROR);

            expect(mockFetch).toHaveBeenCalledTimes(1); // Terminal: no retries
        });

        it("should throw TimestampError for empty response body", async () => {
            mockFetch.mockResolvedValue(new Response(new ArrayBuffer(0), { status: 200 }));

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.INVALID_RESPONSE);
            expect(mockFetch).toHaveBeenCalledTimes(1);
        });

        it("should retry 5xx errors and throw after retries exhausted", async () => {
            mockFetch.mockResolvedValue(statusResponse(500, "Internal Server Error"));

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toBeInstanceOf(TimestampError);

            expect(mockFetch).toHaveBeenCalledTimes(4); // All errors are retried
        });

        it("should report TIMEOUT when attempts die on the deadline", async () => {
            rejectOnAttemptAbort();

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toBeInstanceOf(TimestampError);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.TIMEOUT);
        });

        it("should include URL in error message after retries exhausted", async () => {
            mockFetch.mockRejectedValue(new Error("Network error"));

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com/test.crl"));
            expect(error).toBeInstanceOf(TimestampError);
            const timestampError = error as TimestampError;
            expect(timestampError.message).toContain("http://crl.example.com/test.crl");
        });

        it("should pass through existing TimestampError", async () => {
            const originalError = new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                "Invalid response"
            );

            mockFetch.mockRejectedValue(originalError);

            const error = await expectRejected(fetcher.fetchCRL("http://crl.example.com"));
            expect(error).toEqual(originalError);
        });

        it("should use custom maxRetries from constructor", async () => {
            const twoRetriesFetcher = new DefaultFetcher({ maxRetries: 1 });

            mockFetch.mockRejectedValue(new Error("Network error"));

            const error = await expectRejected(
                twoRetriesFetcher.fetchCRL("http://crl.example.com")
            );
            expect(error).toBeInstanceOf(TimestampError);

            expect(mockFetch).toHaveBeenCalledTimes(2); // 1 initial + 1 retry
        });
    });

    describe("options", () => {
        const request = new Uint8Array([0x01, 0x02, 0x03]);

        it.each([
            ["OCSP", (f: DefaultFetcher) => f.fetchOCSP("http://ocsp.example.com", request)],
            ["CRL", (f: DefaultFetcher) => f.fetchCRL("http://crl.example.com")],
        ])("waits 0.5, 1 and 2 seconds between %s attempts", async (_name, fetchOnce) => {
            const attempts: number[] = [];
            const start = Date.now();
            mockFetch.mockImplementation(() => {
                attempts.push(Date.now() - start);
                return Promise.reject(new Error("Network error"));
            });

            await expectRejected(fetchOnce(new DefaultFetcher({ maxRetries: 3 })));
            expect(attempts).toEqual([0, 500, 1500, 3500]);
        });

        it.each([
            ["OCSP", (f: DefaultFetcher) => f.fetchOCSP("http://ocsp.example.com", request)],
            ["CRL", (f: DefaultFetcher) => f.fetchCRL("http://crl.example.com")],
        ])("gives up on a silent %s server exactly at the timeout", async (_name, fetchOnce) => {
            rejectOnAttemptAbort();
            let error: unknown;
            void fetchOnce(new DefaultFetcher({ timeout: 100, maxRetries: 0 })).catch(
                (reason: unknown) => {
                    error = reason;
                }
            );
            await vi.advanceTimersByTimeAsync(99);
            expect(error).toBeUndefined();
            await vi.advanceTimersByTimeAsync(1);
            expect((error as TimestampError).code).toBe(TimestampErrorCode.TIMEOUT);
        });
    });

    describe("shared transport policy (T08/S22)", () => {
        it("reuses the OCSP singleton breaker map with default options", async () => {
            const url = "http://ocsp.t08-delegation.example.com/";
            const request = new Uint8Array([0x01, 0x02, 0x03]);
            mockFetch.mockRejectedValue(new Error("Network error"));

            for (let call = 0; call < 3; call++) {
                await expectRejected(fetcher.fetchOCSP(url, request));
            }

            expect(getOCSPCircuitState(url)).toBe(CircuitState.OPEN);
            // The CRL service map is independent of the OCSP service map.
            expect(getCRLCircuitState(url)).toBeUndefined();
            const fetchesBeforeOpen = mockFetch.mock.calls.length;
            const fourth = await expectRejected(fetcher.fetchOCSP(url, request));
            expect((fourth as TimestampError).code).toBe(TimestampErrorCode.CIRCUIT_OPEN);
            expect(mockFetch.mock.calls.length).toBe(fetchesBeforeOpen);
        });

        it("reuses the CRL singleton breaker map with default options", async () => {
            const url = "http://crl.t08-delegation.example.com/ca.crl";
            mockFetch.mockRejectedValue(new Error("Network error"));

            for (let call = 0; call < 3; call++) {
                await expectRejected(fetcher.fetchCRL(url));
            }

            expect(getCRLCircuitState(url)).toBe(CircuitState.OPEN);
            // The OCSP service map is independent of the CRL service map.
            expect(getOCSPCircuitState(url)).toBeUndefined();
            const fetchesBeforeOpen = mockFetch.mock.calls.length;
            const fourth = await expectRejected(fetcher.fetchCRL(url));
            expect((fourth as TimestampError).code).toBe(TimestampErrorCode.CIRCUIT_OPEN);
            expect(mockFetch.mock.calls.length).toBe(fetchesBeforeOpen);
        });
    });

    describe("shared transport policy with explicit options", () => {
        it("reuses the OCSP singleton breaker map with explicit timeout/retries", async () => {
            const custom = new DefaultFetcher({ timeout: 100, maxRetries: 0 });
            const url = "http://ocsp.custom-breaker.example.com/";
            const request = new Uint8Array([0x01, 0x02, 0x03]);
            mockFetch.mockRejectedValue(new Error("Network error"));

            for (let call = 0; call < 3; call++) {
                await expectRejected(custom.fetchOCSP(url, request));
            }

            expect(getOCSPCircuitState(url)).toBe(CircuitState.OPEN);
            const fetchesBeforeOpen = mockFetch.mock.calls.length;
            const fourth = await expectRejected(custom.fetchOCSP(url, request));
            expect((fourth as TimestampError).code).toBe(TimestampErrorCode.CIRCUIT_OPEN);
            expect(mockFetch.mock.calls.length).toBe(fetchesBeforeOpen);
        });

        it("reuses the CRL singleton breaker map with explicit timeout/retries", async () => {
            const custom = new DefaultFetcher({ timeout: 100, maxRetries: 0 });
            const url = "http://crl.custom-breaker.example.com/ca.crl";
            mockFetch.mockRejectedValue(new Error("Network error"));

            for (let call = 0; call < 3; call++) {
                await expectRejected(custom.fetchCRL(url));
            }

            expect(getCRLCircuitState(url)).toBe(CircuitState.OPEN);
            const fetchesBeforeOpen = mockFetch.mock.calls.length;
            const fourth = await expectRejected(custom.fetchCRL(url));
            expect((fourth as TimestampError).code).toBe(TimestampErrorCode.CIRCUIT_OPEN);
            expect(mockFetch.mock.calls.length).toBe(fetchesBeforeOpen);
        });
    });
});
