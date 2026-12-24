import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
    archiveTimestamp,
    extractTimestamps,
    sendTimestampRequest,
    timestampPdf,
    timestampPdfMultiple,
    TimestampSession,
    type TimestampOptions,
} from "pdf-rfc3161";
import { completeLTVData, getDSSInfo } from "../../../core/src/pdf/ltv.js";
import { DefaultFetcher } from "../../../core/src/pki/fetchers/default-fetcher.js";
import { resetCRLCircuits } from "../../../core/src/pki/crl-client.js";
import {
    createRFC3161TokenFixtureFromRequest,
    type RFC3161TokenFixtureOptions,
} from "../fixtures/rfc3161-token.js";
import { createSignedCRL, createTestCA } from "../fixtures/signed-revocation-material.js";
import { acrobatProblems } from "../utils/acrobat-rules.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

const CRL_URL = "http://crl.mock.test/tsa.crl";
const tsa = { url: "https://timestamp.mock.test/", retry: 0 };
const secondTsa = { url: "https://second.mock.test/", retry: 0 };
const thirdTsa = { url: "https://third.mock.test/", retry: 0 };

type Answer = RFC3161TokenFixtureOptions | "hangs" | "http-503" | "offline";

/** A network with one CRL server and TSAs, whose answers can be set per address. */
class Network {
    readonly requests: string[] = [];
    /** Runs before each answer. */
    before: ((url: string) => void) | undefined;

    constructor(
        private readonly crl: Uint8Array,
        private readonly answers: Record<string, Answer[]> = {}
    ) {}

    readonly fetch = vi.fn<typeof fetch>(async (input, init) => {
        const url = input instanceof Request ? input.url : input.toString();
        this.requests.push(url);
        this.before?.(url);
        const answer = this.answers[url]?.shift() ?? { issuedByRoot: true, crlUrl: CRL_URL };
        const signal = init?.signal;
        if (answer === "hangs") {
            return new Promise((_, reject) => {
                signal?.addEventListener("abort", () => {
                    reject(new DOMException("This operation was aborted", "AbortError"));
                });
            });
        }
        if (answer === "http-503") return new Response("busy", { status: 503 });
        if (answer === "offline") {
            const reason = new Error("getaddrinfo ENOTFOUND timestamp.mock.test");
            throw new TypeError("fetch failed", { cause: reason });
        }
        if (url === CRL_URL) return new Response(new Uint8Array(this.crl).buffer);
        if (url.includes("ocsp")) return new Response("", { status: 404 });
        const request = new Uint8Array(init?.body as ArrayBuffer);
        const { response } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
            ...answer,
        });
        return new Response(new Uint8Array(response).buffer, {
            headers: { "content-type": "application/timestamp-reply" },
        });
    });
}

const refusal: Answer = { status: 2, includeToken: false, statusString: "quota exceeded" };

let pdf: Uint8Array;
let crl: Uint8Array;
const globalFetch = vi.fn<typeof fetch>();

const network = (answers?: Record<string, Answer[]>) => new Network(crl, answers);

beforeAll(async () => {
    pdf = await makeInput(false);
    crl = await createSignedCRL(await createTestCA("CRL issuer"), {
        thisUpdate: new Date("2026-08-01"),
        nextUpdate: new Date("2026-09-01"),
    });
});
beforeEach(() => {
    globalFetch.mockReset().mockRejectedValue(new Error("the global fetch was used"));
    vi.stubGlobal("fetch", globalFetch);
});
afterEach(() => {
    vi.unstubAllGlobals();
    resetCRLCircuits();
});

describe("an own fetch", () => {
    it("sends all requests, the downloads of LTV data included", async () => {
        const { fetch, requests } = network();

        const result = await timestampPdf({ pdf, tsa, fetch, enableLTV: true });

        expect(requests).toEqual([tsa.url, CRL_URL, tsa.url]);
        expect(globalFetch).not.toHaveBeenCalled();
        expect(await getDSSInfo(result.pdf)).toMatchObject({ crls: 1 });
    });

    it("is called without the options object as receiver", async () => {
        const receivers: unknown[] = [];
        const { fetch } = network();
        await timestampPdf({
            pdf,
            tsa,
            enableLTV: false,
            async fetch(this: unknown, ...request: Parameters<typeof globalThis.fetch>) {
                receivers.push(this);
                return fetch(...request);
            },
        });
        // Browsers refuse a native fetch with a foreign receiver.
        expect(receivers).toEqual([undefined]);
    });

    it("works for timestampPdfMultiple, archiveTimestamp, sessions and single requests", async () => {
        const { fetch, requests } = network();

        await timestampPdfMultiple({ pdf, tsaList: [tsa, secondTsa], fetch, enableLTV: true });
        await archiveTimestamp({
            pdf: (await timestampPdf({ pdf, tsa, fetch, enableLTV: false })).pdf,
            tsa,
            fetch,
        });
        const session = new TimestampSession(pdf);
        const request = (await session.createTimestampRequest()).request;
        await session.addLTVData(await sendTimestampRequest(request, tsa, { fetch }), { fetch });

        expect(requests.filter((url) => url === CRL_URL)).toHaveLength(4);
        expect(globalFetch).not.toHaveBeenCalled();
    });

    it.each([{}, { timeout: 1000 }])("is used by DefaultFetcher with %o", async (options) => {
        const { fetch } = network();
        const fetcher = new DefaultFetcher({ ...options, fetch });

        await expect(fetcher.fetchCRL(CRL_URL)).resolves.toEqual(crl);
        await expect(
            fetcher.fetchOCSP("http://ocsp.mock.test/", Uint8Array.of(1))
        ).rejects.toMatchObject({ code: "NETWORK_ERROR" });
        expect(globalFetch).not.toHaveBeenCalled();
    });
});

describe("a cancel signal", () => {
    const reason = new Error("the user closed the dialog");

    it("stops before anything is sent", async () => {
        const { fetch, requests } = network();
        const options = { pdf, tsa, fetch, signal: AbortSignal.abort(reason) };

        await expect(timestampPdf(options)).rejects.toBe(reason);
        await expect(timestampPdfMultiple({ ...options, tsaList: [tsa] })).rejects.toBe(reason);
        await expect(archiveTimestamp(options)).rejects.toBe(reason);
        expect(requests).toEqual([]);
    });

    it.each<[string, string, Partial<TimestampOptions>]>([
        ["a TSA request", tsa.url, {}],
        ["the measuring request", tsa.url, { enableLTV: false, optimizePlaceholder: true }],
        ["a download of LTV data", CRL_URL, {}],
        ["a request with other TSAs left", tsa.url, { fallbackTsas: [secondTsa] }],
    ])("stops %s, without another request", async (_, url, options) => {
        const { fetch, requests } = network({ [url]: ["hangs"] });
        const controller = new AbortController();
        const pending = timestampPdf({
            pdf,
            tsa: { ...tsa, retry: 3, retryDelay: 1 },
            fetch,
            signal: controller.signal,
            ...options,
            enableLTV: true,
        });
        await vi.waitFor(
            () => {
                expect(requests).toContain(url);
            },
            { timeout: 20_000 } // The default of 1 s is not enough on a busy computer.
        );
        controller.abort(reason);

        await expect(pending).rejects.toBe(reason);
        expect(requests.at(-1)).toBe(url);
        expect(requests.filter((sent) => sent === url)).toHaveLength(1);
    });

    it("stops completeLTVData with the reason instead of a partial result", async () => {
        const { fetch } = network();
        const empty = { certificates: [], crls: [], ocspResponses: [] };
        await expect(
            completeLTVData(empty, { fetch, signal: AbortSignal.abort(reason) })
        ).rejects.toBe(reason);
    });
});

describe("a time limit for the whole operation", () => {
    it("ends all attempts and TSAs together", async () => {
        const { fetch, requests } = network({ [tsa.url]: ["hangs"] });
        const started = performance.now();

        await expect(
            timestampPdf({
                pdf,
                tsa: { ...tsa, retry: 3 },
                fallbackTsas: [secondTsa],
                fetch,
                totalTimeout: 100,
                enableLTV: true,
            })
        ).rejects.toMatchObject({
            code: "TIMEOUT",
            message: expect.stringContaining("time limit of 100 ms") as string,
        });
        expect(performance.now() - started).toBeLessThan(5000);
        expect(requests).toEqual([tsa.url]);
    });

    it.each([
        ["the download of LTV data", { [CRL_URL]: ["hangs"] }],
        ["the second TSA request", { [tsa.url]: [{}, "hangs"] }],
    ] as [string, Record<string, Answer[]>][])(
        "keeps the first timestamp when %s takes too long",
        async (_, answers) => {
            const { fetch } = network(answers);
            const result = await timestampPdf({
                pdf,
                tsa,
                fetch,
                totalTimeout: 1000,
                enableLTV: true,
            });

            expect(await extractTimestamps(result.pdf)).toHaveLength(1);
            expect(await acrobatProblems(result.pdf)).toEqual([]);
            expect(result.ltvData).toBeUndefined();
            expect(result.ltvErrors?.at(-1)).toMatch(/^LTV data was not embedded: .*time limit/);
        }
    );

    it.each([0, -1, NaN, 2 ** 31])("refuses %d", async (totalTimeout) => {
        const { fetch, requests } = network();
        await expect(
            timestampPdf({ pdf, tsa, fetch, totalTimeout, enableLTV: true })
        ).rejects.toMatchObject({
            code: "INVALID_ARGUMENT",
        });
        expect(requests).toEqual([]);
    });
});

describe("fallback TSAs", () => {
    it.each<[string, Answer, string]>([
        ["is unavailable", "http-503", "NETWORK_ERROR"],
        ["refuses the request", refusal, "TSA_ERROR"],
        ["sends a timestamp for another document", { imprint: "mismatch" }, "VERIFICATION_FAILED"],
    ])("are used when the first one %s", async (_, answer, code) => {
        const { fetch } = network({ [tsa.url]: [answer] });
        const result = await timestampPdf({
            pdf,
            tsa,
            fallbackTsas: [secondTsa],
            fetch,
            enableLTV: true,
        });

        expect(await acrobatProblems(result.pdf)).toEqual([]);
        expect(await extractTimestamps(result.pdf)).toHaveLength(1);
        expect(result.ltvData).toBeDefined();
        expect(result.tsaErrors).toMatchObject([{ url: tsa.url, error: { code } }]);
    });

    it("are not asked when the first one works", async () => {
        const { fetch, requests } = network();
        const result = await timestampPdf({
            pdf,
            tsa,
            fallbackTsas: [secondTsa],
            fetch,
            enableLTV: true,
        });

        expect(requests).not.toContain(secondTsa.url);
        expect(result).not.toHaveProperty("tsaErrors");
    });

    it("are not asked for an error in the PDF", async () => {
        const { fetch, requests } = network();
        await expect(
            timestampPdf({
                pdf: pdf.subarray(0, 99),
                tsa,
                fallbackTsas: [secondTsa],
                fetch,
                enableLTV: true,
            })
        ).rejects.toMatchObject({ code: "PDF_ERROR" });
        expect(requests).toEqual([]);
    });

    it("complete what the first one could not finish", async () => {
        const { fetch } = network({ [tsa.url]: [{}, "http-503"] });
        const result = await timestampPdf({
            pdf,
            tsa,
            fallbackTsas: [secondTsa],
            fetch,
            enableLTV: true,
        });

        expect(result.ltvData).toBeDefined();
        expect(await extractTimestamps(result.pdf)).toHaveLength(1);
        expect(result.tsaErrors).toMatchObject([{ url: tsa.url }]);
    });

    it("do not cost the timestamp that the first one has sent", async () => {
        const { fetch } = network({
            [tsa.url]: [{}, "http-503"],
            [secondTsa.url]: ["http-503"],
        });
        const result = await timestampPdf({
            pdf,
            tsa,
            fallbackTsas: [secondTsa],
            fetch,
            enableLTV: true,
        });

        expect(await extractTimestamps(result.pdf)).toHaveLength(1);
        expect(result.ltvData).toBeUndefined();
        expect(result.tsaErrors).toMatchObject([{ url: tsa.url }, { url: secondTsa.url }]);
    });

    it("are all named when none of them works", async () => {
        const { fetch } = network({ [tsa.url]: ["offline"], [secondTsa.url]: [refusal] });
        const error: unknown = await timestampPdf({
            pdf,
            tsa: { ...tsa, url: `${tsa.url}?key=SECRET` },
            fallbackTsas: [secondTsa],
            fetch: (url, init) => fetch((url as string).split("?")[0] ?? "", init),
            enableLTV: true,
        }).catch((reason: unknown) => reason);

        expect(error).toMatchObject({
            code: "NETWORK_ERROR",
            message: expect.stringMatching(
                /^No TSA returned a timestamp: https:\/\/timestamp\.mock\.test\/: .*ENOTFOUND.*; https:\/\/second\.mock\.test\/: .*quota exceeded/
            ) as string,
        });
        expect(String(error)).not.toContain("SECRET");
    });

    it("work for archiveTimestamp", async () => {
        const { fetch } = network({ [tsa.url]: ["http-503"] });
        const signed = await timestampPdf({ pdf, tsa: thirdTsa, fetch, enableLTV: false });
        const result = await archiveTimestamp({
            pdf: signed.pdf,
            tsa,
            fallbackTsas: [secondTsa],
            fetch,
        });
        expect(await extractTimestamps(result.pdf)).toHaveLength(2);
        expect(result.tsaErrors).toMatchObject([{ url: tsa.url }]);
    });
});

describe("one of several TSAs fails", () => {
    const tsaList = [tsa, secondTsa, thirdTsa];
    const hosts = [tsa.url, secondTsa.url, thirdTsa.url];

    it.each([0, 1, 2])("keeps the timestamps of the others (failing: %i)", async (failing) => {
        const failingUrl = hosts[failing] ?? "";
        const { fetch } = network({ [failingUrl]: ["http-503"] });
        const result = await timestampPdfMultiple({ pdf, tsaList, fetch, enableLTV: true });

        expect(result.timestamps).toHaveLength(2);
        expect(await extractTimestamps(result.pdf)).toHaveLength(2);
        expect(result.ltvData).toHaveLength(2);
        expect(result.tsaErrors).toMatchObject([
            { url: failingUrl, error: { code: "NETWORK_ERROR" } },
        ]);
        // The LTV data of the last timestamp must not follow it.
        expect(await acrobatProblems(result.pdf)).toEqual([]);
        expect(await getDSSInfo(result.pdf)).toMatchObject({ crls: 1 });
    });

    it.each([true, false])(
        "sends no request twice to a failing TSA (LTV: %s)",
        async (enableLTV) => {
            const { fetch, requests } = network({ [thirdTsa.url]: ["http-503"] });
            const result = await timestampPdfMultiple({ pdf, tsaList, fetch, enableLTV });

            expect(result.timestamps).toHaveLength(2);
            expect(requests.filter((url) => url !== CRL_URL)).toEqual([
                ...hosts,
                // The last one that worked seals its LTV data.
                ...(enableLTV ? [secondTsa.url] : []),
            ]);
        }
    );

    it("keeps all timestamps when the last request of all is refused", async () => {
        const { fetch } = network({ [thirdTsa.url]: [{}, refusal] });
        const result = await timestampPdfMultiple({ pdf, tsaList, fetch, enableLTV: true });

        expect(result.timestamps).toHaveLength(3);
        expect(await extractTimestamps(result.pdf)).toHaveLength(3);
        expect(await acrobatProblems(result.pdf)).toEqual([]);
        expect(result.ltvErrors?.at(-1)).toMatch(/^LTV data was not embedded: .*quota exceeded/);
    });

    it("keeps the first timestamp when the time is up", async () => {
        const { fetch, requests } = network({ [secondTsa.url]: ["hangs"] });
        const result = await timestampPdfMultiple({
            pdf,
            tsaList,
            fetch,
            totalTimeout: 1500,
            enableLTV: true,
        });

        expect(await extractTimestamps(result.pdf)).toHaveLength(1);
        expect(await acrobatProblems(result.pdf)).toEqual([]);
        expect(result.tsaErrors?.map(({ url }) => url)).toEqual([
            secondTsa.url,
            thirdTsa.url,
            tsa.url,
        ]);
        expect(requests).not.toContain(thirdTsa.url);
    });

    it("throws when all fail, and names every reason", async () => {
        const { fetch } = network({
            [tsa.url]: ["http-503"],
            [secondTsa.url]: [refusal],
            [thirdTsa.url]: ["offline"],
        });
        await expect(
            timestampPdfMultiple({ pdf, tsaList, fetch, enableLTV: true })
        ).rejects.toMatchObject({
            code: "NETWORK_ERROR",
            message: expect.stringMatching(/503.*quota exceeded.*ENOTFOUND/) as string,
        });
    });
});

describe("addresses that cannot work", () => {
    it.each([
        ["no address", "DIGICERT", /Invalid URL/],
        ["another protocol", "ftp://tsa.example.com", /ftp:/],
        ["a private address", "http://192.168.1.5/tsa", /allowPrivateUrls/],
        ["a user name and password", "https://me:SECRET@tsa.example.com", /header/],
    ])("are refused at once: %s", async (_, url, message) => {
        const { fetch, requests } = network();
        const bad = { url, retry: 3 };
        for (const call of [
            timestampPdf({ pdf, tsa: bad, fetch }),
            timestampPdf({ pdf, tsa, fallbackTsas: [bad], fetch }),
            timestampPdfMultiple({ pdf, tsaList: [tsa, bad], fetch }),
            archiveTimestamp({ pdf, tsa: bad, fetch }),
            sendTimestampRequest(Uint8Array.of(1), bad, { fetch }),
        ]) {
            const error: unknown = await call.catch((reason: unknown) => reason);
            expect(error).toMatchObject({
                code: "INVALID_ARGUMENT",
                message: expect.stringMatching(message) as string,
            });
            expect(String(error)).not.toContain("SECRET");
        }
        expect(requests).toEqual([]);
    });

    it("allows a private address when the caller says so", async () => {
        const { fetch } = network();
        const local = { url: "http://192.168.1.5/tsa", allowPrivateUrls: true };
        await expect(timestampPdf({ pdf, tsa: local, fetch })).resolves.toBeDefined();
    });
});

describe("the reason of a failed request", () => {
    it.each<[string, () => Promise<Response>, RegExp]>([
        [
            "DNS",
            () =>
                Promise.reject(
                    new TypeError("fetch failed", {
                        cause: new Error("getaddrinfo ENOTFOUND tsa.example.com"),
                    })
                ),
            /after 1 attempt: getaddrinfo ENOTFOUND tsa\.example\.com$/,
        ],
        [
            "a refused connection, which Node reports without a text",
            () =>
                Promise.reject(
                    new TypeError("fetch failed", {
                        cause: Object.assign(new AggregateError([]), { code: "ECONNREFUSED" }),
                    })
                ),
            /after 1 attempt: ECONNREFUSED$/,
        ],
        [
            "an overloaded server",
            () => Promise.resolve(new Response("", { status: 503, statusText: "Slow down" })),
            /after 1 attempt: HTTP 503: Slow down$/,
        ],
    ])("is part of the message: %s", async (_, fetch, message) => {
        await expect(timestampPdf({ pdf, tsa, fetch })).rejects.toMatchObject({
            code: "NETWORK_ERROR",
            message: expect.stringMatching(message) as string,
        });
    });

    it("contains no secrets from the address", async () => {
        const url = "https://tsa.example.com/?key=SECRET";
        const error: unknown = await timestampPdf({
            pdf,
            tsa: { url, retry: 0 },
            fetch: () =>
                Promise.reject(new TypeError("fetch failed", { cause: new Error(`no ${url}`) })),
        }).catch((reason: unknown) => reason);
        expect(String(error)).toContain("no https://tsa.example.com/");
        expect(String(error)).not.toContain("SECRET");
    });
});
