import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { PDFDocument, PDFRawStream } from "@cantoo/pdf-lib";
import {
    extractTimestamps,
    timestampPdf,
    timestampPdfMultiple,
    TimestampSession,
    verifyPdfTimestamps,
} from "pdf-rfc3161";
import { loadPdfDocument } from "../../../core/src/pdf/load.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

const TSA = { url: "https://tsa.example.com/tsr", retry: 0 };
const STREAM_SIZE = 8 * 1024 * 1024;

setFlagsFromString("--expose-gc");
const collectGarbage = runInNewContext("gc") as () => void;

/** Finished work, such as hashing, frees its buffers only after a few turns. */
async function liveBufferBytes(): Promise<number> {
    for (let round = 0; round < 5; round += 1) {
        collectGarbage();
        await new Promise((resolve) => setTimeout(resolve, 5));
    }
    return process.memoryUsage().arrayBuffers;
}

let pdf: Uint8Array;

/** A PDF that consists almost only of one large, uncompressed stream. */
beforeAll(async () => {
    const document = await PDFDocument.create();
    document.addPage();
    const contents = new Uint8Array(STREAM_SIZE).fill(0x41);
    document.context.register(PDFRawStream.of(document.context.obj({}), contents));
    pdf = await document.save({ useObjectStreams: false });
});

/** Answers every timestamp request and calls `onRequest` while the library waits. */
function mockTsa(onRequest: () => void | Promise<void> = () => undefined): void {
    vi.stubGlobal("fetch", async (_url: string, init: { body: ArrayBuffer }) => {
        await onRequest();
        const { response } = await createRFC3161TokenFixtureFromRequest(new Uint8Array(init.body), {
            form: "response",
        });
        return new Response(response.slice(), {
            headers: { "content-type": "application/timestamp-reply" },
        });
    });
}

afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
});

describe("work on the whole document", () => {
    it.each([
        ["without LTV data", false, 1],
        ["with LTV data", true, 2],
    ])("hashes it once per timestamp %s", async (_name, enableLTV, expected) => {
        mockTsa();
        const digest = vi.spyOn(crypto.subtle, "digest");

        await timestampPdf({ pdf, tsa: TSA, enableLTV });

        const wholeDocument = digest.mock.calls.filter(
            ([, data]) => data.byteLength >= STREAM_SIZE
        );
        expect(wholeDocument).toHaveLength(expected);
    });

    it.each([
        ["without LTV data", false, [2]],
        ["with LTV data", true, [2, 3]],
    ])("keeps few copies while it waits for the TSA %s", async (_name, enableLTV, expected) => {
        const before = await liveBufferBytes();
        const copies: number[] = [];
        mockTsa(async () => {
            copies.push(Math.round(((await liveBufferBytes()) - before) / pdf.length));
        });

        await timestampPdf({ pdf, tsa: TSA, enableLTV });

        expect(copies).toEqual(expected);
    });

    it("keeps few copies while it waits for several TSAs", async () => {
        const before = await liveBufferBytes();
        const copies: number[] = [];
        mockTsa(async () => {
            copies.push(Math.round(((await liveBufferBytes()) - before) / pdf.length));
        });

        await timestampPdfMultiple({ pdf, tsaList: [TSA, TSA, TSA], enableLTV: true });

        expect(copies).toEqual([2, 2, 2, 3]);
    });

    it("does not copy stream contents when it loads a document", async () => {
        const document = await loadPdfDocument(pdf, { ignoreEncryption: false });
        const streams = document.context
            .enumerateIndirectObjects()
            .map(([, object]) => object)
            .filter((object) => object instanceof PDFRawStream);

        const large = streams.find((stream) => stream.contents.length === STREAM_SIZE);

        // Compared here, because a failed toBe() would print both buffers.
        expect(large?.contents.buffer === pdf.buffer).toBe(true);
    });
});

describe("memory shared with the caller", () => {
    it("signs what the session prepared, even if the caller changes the array later", async () => {
        const callerPdf = pdf.slice();
        const session = new TimestampSession(callerPdf, { enableLTV: false });
        await session.createTimestampRequest();
        callerPdf.fill(0);

        session.setSignatureSize(12_000);
        const request = (await session.createTimestampRequest()).request;
        const { response } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
        });
        const signed = await session.embedTimestampToken(response);

        expect(Buffer.compare(signed.subarray(0, pdf.length), pdf)).toBe(0);
    });

    it("returns results that do not change with the caller's array", async () => {
        mockTsa();
        const callerPdf = pdf.slice();
        const signed = await timestampPdf({ pdf: callerPdf, tsa: TSA, enableLTV: false });
        callerPdf.fill(0);
        expect(Buffer.compare(signed.pdf.subarray(0, pdf.length), pdf)).toBe(0);

        const signedCopy = signed.pdf.slice();
        const [extracted] = await extractTimestamps(signedCopy);
        const [verified] = await verifyPdfTimestamps(signedCopy);
        const token = extracted?.token.slice();
        signedCopy.fill(0);

        expect(verified?.verified).toBe(true);
        expect(extracted?.token).toEqual(token);
        expect(verified?.token).toEqual(token);
    });
});
