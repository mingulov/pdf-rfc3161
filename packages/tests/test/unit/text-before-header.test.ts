import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
    archiveTimestamp,
    createTimestampRequest,
    extractTimestamps,
    getLogger,
    inspectPdfTimestamps,
    parseTimestampResponse,
    setLogger,
    timestampPdf,
    timestampPdfMultiple,
    TimestampSession,
    verifyTimestamp,
} from "pdf-rfc3161";
import { addDSS } from "pdf-rfc3161/internals";
import { embedTimestampToken, extractBytesToHash } from "../../../core/src/pdf/embed.js";
import {
    preparePdfForTimestamp,
    updateByteRange,
    type PreparedPDF,
} from "../../../core/src/pdf/prepare.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { acrobatProblems } from "../utils/acrobat-rules.js";
import { expectQuick } from "../utils/time-limit.js";
import { makeInput, stubTsaFetch } from "../utils/timestamp-fixtures.js";

// Acrobat counts every position from the header, also the range that a signature
// covers. It accepts text that was added in front of a signed file, and rejects a
// signature that counts from the first byte (checked by hand in December 2026).

const TEXT = "X-Mailer: text\r\n\r\n";
const tsa = { url: "https://timestamp.example.test", retry: 0 };
const withText = (pdf: Uint8Array): Uint8Array => Buffer.concat([Buffer.from(TEXT), pdf]);
const edit = (pdf: Uint8Array, change: (text: string) => string): Uint8Array =>
    Buffer.from(change(Buffer.from(pdf).toString("latin1")), "latin1");

/** The text was there when the positions were counted. */
const countedFromFirstByte = async (): Promise<Uint8Array> =>
    withText(
        edit(await makeInput(false), (text) =>
            text
                .replace(/\d{10}(?= 00000 n)/g, (digits) =>
                    String(Number(digits) + TEXT.length).padStart(10, "0")
                )
                .replace(/(?<=startxref\n)\d{1,9}/, (digits) =>
                    String(Number(digits) + TEXT.length)
                )
        )
    );

/** Signs like 0.4.4 did: the range, and `startxref` if asked, count from the first byte. */
async function signFromFirstByte(movesStartXref: boolean): Promise<Uint8Array> {
    const prepared = await preparePdfForTimestamp(await makeInput(false));
    const moved = edit(withText(prepared.bytes), (text) =>
        text.replace(/(?<=startxref\n)\d{1,9}(?=\n%%EOF\n$)/, (digits) =>
            String(Number(digits) + (movesStartXref ? TEXT.length : 0))
        )
    );
    const contentsOffset = prepared.contentsOffset + TEXT.length;
    const end = contentsOffset + prepared.contentsPlaceholderLength + 1;
    const byteRange: PreparedPDF["byteRange"] = [0, contentsOffset - 1, end, moved.length - end];
    const bytes = updateByteRange(
        moved,
        byteRange,
        Buffer.from(moved).lastIndexOf("/DocTimeStamp")
    );
    const old = { ...prepared, bytes, byteRange, contentsOffset };

    const { request } = await createTimestampRequest(extractBytesToHash(old));
    const { response } = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return embedTimestampToken(old, parseTimestampResponse(response).token);
}
const signedBy044 = (): Promise<Uint8Array> => signFromFirstByte(true);
/** Only the signature counts from the first byte. */
const withForeignRange = (): Promise<Uint8Array> => signFromFirstByte(false);

const previousLogger = getLogger();
const warn = vi.fn();
beforeEach(() => {
    stubTsaFetch();
    warn.mockClear();
    setLogger({ debug: vi.fn(), info: vi.fn(), warn, error: vi.fn() });
});
afterEach(() => {
    vi.unstubAllGlobals();
    setLogger(previousLogger);
});

describe("signing a PDF with text before the header", () => {
    it.each([
        ["timestampPdf", (pdf: Uint8Array) => timestampPdf({ pdf, tsa, enableLTV: true })],
        [
            "timestampPdfMultiple",
            (pdf: Uint8Array) => timestampPdfMultiple({ pdf, tsaList: [tsa], enableLTV: true }),
        ],
        ["archiveTimestamp", (pdf: Uint8Array) => archiveTimestamp({ pdf, tsa })],
    ])("leaves the text out with %s", async (_name, sign) => {
        const plain = await makeInput(true);

        const { pdf } = await sign(withText(plain));

        expect(Buffer.from(pdf.subarray(0, plain.length)).equals(plain)).toBe(true);
        expect(await acrobatProblems(pdf)).toEqual([]);
        expect(warn).toHaveBeenCalledWith(expect.stringContaining("before its header"));
    });

    it("leaves the text out with every step that can be called alone", async () => {
        const plain = await makeInput(false);
        const session = new TimestampSession(withText(plain));
        const { request } = await session.createTimestampRequest();
        const { response } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
        });
        const signed = await session.embedTimestampToken(response);
        const data = { certificates: [Uint8Array.of(0x30, 0)], crls: [], ocspResponses: [] };

        const { bytes } = await preparePdfForTimestamp(withText(plain));
        for (const pdf of [signed, bytes, await addDSS(withText(plain), data)]) {
            expect(Buffer.from(pdf.subarray(0, plain.length)).equals(plain)).toBe(true);
        }
    });

    it("keeps the signatures of a file to which the text was added later", async () => {
        const signed = await timestampPdf({ pdf: await makeInput(true), tsa, enableLTV: true });

        const { pdf } = await timestampPdf({ pdf: withText(signed.pdf), tsa, enableLTV: true });

        const { timestamps } = await inspectPdfTimestamps(pdf);
        expect(timestamps.map(({ verified }) => verified)).toEqual([true, true]);
    });

    it.each([
        ["its positions count from the first byte", countedFromFirstByte],
        ["it was signed by version 0.4.4", signedBy044],
        ["an earlier signature counts from the first byte", withForeignRange],
    ])("refuses it before any request if %s", async (_name, input) => {
        const pdf = await input();
        const refusal = {
            code: "PDF_ERROR",
            message: expect.stringContaining("text before its header") as string,
        };

        await expect(timestampPdf({ pdf, tsa, enableLTV: true })).rejects.toMatchObject(refusal);
        await expect(archiveTimestamp({ pdf, tsa })).rejects.toMatchObject(refusal);
        await expect(
            addDSS(pdf, { certificates: [], crls: [], ocspResponses: [] })
        ).rejects.toMatchObject(refusal);
        await expect(preparePdfForTimestamp(pdf)).rejects.toMatchObject(refusal);
        expect(() => new TimestampSession(pdf)).toThrow(expect.objectContaining(refusal) as Error);
        expect(fetch).not.toHaveBeenCalled();
    });
});

describe("reading a PDF with text before the header", () => {
    it.each(["/ByteRange", "/ByteRange[0 1 2 3]"])("is quick with millions of %s", async (word) => {
        const pdf = withText(
            Buffer.from(`%PDF-1.7\n${word.repeat((30 * 1024 ** 2) / word.length)}`)
        );
        const started = performance.now();
        expect(() => new TimestampSession(pdf)).not.toThrow();
        expectQuick(started, 500);
    });

    it("ignores text that was added after signing", async () => {
        const pdf = withText(
            (await timestampPdf({ pdf: await makeInput(true), tsa, enableLTV: true })).pdf
        );

        const { timestamps, unreadable } = await inspectPdfTimestamps(pdf);
        expect(unreadable).toEqual([]);
        expect(timestamps).toMatchObject([{ verified: true, coversWholeDocument: true }]);

        const [timestamp] = await extractTimestamps(pdf);
        if (timestamp === undefined) throw new Error("no timestamp");
        expect(await verifyTimestamp(timestamp, { pdf })).toMatchObject({ verified: true });
        expect(warn).toHaveBeenCalledWith(expect.stringContaining("before its header"));
    });

    it.each([
        ["made by version 0.4.4", signedBy044],
        ["with positions from the header", withForeignRange],
    ])("still reads a signature that counts from the first byte, %s", async (_name, input) => {
        const { timestamps, unreadable } = await inspectPdfTimestamps(await input());
        expect(unreadable).toEqual([]);
        expect(timestamps).toMatchObject([{ verified: true, coversWholeDocument: true }]);
    });
});
