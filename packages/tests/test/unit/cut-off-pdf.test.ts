import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
    TimestampErrorCode,
    TimestampSession,
    archiveTimestamp,
    timestampPdf,
} from "pdf-rfc3161";
import { preparePdfForTimestamp } from "../../../core/src/pdf/prepare.js";
import { addDSS } from "../../../core/src/pdf/ltv.js";

// The PDF parser repairs what it can, so a file whose end is missing used to be
// signed as if it were complete, often without some of its pages.

const latin1 = (text: string): Uint8Array => Uint8Array.from(text, (char) => char.charCodeAt(0));

/** Objects 1..n in order, their cross-reference table and the trailer. */
function classicPdf(objects: string[]): string {
    let pdf = "%PDF-1.4\n";
    let entries = "0000000000 65535 f \n";
    for (const [index, body] of objects.entries()) {
        entries += `${pdf.length.toString().padStart(10, "0")} 00000 n \n`;
        pdf += `${(index + 1).toString()} 0 obj\n${body}\nendobj\n`;
    }
    const size = (objects.length + 1).toString();
    return `${pdf}xref\n0 ${size}\n${entries}trailer\n<< /Size ${size} /Root 1 0 R >>\nstartxref\n${pdf.length.toString()}\n%%EOF\n`;
}

const ORIGINAL = classicPdf([
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
]);
const NEW_OBJECT = "4 0 obj";
const UPDATE = `${NEW_OBJECT}\n<< /Note (x) >>\nendobj\n`;
const UPDATED = `${ORIGINAL}${UPDATE}xref\n4 1\n${ORIGINAL.length.toString().padStart(10, "0")} 00000 n \ntrailer\n<< /Size 5 /Root 1 0 R /Prev ${ORIGINAL.indexOf("xref\n0 4").toString()} >>\nstartxref\n${(ORIGINAL.length + UPDATE.length).toString()}\n%%EOF\n`;

/** From here on only the end marker can be missing. */
const afterOffset = (pdf: string): number => pdf.lastIndexOf("%%EOF");

const CUT_OFF = { code: TimestampErrorCode.PDF_ERROR, message: expect.stringContaining("cut off") as string };

describe("cut-off PDFs", () => {
    it("are refused wherever the cut is, unless a complete revision is left", async () => {
        const complete = (length: number): boolean =>
            length >= afterOffset(UPDATED) ||
            (length >= afterOffset(ORIGINAL) && length < ORIGINAL.length + NEW_OBJECT.length);
        const wrong: number[] = [];
        for (let length = 0; length <= UPDATED.length; length += 1) {
            const signed = await preparePdfForTimestamp(latin1(UPDATED.slice(0, length)), {}).then(
                () => true,
                () => false
            );
            if (signed !== complete(length)) wrong.push(length);
        }
        expect(wrong).toEqual([]);
    });

    it.each([
        ["text after the end marker", `${ORIGINAL}job 4711\n`],
        ["an offset that points elsewhere", ORIGINAL.replace(/startxref\n\d{1,9}/, "startxref\n7")],
        ["the end marker on the line of the offset", ORIGINAL.replace(/\n%%EOF/, " %%EOF")],
    ])("does not mistake %s for a cut", async (_: string, pdf: string) => {
        await expect(preparePdfForTimestamp(latin1(pdf), {})).resolves.toBeDefined();
    });

    it("are not repaired by adding validation data", async () => {
        const cut = latin1(ORIGINAL.slice(0, ORIGINAL.lastIndexOf("startxref")));
        const data = { certificates: [], crls: [Uint8Array.of(0x30, 0)], ocspResponses: [] };
        await expect(addDSS(cut, data)).rejects.toMatchObject(CUT_OFF);
    });

    describe("before the first request", () => {
        const fetch = vi.fn();
        beforeEach(() => {
            fetch.mockReset().mockRejectedValue(new Error("no request expected"));
            vi.stubGlobal("fetch", fetch);
        });
        afterEach(() => {
            vi.unstubAllGlobals();
        });

        const pdf = latin1(ORIGINAL.slice(0, ORIGINAL.lastIndexOf("xref\n0 4")));
        const tsa = { url: "https://tsa.example.test", retry: 0 };
        const revocationData = { crls: [Uint8Array.of(0x30, 0)] };
        it.each([
            ["timestampPdf", () => timestampPdf({ pdf, tsa })],
            ["timestampPdf without LTV", () => timestampPdf({ pdf, tsa, enableLTV: false })],
            ["timestampPdf with own LTV data", () => timestampPdf({ pdf, tsa, revocationData })],
            ["archiveTimestamp", () => archiveTimestamp({ pdf, tsa })],
            ["TimestampSession", () => new TimestampSession(pdf).createTimestampRequest()],
        ])("are refused by %s", async (_: string, sign: () => Promise<unknown>) => {
            await expect(sign()).rejects.toMatchObject(CUT_OFF);
            expect(fetch).not.toHaveBeenCalled();
        });
    });
});
