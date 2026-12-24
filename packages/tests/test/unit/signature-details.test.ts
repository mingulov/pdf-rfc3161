import { beforeAll, describe, expect, it, vi } from "vitest";
import { PDFDocument } from "pdf-lib-incremental-save";
import { inspectPdfTimestamps, TimestampSession } from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

// Reason, location, contact and /M stand in the signature dictionary. They are
// signed with the document, but only in the dictionary that surrounds the gap
// of the /ByteRange. A later update can replace that dictionary.

const latin1 = (bytes: Uint8Array): string => new TextDecoder("latin1").decode(bytes);
const bytesOf = (text: string): Uint8Array => Uint8Array.from(text, (char) => char.charCodeAt(0));

let signed: Uint8Array;
let signatureNumber: number;
let forgedDictionary: string;

beforeAll(async () => {
    const document = await PDFDocument.create();
    document.addPage();
    const session = new TimestampSession(await document.save({ useObjectStreams: false }), {
        enableLTV: false,
        prepareOptions: { reason: "Original" },
    });
    const request = await session.createTimestampRequest();
    const { response } = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    signed = await session.embedTimestampToken(response);

    const objects = latin1(signed).split(/(?=^\d+ 0 obj$)/m);
    const signature = objects.find((object) => object.includes("/ByteRange"));
    if (signature === undefined) throw new Error("The signed PDF has no signature object");
    signatureNumber = Number.parseInt(signature, 10);
    const dictionary = signature.slice(signature.indexOf("<<"), signature.indexOf("endobj"));
    forgedDictionary = dictionary.replace(/\/Reason\s?(\([^)]{0,100}\)|<[^>]{0,100}>)/, "/Reason (Forged)");
    expect(forgedDictionary).not.toBe(dictionary);
});

/** Replaces the signature object with an update, as any PDF editor could. */
function redefineSignature(inObjectStream: boolean): Uint8Array {
    const text = latin1(signed);
    const root = /\/Root (\d+ 0 R)/.exec(text)?.[1] ?? "";
    const previous = /startxref\s+(\d+)\s+%%EOF\s*$/.exec(text)?.[1] ?? "";
    const start = text.length;
    if (!inObjectStream) {
        const object = `${signatureNumber.toString()} 0 obj\n${forgedDictionary}\nendobj\n`;
        const entry = `${start.toString().padStart(10, "0")} 00000 n \n`;
        return bytesOf(
            `${text}${object}xref\n${signatureNumber.toString()} 1\n${entry}` +
                `trailer\n<< /Size 100 /Root ${root} /Prev ${previous} >>\n` +
                `startxref\n${(start + object.length).toString()}\n%%EOF\n`
        );
    }
    const head = `${signatureNumber.toString()} 0 `;
    const data = head + forgedDictionary;
    const container =
        `98 0 obj\n<< /Type /ObjStm /N 1 /First ${head.length.toString()} /Length ${data.length.toString()} >>\n` +
        `stream\n${data}\nendstream\nendobj\n`;
    const xref = start + container.length;
    const row = (type: number, value: number): string =>
        String.fromCharCode(type, value >> 24, (value >> 16) & 255, (value >> 8) & 255, value & 255, 0);
    const rows = row(2, 98) + row(1, start) + row(1, xref);
    return bytesOf(
        `${text}${container}99 0 obj\n<< /Type /XRef /Size 100 /Root ${root} /Prev ${previous} ` +
            `/W [1 4 1] /Index [${signatureNumber.toString()} 1 98 2] /Length ${rows.length.toString()} >>\n` +
            `stream\n${rows}\nendstream\nendobj\nstartxref\n${xref.toString()}\n%%EOF\n`
    );
}

describe("details next to a verified timestamp", () => {
    it("are the signed ones", async () => {
        const { timestamps } = await inspectPdfTimestamps(signed);
        expect(timestamps).toMatchObject([{ verified: true, reason: "Original" }]);
    });

    it.each([
        ["an object stream", true],
        ["a plain object", false],
    ])("are not taken from a dictionary that %s adds later", async (_name, inObjectStream) => {
        vi.spyOn(console, "warn").mockImplementation(() => undefined);
        const forged = redefineSignature(inObjectStream);
        // The file is a valid PDF whose current signature object is the forged one.
        const document = await PDFDocument.load(forged, { updateMetadata: false });
        expect(
            document.context
                .enumerateIndirectObjects()
                .find(([ref]) => ref.objectNumber === signatureNumber)?.[1]
                .toString()
        ).toContain("Forged");

        const { timestamps, unreadable } = await inspectPdfTimestamps(forged);

        expect(timestamps).toEqual([]);
        expect(unreadable).toHaveLength(1);
    });
});
