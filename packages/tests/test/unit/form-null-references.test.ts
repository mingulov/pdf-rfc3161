import { afterEach, describe, expect, it, vi } from "vitest";
import { PDFArray } from "pdf-lib-incremental-save";
import {
    extractTimestamps,
    inspectPdfTimestamps,
    TimestampSession,
    verifyPdfTimestamps,
} from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

// ISO 32000-1, 7.3.9 and 7.3.10: null, and a reference to an object that does
// not exist, both mean that the entry is absent. Page extraction and merging
// tools (poppler, for example) leave such references in form PDFs.

const FIELD = "<< /FT /Tx /T (a) /Subtype /Widget /Type /Annot /Rect [0 0 1 1] /P 3 0 R >>";
const FORM = "/AcroForm << /Fields [4 0 R] >>";

function pdf(options: { catalog?: string; page?: string; objects?: string[] }): Uint8Array {
    const objects = [
        `<< /Type /Catalog /Pages 2 0 R ${options.catalog ?? ""} >>`,
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] ${options.page ?? ""} >>`,
        ...(options.objects ?? []),
    ];
    let text = "%PDF-1.4\n";
    let entries = "0000000000 65535 f \n";
    objects.forEach((body, index) => {
        entries += `${text.length.toString().padStart(10, "0")} 00000 n \n`;
        text += `${(index + 1).toString()} 0 obj\n${body}\nendobj\n`;
    });
    const size = (objects.length + 1).toString();
    text += `xref\n0 ${size}\n${entries}trailer\n<< /Size ${size} /Root 1 0 R >>\nstartxref\n${text.length.toString()}\n%%EOF\n`;
    return Uint8Array.from(text, (char) => char.charCodeAt(0));
}

async function stamp(input: Uint8Array): Promise<Uint8Array> {
    const session = new TimestampSession(input, { prepareOptions: { signatureSize: 8192 } });
    const request = await session.createTimestampRequest({
        hashAlgorithm: "SHA-256",
        requestCertificate: true,
    });
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return session.embedTimestampToken(fixture.response);
}

const newObjectNumbers = (input: Uint8Array, signed: Uint8Array): number[] =>
    [
        ...new TextDecoder("latin1")
            .decode(signed.subarray(input.length))
            .matchAll(/(\d{1,7}) 0 obj/g),
    ].map((match) => Number(match[1]));

describe("form entries that are null or refer to a missing object", () => {
    it.each<[string, Parameters<typeof pdf>[0]]>([
        ["/AcroForm is null", { catalog: "/AcroForm null" }],
        ["/AcroForm is missing", { catalog: "/AcroForm 99 0 R" }],
        ["/Fields is null", { catalog: "/AcroForm << /Fields null >>" }],
        ["/Fields is missing", { catalog: "/AcroForm << /Fields 99 0 R >>" }],
        [
            "/Fields contains null",
            { catalog: "/AcroForm << /Fields [4 0 R null] >>", page: "/Annots [4 0 R]", objects: [FIELD] },
        ],
        [
            "/Fields contains a missing object",
            { catalog: "/AcroForm << /Fields [4 0 R 99 0 R] >>", page: "/Annots [4 0 R]", objects: [FIELD] },
        ],
        [
            "/Kids contains a missing object",
            {
                catalog: FORM,
                page: "/Annots [5 0 R]",
                objects: [
                    "<< /T (p) /FT /Tx /Kids [5 0 R 99 0 R] >>",
                    FIELD.replace("/FT", "/Parent 4 0 R /FT"),
                ],
            },
        ],
        ["/T is a missing object", { catalog: FORM, objects: ["<< /FT /Tx /T 99 0 R >>"] }],
        ["/Annots is null", { page: "/Annots null" }],
        ["/Annots is missing", { page: "/Annots 99 0 R" }],
    ])("signs twice and verifies both timestamps when %s", async (_name, options) => {
        const twice = await stamp(await stamp(pdf(options)));
        const verified = await verifyPdfTimestamps(twice);
        expect(verified.map((entry) => entry.verified)).toEqual([true, true]);
    });

    it.each<[string, Parameters<typeof pdf>[0]]>([
        ["a number", { catalog: "/AcroForm 7" }],
        ["a string", { catalog: "/AcroForm << /Fields (x) >>" }],
        ["an array", { catalog: "/AcroForm << /Fields [[]] >>" }],
    ])("still rejects %s in place of a form object", async (_name, options) => {
        await expect(stamp(pdf(options))).rejects.toMatchObject({ code: "PDF_ERROR" });
    });

    it.each(["/Outlines 5 0 R", "/Names << /Dests 6 0 R >>", "/Extra [[<< /Deep 5 0 R >>]]"])(
        "never gives a new object the number of a missing one (%s)",
        async (reference) => {
            const input = pdf({ catalog: `${FORM} ${reference}`, objects: [FIELD] });
            const missing = Number(/([56]) 0 R/.exec(reference)?.[1]);
            const numbers = newObjectNumbers(input, await stamp(input));

            expect(numbers.length).toBeGreaterThan(2);
            expect(numbers).not.toContain(missing);
        }
    );

    it("ignores missing numbers beyond the PDF limit instead of numbering from there", async () => {
        const input = pdf({ catalog: "/Outlines 9999999999 0 R" });
        const numbers = newObjectNumbers(input, await stamp(input));
        expect(Math.max(...numbers)).toBeLessThan(100);
    });
});

describe("many form fields that share one list of useless entries", () => {
    const FIELDS = 100;
    const ENTRIES = 2_000;

    /** A small PDF that asks for FIELDS * ENTRIES steps. */
    function sharedKids(entry: string): Uint8Array {
        const refs = Array.from({ length: FIELDS }, (_, index) => `${(index + 5).toString()} 0 R`);
        return pdf({
            catalog: `/AcroForm << /Fields [${refs.join(" ")}] >>`,
            objects: [
                `[${`${entry} `.repeat(ENTRIES)}]`,
                ...refs.map((_, index) => `<< /T (f${index.toString()}) /Kids 4 0 R >>`),
            ],
        });
    }

    afterEach(() => {
        vi.restoreAllMocks();
    });

    // Null and missing entries are skipped, a number is malformed.
    it.each(["null", "9999 0 R", "7"])("stops reading at the node limit (%s)", async (entry) => {
        const input = sharedKids(entry);
        vi.spyOn(console, "warn").mockImplementation(() => undefined);
        const get = vi.spyOn(PDFArray.prototype, "get");

        await expect(extractTimestamps(input)).resolves.toEqual([]);

        expect(get.mock.calls.length).toBeLessThan(12_000);
    });

    it("counts entries below the depth limit too", async () => {
        // 255 nested fields, then FIELDS siblings that share the useless list.
        const DEPTH = 255;
        const leaves = Array.from({ length: FIELDS }, (_, i) => `${(DEPTH + 5 + i).toString()} 0 R`);
        const chain = Array.from({ length: DEPTH }, (_, i) => {
            const kids = i === DEPTH - 1 ? leaves.join(" ") : `${(i + 6).toString()} 0 R`;
            return `<< /T (c) /Kids [${kids}] >>`;
        });
        const input = pdf({
            catalog: "/AcroForm << /Fields [5 0 R] >>",
            objects: [
                `[${"null ".repeat(ENTRIES)}]`,
                ...chain,
                ...leaves.map(() => "<< /T (l) /Kids 4 0 R >>"),
            ],
        });
        vi.spyOn(console, "warn").mockImplementation(() => undefined);
        const get = vi.spyOn(PDFArray.prototype, "get");

        await expect(extractTimestamps(input)).resolves.toEqual([]);

        expect(get.mock.calls.length).toBeLessThan(12_000);
    });

    it("reports that it did not look at every field", async () => {
        const nested = (depth: number): string =>
            depth === 0 ? "<< /T (x) >>" : `<< /T (x) /Kids [${nested(depth - 1)}] >>`;
        vi.spyOn(console, "warn").mockImplementation(() => undefined);

        const tooMany = await inspectPdfTimestamps(sharedKids("null"));
        const tooDeep = await inspectPdfTimestamps(
            pdf({ catalog: `/AcroForm << /Fields [${nested(300)}] >>` })
        );
        const ordinary = await inspectPdfTimestamps(
            pdf({ catalog: "/AcroForm << /Fields [7] >>" })
        );

        expect(tooMany.unreadable).toMatchObject([{ reason: expect.stringContaining("node count") }]);
        expect(tooDeep.unreadable).toMatchObject([{ reason: expect.stringContaining("depth") }]);
        expect(ordinary.unreadable).toEqual([]);
    });

    it.each(["null", "9999 0 R"])("refuses to sign beyond the node limit (%s)", async (entry) => {
        const session = new TimestampSession(sharedKids(entry));
        await expect(session.createTimestampRequest()).rejects.toMatchObject({
            code: "PDF_ERROR",
            message: expect.stringContaining("node count"),
        });
    });
});
