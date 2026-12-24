import { afterEach, describe, expect, it, vi } from "vitest";
import { PDFArray } from "pdf-lib-incremental-save";
import {
    extractTimestamps,
    inspectPdfTimestamps,
    TimestampSession,
    verifyPdfTimestamps,
} from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { formPdf as pdf, TEXT_FIELD as FIELD, type FormPdfOptions } from "../utils/form-pdf.js";

// ISO 32000-1, 7.3.9 and 7.3.10: null, and a reference to an object that does
// not exist, both mean that the entry is absent. Page extraction and merging
// tools (poppler, for example) leave such references in form PDFs.

const FORM = "/AcroForm << /Fields [4 0 R] >>";

async function stamp(input: Uint8Array): Promise<Uint8Array> {
    const session = new TimestampSession(input, { signatureSize: 8192 });
    const request = (
        await session.createTimestampRequest({
            hashAlgorithm: "SHA-256",
            requestCertificate: true,
        })
    ).request;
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
    it.each<[string, FormPdfOptions]>([
        ["/AcroForm is null", { catalog: "/AcroForm null" }],
        ["/AcroForm is missing", { catalog: "/AcroForm 99 0 R" }],
        ["/Fields is null", { catalog: "/AcroForm << /Fields null >>" }],
        ["/Fields is missing", { catalog: "/AcroForm << /Fields 99 0 R >>" }],
        [
            "/Fields contains null",
            {
                catalog: "/AcroForm << /Fields [4 0 R null] >>",
                page: "/Annots [4 0 R]",
                objects: [FIELD],
            },
        ],
        [
            "/Fields contains a missing object",
            {
                catalog: "/AcroForm << /Fields [4 0 R 99 0 R] >>",
                page: "/Annots [4 0 R]",
                objects: [FIELD],
            },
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

    it.each<[string, FormPdfOptions]>([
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

describe("the lists that get the new signature field", () => {
    const lastList = (signed: Uint8Array, start: RegExp): string => {
        const text = new TextDecoder("latin1").decode(signed);
        const found = [...text.matchAll(start)].at(-1);
        if (found === undefined) throw new Error("list not found");
        const from = found.index + found[0].length;
        return text.slice(from, text.indexOf("]", from)).trim();
    };

    // Acrobat Reader shows no signature at all when null comes before it.
    // A reference to a missing object stays, because another reader may find
    // the object, but the new field goes in front of it.
    it.each([
        ["null", "4 0 R null", "4 0 R NEW"],
        ["several null entries", "null 4 0 R null null", "4 0 R NEW"],
        ["only null", "null", "NEW"],
        ["a reference to null", "5 0 R 4 0 R", "4 0 R NEW"],
        ["a missing object", "4 0 R 99 0 R", "4 0 R NEW 99 0 R"],
        ["both", "null 98 0 R 4 0 R null 99 0 R", "NEW 98 0 R 4 0 R 99 0 R"],
        ["nothing unusual", "4 0 R", "4 0 R NEW"],
    ])("puts the field where every reader finds it: %s", async (_name, list, expected) => {
        const direct = await stamp(
            pdf({
                catalog: `/AcroForm << /Fields [${list}] >>`,
                page: `/Annots [${list}]`,
                objects: [FIELD, "null"],
            })
        );
        const indirect = await stamp(
            pdf({
                catalog: "/AcroForm << /Fields 6 0 R >>",
                page: "/Annots 7 0 R",
                objects: [FIELD, "null", `[${list}]`, `[${list}]`],
            })
        );

        for (const [signed, starts] of [
            [direct, [/\/Fields \[/g, /\/Annots \[/g]],
            [indirect, [/\n6 0 obj\n\[/g, /\n7 0 obj\n\[/g]],
        ] as const) {
            const text = new TextDecoder("latin1").decode(signed);
            const field = [...text.matchAll(/(\d{1,7}) 0 obj\n<<[^>]{0,200}\/FT \/Sig/g)].at(
                -1
            )?.[1];
            for (const start of starts) {
                expect(lastList(signed, start)).toBe(
                    expected.replace("NEW", `${field ?? "?"} 0 R`)
                );
            }
        }
    });

    it("needs one pass for a list of many empty entries", async () => {
        const input = pdf({ page: `/Annots [${"null ".repeat(200_000)}]` });
        const remove = vi.spyOn(PDFArray.prototype, "remove");
        const signed = await stamp(input);
        // Removing the last entry is cheap, removing an earlier one moves all others.
        for (const [index, call] of remove.mock.calls.entries()) {
            const size = (remove.mock.contexts[index] as PDFArray).size();
            expect(call[0]).toBeGreaterThanOrEqual(size);
        }
        remove.mockRestore();
        expect(lastList(signed, /\/Annots \[/g)).toMatch(/^\d{1,7} 0 R$/);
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
        const leaves = Array.from(
            { length: FIELDS },
            (_, i) => `${(DEPTH + 5 + i).toString()} 0 R`
        );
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

        expect(tooMany.unreadable).toMatchObject([
            { reason: expect.stringContaining("node count") },
        ]);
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
