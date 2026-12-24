import {
    archiveTimestamp,
    timestampPdf,
    timestampPdfMultiple,
    TimestampSession,
} from "pdf-rfc3161";
import { createRequire } from "node:module";
import { PDFArray, PDFDocument, PDFName, PDFNull } from "@cantoo/pdf-lib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { qpdfLinearizedBasePdf } from "../fixtures/qpdf-linearized-base.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { acrobatProblems } from "../utils/acrobat-rules.js";
import { formPdf, TEXT_FIELD } from "../utils/form-pdf.js";
import { makeInput, stubTsaFetch } from "../utils/timestamp-fixtures.js";

const tsa = { url: "https://timestamp.example.test", retry: 0 };

beforeEach(() => {
    stubTsaFetch();
});
afterEach(() => {
    vi.unstubAllGlobals();
});

async function stampWithSession(pdf: Uint8Array, enableLTV: boolean): Promise<Uint8Array> {
    const session = new TimestampSession(pdf, { enableLTV });
    const request = (await session.createTimestampRequest()).request;
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return session.embedTimestampToken(fixture.response);
}

const { createInput } = createRequire(import.meta.url)(
    "../../scripts/generate-check-files.cjs"
) as { createInput(withForm: boolean): Promise<Uint8Array> };

/** A form with the same entries in the list of fields and of annotations. */
const formWith = (list: string): Uint8Array =>
    formPdf({
        catalog: `/AcroForm << /Fields [${list}] >>`,
        page: `/Annots [${list}]`,
        objects: [TEXT_FIELD, "null"],
    });

/** Object 5 is a field with one widget, and one kid that does not exist. */
const formWithGapInside = (gap: string): Uint8Array =>
    formPdf({
        catalog: "/AcroForm << /Fields [4 0 R 5 0 R 8 0 R] >>",
        page: "/Annots [4 0 R 7 0 R 8 0 R]",
        objects: [
            TEXT_FIELD,
            "<< /T (b) /Kids [6 0 R] >>",
            `<< /T (c) /FT /Tx /Parent 5 0 R /Kids [${gap} 7 0 R] >>`,
            "<< /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /P 3 0 R /Parent 6 0 R >>",
            TEXT_FIELD.replace("(a)", "(d)"),
        ],
    });

/** Mail programs and web servers sometimes leave text there. */
const withText = (pdf: Uint8Array): Uint8Array =>
    Buffer.concat([Buffer.from("X-Mailer: text\r\n\r\n"), pdf]);

const INPUTS: [string, () => Uint8Array | Promise<Uint8Array>][] = [
    ["an ordinary form", () => formWith("4 0 R")],
    ["a form with null", () => formWith("null 4 0 R null")],
    ["a form with only null", () => formWith("null")],
    ["a form with a reference to null", () => formWith("5 0 R 4 0 R")],
    ["a form with missing objects", () => formWith("98 0 R 4 0 R 99 0 R")],
    ["a form with null inside a field", () => formWithGapInside("null")],
    ["a form with a missing object inside a field", () => formWithGapInside("99 0 R")],
    [
        "a form with lists in their own objects",
        () =>
            formPdf({
                catalog: "/AcroForm << /Fields 5 0 R >>",
                page: "/Annots 6 0 R",
                objects: [TEXT_FIELD, "[4 0 R null]", "[null 99 0 R 4 0 R]"],
            }),
    ],
    [
        "a form whose lists are null",
        () => formPdf({ catalog: "/AcroForm << /Fields null >>", page: "/Annots null" }),
    ],
    ["no form and a classic table", () => makeInput(false)],
    ["no form and cross-reference streams", () => makeInput(true)],
    ["a linearized file", qpdfLinearizedBasePdf],
    ["text before the header, and a classic table", async () => withText(await makeInput(false))],
    ["text before the header, and streams", async () => withText(await makeInput(true))],
    ["the form for the manual Acrobat check", () => createInput(true)],
];

describe("Acrobat finds the newest timestamp", () => {
    it("has a manual sample that contains null", async () => {
        const { catalog } = await PDFDocument.load(await createInput(true));
        const fields = catalog.getAcroForm()?.dict.lookup(PDFName.of("Fields"), PDFArray);
        expect(fields?.asArray()).toContain(PDFNull);
    });

    it.each(INPUTS)("after every way of signing %s", async (_name, input) => {
        const first = await timestampPdf({ pdf: await input(), tsa, enableLTV: true });
        const session = await stampWithSession(first.pdf, false);
        const several = await timestampPdfMultiple({
            pdf: session,
            tsaList: [tsa, tsa],
            enableLTV: true,
        });
        const renewed = await archiveTimestamp({ pdf: several.pdf, tsa });

        const results = { first: first.pdf, session, several: several.pdf, renewed: renewed.pdf };
        for (const [step, pdf] of Object.entries(results)) {
            expect.soft(await acrobatProblems(pdf), step).toEqual([]);
        }
    });
});

// Without these, a check that accepts everything would look just as green.
describe("the check reports what Acrobat rejected", () => {
    const edit = (pdf: Uint8Array, from: string, to: string): Uint8Array => {
        const text = Buffer.from(pdf).toString("latin1");
        expect(to).toHaveLength(from.length);
        expect(text.split(from)).toHaveLength(2);
        return Buffer.from(text.replace(from, to), "latin1");
    };

    it.each(["/Fields", "/Annots"])("a null before the signature in %s", async (list) => {
        const signed = await timestampPdf({ pdf: formWith("4 0 R 99 0 R"), tsa, enableLTV: false });
        const text = Buffer.from(signed.pdf).toString("latin1");
        const field = /\/Fields \[ 4 0 R (\d{1,5} 0 R) 99 0 R \]/.exec(text)?.[1] ?? "";
        const before = `${list} [ 4 0 R ${field} 99 0 R ]`;

        for (const entry of ["null  ", "99 0 R"]) {
            const broken = edit(signed.pdf, before, `${list} [ 4 0 R ${entry} ${field} ]`);
            expect(await acrobatProblems(broken)).toEqual([
                expect.stringContaining(`is not found through ${list}`),
            ]);
        }
    });

    it.each(["null", "99 0 R"])("a field before the signature that contains %s", async (gap) => {
        const signed = await timestampPdf({ pdf: formWithGapInside(gap), tsa, enableLTV: false });
        const text = Buffer.from(signed.pdf).toString("latin1");
        const field = /\/Fields \[ 4 0 R (\d{1,5} 0 R) 5 0 R 8 0 R \]/.exec(text)?.[1] ?? "";
        const broken = edit(
            signed.pdf,
            `/Fields [ 4 0 R ${field} 5 0 R 8 0 R ]`,
            `/Fields [ 4 0 R 5 0 R 8 0 R ${field} ]`
        );
        expect(await acrobatProblems(broken)).toEqual([
            expect.stringContaining("is not found through /Fields"),
        ]);
    });

    it("a position that leads elsewhere", async () => {
        const signed = await timestampPdf({ pdf: await makeInput(false), tsa, enableLTV: false });
        const text = Buffer.from(signed.pdf).toString("latin1");
        const entry = /\d{10} 00000 n/.exec(text.slice(text.lastIndexOf("\nxref\n")))?.[0] ?? "";
        const wrong = `${String(Number(entry.slice(0, 10)) + 1).padStart(10, "0")} 00000 n`;
        expect(await acrobatProblems(edit(signed.pdf, entry, wrong))).toEqual([
            expect.stringMatching(/^object \d{1,3} is not at \d{1,6}$/),
        ]);
    });

    it("LTV data behind the newest timestamp", async () => {
        const signed = await stampWithSession(await makeInput(true), true);
        expect(await acrobatProblems(signed)).toEqual(["something follows the newest signature"]);
    });

    it("a missing signature flag, and a PDF without a signature", async () => {
        const signed = await timestampPdf({ pdf: formWith("4 0 R"), tsa, enableLTV: false });
        expect(await acrobatProblems(edit(signed.pdf, "/SigFlags 3", "/SigFlags 0"))).toEqual([
            "/SigFlags does not announce signatures",
        ]);
        expect(await acrobatProblems(formWith("4 0 R"))).toContain("there is no signature");
    });
});
