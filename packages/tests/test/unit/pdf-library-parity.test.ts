// load.ts puts limits into the parser of the PDF library. Whatever it does, the
// result has to be the document that the library itself would load. This is the
// test to look at first when an update of the library fails.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { PDFDocument, PDFName, PDFString, PDFXRefStreamParser } from "@cantoo/pdf-lib";
import { describe, expect, it, vi } from "vitest";
import { loadPdfDocument } from "../../../core/src/pdf/load.js";
import {
    CATALOG,
    CONTENT,
    PAGE,
    PAGES,
    latin1,
    linearizedXrefStreamPdf,
} from "../utils/linearized-pdf.js";

const sha = (bytes: Uint8Array | string): string =>
    createHash("sha256").update(bytes).digest("hex").slice(0, 16);

function describeDocument(document: PDFDocument): unknown {
    const { context } = document;
    const { trailerInfo, pdfFileDetails } = context;
    return {
        header: context.header.toString(),
        encrypted: document.isEncrypted,
        largestObjectNumber: context.largestObjectNumber,
        pdfSize: pdfFileDetails.pdfSize,
        prevStartXRef: pdfFileDetails.prevStartXRef,
        useObjectStreams: pdfFileDetails.useObjectStreams,
        trailer: Object.fromEntries(
            (["Size", "Root", "Encrypt", "Info", "ID"] as const).map((key) => [
                key,
                trailerInfo[key]?.toString() ?? null,
            ])
        ),
        objects: context.enumerateIndirectObjects().map(([ref, object]) => {
            const bytes = new Uint8Array(object.sizeInBytes());
            object.copyBytesInto(bytes, 0);
            return `${ref.toString()} ${object.constructor.name} ${sha(bytes)}`;
        }),
    };
}

/** Classic table written by hand; `extra` goes into the trailer. */
function classicPdf(objects: Record<number, string>, trailer: string, base = "", prev = 0): string {
    let pdf = base === "" ? "%PDF-1.7\n" : base;
    const entries: [number, number][] = [];
    for (const [number, body] of Object.entries(objects)) {
        entries.push([Number(number), pdf.length]);
        pdf += body;
    }
    const xref = pdf.length;
    pdf += "xref\n";
    if (base === "") pdf += "0 1\n0000000000 65535 f \n";
    for (const [number, offset] of entries)
        pdf += `${String(number)} 1\n${String(offset).padStart(10, "0")} 00000 n \n`;
    pdf += `trailer\n<< ${trailer}${prev > 0 ? ` /Prev ${String(prev)}` : ""} >>\nstartxref\n${String(xref)}\n%%EOF\n`;
    return pdf;
}

const STREAM = `4 0 obj\n<< /Length ${String(CONTENT.length)} >>\nstream\n${CONTENT}\nendstream\nendobj\n`;
const INFO = "5 0 obj\n<< /Title (first) >>\nendobj\n";
const BASE = { 1: CATALOG, 2: PAGES, 3: PAGE, 4: STREAM, 5: INFO };
const TRAILER = "/Size 6 /Root 1 0 R /Info 5 0 R /ID [<01> <02>]";

async function libraryPdf(useObjectStreams: boolean, encrypted = false): Promise<Uint8Array> {
    const document = await PDFDocument.create();
    document.addPage([200, 200]);
    document.setTitle("kept title");
    const { context } = document;
    context.trailerInfo.ID = context.obj([PDFString.of("a"), PDFString.of("b")]);
    if (encrypted)
        context.trailerInfo.Encrypt = context.register(
            context.obj({ Filter: PDFName.of("Standard"), V: 1, R: 2 })
        );
    return document.save({ useObjectStreams });
}

/** Two revisions; the second is an XRef stream that names another /Info. */
async function updatedXrefStreamPdf(): Promise<Uint8Array> {
    const document = await PDFDocument.load(await libraryPdf(true), {
        updateMetadata: false,
        forIncrementalUpdate: true,
    });
    document.context.trailerInfo.Info = document.context.register(
        document.context.obj({ Title: PDFString.of("second title") })
    );
    return document.save();
}

function indirectLengthPdf(): Uint8Array {
    const data = "q\nendstream\nendobj\nQ";
    return latin1(
        classicPdf(
            {
                ...BASE,
                4: `4 0 obj\n<< /Length 6 0 R >>\nstream\n${data}\nendstream\nendobj\n`,
                6: `6 0 obj\n${String(data.length)}\nendobj\n`,
            },
            TRAILER.replace("6", "7")
        )
    );
}

const file = (path: string): Uint8Array =>
    new Uint8Array(readFileSync(fileURLToPath(new URL(path, import.meta.url))));

const first = classicPdf(BASE, TRAILER);
const SAMPLES: Record<string, () => Uint8Array | Promise<Uint8Array>> = {
    "classic table": () => latin1(first),
    "classic table, updated": () =>
        latin1(
            classicPdf(
                { 6: "6 0 obj\n<< /Title (second) >>\nendobj\n" },
                TRAILER.replace("5 0 R", "6 0 R").replace("/Size 6", "/Size 7"),
                first,
                first.lastIndexOf("xref\n0 1")
            )
        ),
    "XRef stream and object streams": () => libraryPdf(true),
    "XRef stream, updated": updatedXrefStreamPdf,
    "XRef stream, updated, cut before its startxref": async () => {
        const pdf = await updatedXrefStreamPdf();
        return pdf.subarray(0, Buffer.from(pdf).lastIndexOf("startxref"));
    },
    "XRef stream with /Encrypt": () => libraryPdf(true, true),
    "classic table with /Encrypt": () => libraryPdf(false, true),
    "linearized, XRef streams": () => linearizedXrefStreamPdf(),
    "indirect stream length": indirectLengthPdf,
    "timestamped file": () => file("../../fuzz/corpus/extract/timestamped.pdf"),
};

describe("bounded loader against the library's own load()", () => {
    it.each(Object.keys(SAMPLES))("builds the same document: %s", async (name) => {
        const bytes = await (SAMPLES[name] as () => Promise<Uint8Array>)();
        const expected = await PDFDocument.load(bytes, {
            updateMetadata: false,
            ignoreEncryption: true,
            preserveXFA: true,
        });
        const actual = await loadPdfDocument(bytes, { ignoreEncryption: true });
        expect(describeDocument(actual)).toEqual(describeDocument(expected));
    });

    it.each(["W", "Size", "Index"])(
        "keeps the trailer of an XRef stream with an unusable /%s",
        async (key) => {
            const pdf = Buffer.from(await libraryPdf(true, true));
            const at = pdf.lastIndexOf(`/${key} `);
            expect(at).toBeGreaterThan(0);
            pdf.write("/X", at, "latin1");
            const damaged = new Uint8Array(pdf);
            const { context } = await loadPdfDocument(damaged, { ignoreEncryption: true });
            // Without /Encrypt, the file would be signed as if it were plain.
            expect(context.trailerInfo.Encrypt).toBeDefined();
            expect(context.trailerInfo.Info).toBeDefined();
            await expect(loadPdfDocument(damaged)).rejects.toMatchObject({ code: "PDF_ERROR" });
        }
    );

    it("never builds the entry list of an XRef stream", async () => {
        // The list costs over 100 bytes per entry; a 4 KB file can hold 4 million.
        const parse = vi.spyOn(PDFXRefStreamParser.prototype, "parseIntoContext");
        await loadPdfDocument(await libraryPdf(true));
        expect(parse.mock.results.map(({ value }) => (value as unknown[]).length)).toEqual([0]);
    });
});
