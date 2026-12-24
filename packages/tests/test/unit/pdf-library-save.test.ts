import { deflateSync } from "node:zlib";
import {
    PDFDict,
    PDFDocument,
    PDFName,
    PDFRawStream,
    PDFStreamWriter,
    PDFString,
} from "@cantoo/pdf-lib";
import { afterEach, describe, expect, it, vi } from "vitest";
import { extractTimestamps } from "pdf-rfc3161";
import { preparePdfForTimestamp } from "../../../core/src/pdf/prepare.js";
import { updateValidationStore } from "../../../core/src/pdf/validation-store.js";
import { linearizedXrefStreamPdf } from "../utils/linearized-pdf.js";
import { lastXrefFormat } from "../utils/xref-format.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

// What a save must not do besides appending our own objects. The library's
// saveIncremental() decodes the catalog /Metadata stream to look for PDF/A,
// outside the parser work budget, and refuses PDF/A-1 with XRef streams.

const PDFA_1B = `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"><pdfaid:part>1</pdfaid:part><pdfaid:conformance>B</pdfaid:conformance></rdf:Description></rdf:RDF></x:xmpmeta>`;

async function xrefStreamPdfWithMetadata(xmp: string): Promise<Uint8Array> {
    const document = await PDFDocument.create();
    document.addPage([100, 100]);
    const data = new Uint8Array(deflateSync(xmp));
    const { context } = document;
    const dict = context.obj({
        Type: "Metadata",
        Subtype: "XML",
        Filter: "FlateDecode",
        Length: data.length,
    });
    document.catalog.set(PDFName.of("Metadata"), context.register(PDFRawStream.of(dict, data)));
    await document.flush();
    return PDFStreamWriter.forContext(context, 50).serializeToBuffer();
}

async function prepare(pdf: Uint8Array): Promise<Uint8Array> {
    return (await preparePdfForTimestamp(pdf)).bytes;
}

const DSS = {
    validationData: { certificates: [Uint8Array.of(0x30, 0x00)], crls: [], ocspResponses: [] },
};
const updateOf = (input: Uint8Array, output: Uint8Array): string =>
    new TextDecoder("latin1").decode(output.subarray(input.length));

describe("incremental saves with @cantoo/pdf-lib", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("signs and extends a PDF/A-1 file that has XRef streams", async () => {
        const input = await xrefStreamPdfWithMetadata(PDFA_1B);

        for (const output of [await prepare(input), await updateValidationStore(input, DSS)]) {
            expect(lastXrefFormat(output)).toBe("stream");
            expect(updateOf(input, output)).not.toContain("/Metadata <<");
        }
    });

    it("never uses saveIncremental, which decodes /Metadata without a limit", async () => {
        const save = vi.spyOn(PDFDocument.prototype, "saveIncremental");
        const input = await xrefStreamPdfWithMetadata(" ".repeat(1024));

        await prepare(input);
        await updateValidationStore(input, DSS);

        expect(save).not.toHaveBeenCalled();
    });

    it.each([false, true])(
        "keeps /Size above every object when an update adds none (XRef stream: %s)",
        async (useObjectStreams: boolean) => {
            // The library's table writer lowers /Size when the highest object
            // is not part of the update, so strict readers would drop it.
            const first = await updateValidationStore(await makeInput(useObjectStreams), DSS);
            const highest = (await PDFDocument.load(first, { updateMetadata: false })).context
                .largestObjectNumber;

            const second = await updateValidationStore(first, DSS);

            const size = /\/Size (\d{1,6})/.exec(updateOf(first, second))?.[1];
            expect(Number(size)).toBeGreaterThan(highest);
        }
    );

    it.each([
        ["inside a stream", "endstream"],
        ["inside a dictionary", "/MediaBox"],
    ])("rejects a file cut off %s", async (_: string, marker: string) => {
        // The library drops an object that never closes and loads the rest, so
        // a partial download would be timestamped as if it were the document.
        const whole = linearizedXrefStreamPdf();
        const end = new TextDecoder("latin1").decode(whole).lastIndexOf(marker);
        const cut = whole.slice(0, end);
        const error = { code: "PDF_ERROR" };

        await expect(prepare(cut)).rejects.toMatchObject(error);
        await expect(extractTimestamps(cut)).rejects.toMatchObject(error);
        await expect(updateValidationStore(cut, DSS)).rejects.toMatchObject(error);
    });

    it("keeps XFA form data", async () => {
        const document = await PDFDocument.create();
        document.addPage([100, 100]);
        document.catalog.set(
            PDFName.of("AcroForm"),
            document.context.obj({ Fields: [], XFA: PDFString.of("<xdp/>") })
        );
        const signed = await prepare(await document.save({ useObjectStreams: false }));

        const reloaded = await PDFDocument.load(signed, { updateMetadata: false });
        const form = reloaded.catalog.lookup(PDFName.of("AcroForm"), PDFDict);
        expect(form.get(PDFName.of("XFA"))?.toString()).toBe("(<xdp/>)");
    });
});
