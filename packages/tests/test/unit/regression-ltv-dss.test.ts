import { describe, it, expect } from "vitest";
import { PDFDocument, PDFName, PDFRef } from "@cantoo/pdf-lib";
import { preparePdfForTimestamp } from "../../../core/src/pdf/prepare.js";
import { addDSS } from "../../../core/src/pdf/ltv.js";
import { TimestampErrorCode } from "../../../core/src/types.js";

async function createMalformedDssPdf(): Promise<Uint8Array> {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([100, 100]);
    const pdfBytes = await pdfDoc.save();

    const loadedPdf = await PDFDocument.load(pdfBytes, { updateMetadata: false });
    const snapshot = loadedPdf.takeSnapshot();
    const context = loadedPdf.context;
    const malformedDss = context.obj({
        Certs: context.obj({ Unexpected: PDFName.of("Dictionary") }),
    });
    loadedPdf.catalog.set(PDFName.of("DSS"), malformedDss);

    const catalogRef = context.trailerInfo.Root;
    if (catalogRef instanceof PDFRef) {
        snapshot.markRefForSave(catalogRef);
    }

    const incrementalBytes = await loadedPdf.saveIncremental(snapshot);
    const finalBytes = new Uint8Array(pdfBytes.length + incrementalBytes.length);
    finalBytes.set(pdfBytes, 0);
    finalBytes.set(incrementalBytes, pdfBytes.length);
    return finalBytes;
}

describe("Regression Tests - LTV DSS Object Number Collision", () => {
    /**
     * Regression test for the object number collision bug in addDSS.
     *
     * Problem: When addDSS loaded a PDF that had already been timestamped,
     * the PDF library's largestObjectNumber didn't account for objects
     * created in previous incremental updates. This caused new DSS objects to
     * reuse object numbers (8, 9, 10) that were already used by the timestamp
     * increment, leading to PDF corruption and Acrobat Reader Error 43.
     *
     * Fix: addDSS now scans the entire PDF for object definitions and manually
     * updates largestObjectNumber before registering new objects.
     */
    it("should not create duplicate object numbers when adding DSS to timestamped PDF", async () => {
        // 1. Create base PDF
        const doc = await PDFDocument.create();
        doc.addPage([100, 100]);
        const pdfBytes = await doc.save();

        // 2. Prepare for timestamp (this creates incremental update with objects 5, 6, 7, 8, 9)
        const prepared = await preparePdfForTimestamp(pdfBytes);

        // 3. Simulate LTV data (use minimal valid structure)
        const fakeLTVData = {
            certificates: [
                // Minimal DER certificate structure (just enough to be a valid stream)
                new Uint8Array([0x30, 0x82, 0x01, 0x00]),
                new Uint8Array([0x30, 0x82, 0x01, 0x01]),
            ],
            crls: [],
            ocspResponses: [],
        };

        // 4. Add DSS to the prepared PDF
        const pdfWithDSS = await addDSS(prepared.bytes, fakeLTVData);

        // 5. Parse the PDF to find all object definitions
        const pdfStr = new TextDecoder("latin1").decode(pdfWithDSS);
        const objMatches = [...pdfStr.matchAll(/(\d{1,20})\s+\d{1,20}\s+obj/g)];
        const objNums = objMatches.map((m) => parseInt(m[1] ?? "0", 10));

        // 6. Check for duplicates (excluding object 5 which is intentionally reused in ObjStm)
        const counts = new Map<number, number>();
        for (const num of objNums) {
            counts.set(num, (counts.get(num) ?? 0) + 1);
        }

        // The catalog is rewritten in each revision, and signing rewrites the
        // page to add the signature widget.
        // New DSS material must still receive unique object numbers.
        const base = await PDFDocument.load(pdfBytes, { updateMetadata: false });
        const catalogRef = base.context.trailerInfo.Root as PDFRef;
        const rewritten = new Set([catalogRef.objectNumber, base.getPage(0).ref.objectNumber]);
        const problematicDuplicates: number[] = [];
        for (const [objNum, count] of counts) {
            if (!rewritten.has(objNum) && count > 1) {
                problematicDuplicates.push(objNum);
            }
        }

        expect(problematicDuplicates).toEqual([]);

        // The DSS revision itself may reuse only the catalog's number.
        const numbersIn = (bytes: Uint8Array): number[] =>
            [
                ...new TextDecoder("latin1")
                    .decode(bytes)
                    .matchAll(/(\d{1,20})\s{1,20}\d{1,20}\s{1,20}obj/g),
            ].map((match) => Number(match[1]));
        const before = new Set(numbersIn(prepared.bytes));
        const added = numbersIn(pdfWithDSS.subarray(prepared.bytes.length));
        expect(added.filter((objNum) => before.has(objNum))).toEqual([catalogRef.objectNumber]);
    });

    it("should correctly embed DSS in catalog", async () => {
        // 1. Create and prepare PDF
        const doc = await PDFDocument.create();
        doc.addPage([100, 100]);
        const pdfBytes = await doc.save();

        const prepared = await preparePdfForTimestamp(pdfBytes);

        // 2. Add DSS with test certificates
        const fakeLTVData = {
            certificates: [new Uint8Array([0x30, 0x82, 0x01, 0x00])],
            crls: [],
            ocspResponses: [],
        };

        const pdfWithDSS = await addDSS(prepared.bytes, fakeLTVData);

        // 3. Verify by reloading the PDF (robust check)
        // This ensures the DSS is actually accessible via the PDF structure
        const reloadedDoc = await PDFDocument.load(pdfWithDSS);
        const { PDFName, PDFDict } = await import("@cantoo/pdf-lib");

        expect(reloadedDoc.catalog.has(PDFName.of("DSS"))).toBe(true);

        const dss = reloadedDoc.catalog.lookup(PDFName.of("DSS"));
        let certs;
        if (dss instanceof PDFDict) {
            certs = dss.lookup(PDFName.of("Certs"));
        }

        expect(certs).toBeDefined();
    });

    it("should reject a malformed existing DSS array instead of overwriting it", async () => {
        const malformedPdf = await createMalformedDssPdf();

        await expect(
            addDSS(malformedPdf, {
                certificates: [Uint8Array.of(0x30, 0x01)],
                crls: [],
                ocspResponses: [],
            })
        ).rejects.toMatchObject({ code: TimestampErrorCode.PDF_ERROR });
    });
});
