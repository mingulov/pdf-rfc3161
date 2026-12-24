import { PDFArray, PDFDict, type PDFDocument, PDFName } from "pdf-lib-incremental-save";

/** Number of entries in the Document Security Store. */
export interface DSSInfo {
    certs: number;
    crls: number;
    ocsps: number;
}

/** Counts the DSS entries of a loaded PDF; null without a readable DSS. */
export function readDSSInfo(pdfDoc: PDFDocument): DSSInfo | null {
    try {
        const dss = pdfDoc.catalog.lookup(PDFName.of("DSS"));
        if (!(dss instanceof PDFDict)) return null;
        const count = (key: string): number => {
            const entries = dss.lookup(PDFName.of(key));
            return entries instanceof PDFArray ? entries.size() : 0;
        };
        return { certs: count("Certs"), crls: count("CRLs"), ocsps: count("OCSPs") };
    } catch {
        return null;
    }
}
