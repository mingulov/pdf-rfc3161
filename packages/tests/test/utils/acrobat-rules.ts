import {
    PDFArray,
    PDFDict,
    PDFDocument,
    PDFName,
    PDFNull,
    PDFNumber,
    PDFRef,
    type PDFObject,
} from "pdf-lib-incremental-save";

// Acrobat Reader is stricter than this library, pyHanko, qpdf and Poppler, and
// it cannot run in CI. These rules come from files that a person opened in
// Acrobat Reader in December 2026 and that all other tools accepted:
// - Data after the newest timestamp makes it invalid.
// - No signature is shown when a null or a missing object comes before it in the
//   form, also when that entry is inside another field.
// /SigFlags is checked as a precaution. When a manual check finds another case,
// add it here first.

/** What Acrobat finds in a list, up to the first null or missing object. */
function entriesAcrobatReads(
    context: PDFDocument["context"],
    list: PDFObject | undefined,
    withKids: boolean
): PDFRef[] {
    const refs: PDFRef[] = [];
    /** Returns false when Acrobat stops reading. */
    const read = (rawList: PDFObject | undefined): boolean => {
        const array = rawList instanceof PDFRef ? context.lookup(rawList) : rawList;
        if (!(array instanceof PDFArray)) return true;
        return array.asArray().every((entry) => {
            const value = entry instanceof PDFRef ? context.lookup(entry) : entry;
            if (value === undefined || value === PDFNull) return false;
            if (entry instanceof PDFRef) refs.push(entry);
            const isField = withKids && value instanceof PDFDict;
            return !isField || read(value.get(PDFName.of("Kids")));
        });
    };
    read(list);
    return refs;
}

/** Reasons why Acrobat would not show the newest timestamp as valid. */
export async function acrobatProblems(pdf: Uint8Array): Promise<string[]> {
    const { context, catalog } = await PDFDocument.load(pdf, { updateMetadata: false });
    const problems: string[] = [];
    const form = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
    const visibleFields = entriesAcrobatReads(context, form?.get(PDFName.of("Fields")), true);
    let signedEnd = 0;
    let signatures = 0;

    for (const [ref, object] of context.enumerateIndirectObjects()) {
        if (!(object instanceof PDFDict)) continue;
        if (object.get(PDFName.of("FT")) !== PDFName.of("Sig")) continue;
        const signature = object.lookupMaybe(PDFName.of("V"), PDFDict);
        if (signature === undefined) continue;
        signatures += 1;

        const range = signature.lookup(PDFName.of("ByteRange"), PDFArray);
        const end = [2, 3].map((index) => range.lookup(index, PDFNumber).asNumber());
        signedEnd = Math.max(signedEnd, (end[0] ?? 0) + (end[1] ?? 0));

        const label = `signature field ${ref.toString()}`;
        if (!visibleFields.includes(ref)) problems.push(`${label} is not found through /Fields`);
        const page = object.lookupMaybe(PDFName.of("P"), PDFDict);
        if (!entriesAcrobatReads(context, page?.get(PDFName.of("Annots")), false).includes(ref)) {
            problems.push(`${label} is not found through /Annots of its page`);
        }
    }

    if (signatures === 0) problems.push("there is no signature");
    if (signedEnd !== pdf.length) problems.push("something follows the newest signature");
    const flags = form?.lookupMaybe(PDFName.of("SigFlags"), PDFNumber)?.asNumber() ?? 0;
    if ((flags & 3) !== 3) problems.push("/SigFlags does not announce signatures");
    return problems;
}
