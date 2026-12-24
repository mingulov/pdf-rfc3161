import {
    decodePDFRawStream,
    PDFArray,
    PDFDict,
    PDFDocument,
    PDFName,
    PDFNull,
    PDFNumber,
    PDFRawStream,
    PDFRef,
    type PDFObject,
} from "@cantoo/pdf-lib";

// Acrobat Reader is stricter than this library, pyHanko, qpdf and Poppler, and
// it cannot run in CI. These rules come from files that a person opened in
// Acrobat Reader in December 2026 and that all other tools accepted:
// - Data after the newest timestamp makes it invalid.
// - No signature is shown when a null or a missing object comes before it in the
//   form, also when that entry is inside another field.
// - All positions count from the header, also when text comes before it, and also
//   the range that a signature covers.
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

/** Object number and position of each object in a cross-reference stream. */
function streamEntries(stream: PDFRawStream): [number, number][] {
    const numbers = (key: string): number[] =>
        (stream.dict.lookupMaybe(PDFName.of(key), PDFArray)?.asArray() ?? []).map((value) =>
            (value as PDFNumber).asNumber()
        );
    const widths = numbers("W");
    const size = stream.dict.lookup(PDFName.of("Size"), PDFNumber).asNumber();
    const index = numbers("Index");
    const data = decodePDFRawStream(stream).decode();
    let at = 0;
    const read = (width = 0): number => {
        const value = data.subarray(at, at + width).reduce((sum, byte) => sum * 256 + byte, 0);
        at += width;
        return value;
    };
    const entries: [number, number][] = [];
    const sections = index.length > 0 ? index : [0, size];
    for (let section = 0; section < sections.length; section += 2) {
        for (let offset = 0; offset < (sections[section + 1] ?? 0); offset += 1) {
            const [type, position] = [read(widths[0]), read(widths[1])];
            read(widths[2]);
            if (type === 1) entries.push([(sections[section] ?? 0) + offset, position]);
        }
    }
    return entries;
}

/** Object number and position of each object in a table, which `text` starts with. */
function tableEntries(text: string): [number, number][] {
    const entries: [number, number][] = [];
    let objectNumber = 0;
    for (const line of text.slice(0, text.indexOf("trailer")).split("\n").slice(1)) {
        const [first = "", , type] = line.trim().split(/ {1,3}/);
        if (type === undefined) {
            objectNumber = Number(first);
        } else {
            if (type === "n") entries.push([objectNumber, Number(first)]);
            objectNumber += 1;
        }
    }
    return entries;
}

/** Positions in the newest cross-reference section that lead elsewhere. */
function wrongPositions(pdf: Uint8Array, context: PDFDocument["context"]): string[] {
    const file = Buffer.from(pdf).toString("latin1");
    const text = file.slice(file.indexOf("%PDF-"));
    const start = Number(/startxref\s{1,9}(\d{1,10})\s{1,9}%%EOF\s{0,9}$/.exec(text)?.[1]);
    const section = text.slice(start);
    const stream = /^(\d{1,9}) (\d{1,5}) obj/.exec(section);
    let entries: [number, number][];
    if (section.startsWith("xref\n")) {
        entries = tableEntries(section);
    } else {
        const object = context.lookup(
            PDFRef.of(Number(stream?.[1] ?? 0), Number(stream?.[2] ?? 0))
        );
        if (!(object instanceof PDFRawStream)) return ["startxref leads nowhere"];
        entries = streamEntries(object);
    }
    return entries
        .filter(([number, position]) => !text.startsWith(`${String(number)} `, position))
        .map(([number, position]) => `object ${String(number)} is not at ${String(position)}`);
}

/** Reasons why Acrobat would not show the newest timestamp as valid. */
export async function acrobatProblems(pdf: Uint8Array): Promise<string[]> {
    const { context, catalog } = await PDFDocument.load(pdf, { updateMetadata: false });
    const problems: string[] = [];
    const form = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
    const visibleFields = entriesAcrobatReads(context, form?.get(PDFName.of("Fields")), true);
    const text = Buffer.from(pdf).toString("latin1");
    const header = text.indexOf("%PDF-");
    let signedEnd = 0;
    let signatures = 0;

    for (const [ref, object] of context.enumerateIndirectObjects()) {
        if (!(object instanceof PDFDict)) continue;
        if (object.get(PDFName.of("FT")) !== PDFName.of("Sig")) continue;
        const signature = object.lookupMaybe(PDFName.of("V"), PDFDict);
        if (signature === undefined) continue;
        signatures += 1;

        const range = signature.lookup(PDFName.of("ByteRange"), PDFArray);
        const [, gap = 0, gapEnd = 0, length = 0] = range
            .asArray()
            .map((value) => (value as PDFNumber).asNumber());
        signedEnd = Math.max(signedEnd, header + gapEnd + length);

        const label = `signature field ${ref.toString()}`;
        if (text[header + gap] !== "<" || text[header + gapEnd - 1] !== ">") {
            problems.push(`${label} does not count its range from the header`);
        }
        if (!visibleFields.includes(ref)) problems.push(`${label} is not found through /Fields`);
        const page = object.lookupMaybe(PDFName.of("P"), PDFDict);
        if (!entriesAcrobatReads(context, page?.get(PDFName.of("Annots")), false).includes(ref)) {
            problems.push(`${label} is not found through /Annots of its page`);
        }
    }

    problems.push(...wrongPositions(pdf, context));
    if (signatures === 0) problems.push("there is no signature");
    if (signedEnd !== pdf.length) problems.push("something follows the newest signature");
    const flags = form?.lookupMaybe(PDFName.of("SigFlags"), PDFNumber)?.asNumber() ?? 0;
    if ((flags & 3) !== 3) problems.push("/SigFlags does not announce signatures");
    return problems;
}
