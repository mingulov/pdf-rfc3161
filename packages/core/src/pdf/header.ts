import { TimestampError, TimestampErrorCode } from "../types.js";
import { getLogger } from "../utils/logger.js";
import { xrefFormatAt, lastStartXref } from "./internals.js";
import { wordSearch } from "./parser-guards.js";

// Mail headers, a line break or a message of a web server can precede a PDF. That
// text is not part of it: all positions count from the header (ISO 32000-2, 7.5.2),
// and Acrobat applies this to the range of a signature, too. Some programs count
// from the first byte instead, as this library did up to 0.4.4.

/** Readers look for the header in the first 1024 bytes. */
const MAX_BYTES_BEFORE_HEADER = 1024;

const findByteRange = wordSearch("/ByteRange");
const MAX_BYTE_RANGE_LENGTH = 200;
/** No real file has so many; a hostile one could have millions. */
const MAX_BYTE_RANGES = 10_000;

const latin1 = (bytes: Uint8Array): string => new TextDecoder("latin1").decode(bytes);

/** Whether a signature leaves out its `/Contents` if its range counts from `origin`. */
function leavesOutContents(pdf: Uint8Array, origin: number, gap: number, gapEnd: number): boolean {
    return pdf[origin + gap] === 0x3c && pdf[origin + gapEnd - 1] === 0x3e;
}

function hasSignatureFromFirstByte(pdf: Uint8Array, header: number): boolean {
    let at = -1;
    for (let count = 0; count < MAX_BYTE_RANGES; count += 1) {
        at = findByteRange(pdf, at + 1);
        if (at < 0) break;
        const text = latin1(pdf.subarray(at, at + MAX_BYTE_RANGE_LENGTH));
        const range =
            /^\/ByteRange\s{0,20}\[\s{0,20}\d{1,15}\s{1,20}(\d{1,15})\s{1,20}(\d{1,15})\s/;
        const [, gap, gapEnd] = range.exec(text) ?? [];
        if (gap === undefined) continue;
        const position = [Number(gap), Number(gapEnd)] as const;
        if (
            !leavesOutContents(pdf, header, ...position) &&
            leavesOutContents(pdf, 0, ...position)
        ) {
            return true;
        }
    }
    return false;
}

function countsFromFirstByte(pdf: Uint8Array, header: number): boolean {
    const section = lastStartXref(pdf);
    if (
        section !== undefined &&
        xrefFormatAt(pdf, header + section) === undefined &&
        xrefFormatAt(pdf, section) !== undefined
    ) {
        return true;
    }
    return hasSignatureFromFirstByte(pdf, header);
}

/** The PDF without the text before its header, or undefined if positions need that text. */
function fromHeader(pdf: Uint8Array): Uint8Array | undefined {
    const header = latin1(pdf.subarray(0, MAX_BYTES_BEFORE_HEADER)).indexOf("%PDF-");
    if (header <= 0) return pdf;
    if (countsFromFirstByte(pdf, header)) return undefined;
    getLogger().warn(`Ignored ${String(header)} bytes of text in the PDF before its header`);
    return pdf.subarray(header);
}

/** The part of a file that is the PDF. */
export function pdfToRead(file: Uint8Array): Uint8Array {
    return fromHeader(file) ?? file;
}

/** The same for a PDF that gets an update. Refuses a file that cannot get a valid one. */
export function pdfToUpdate(file: Uint8Array): Uint8Array {
    const pdf = fromHeader(file);
    if (pdf !== undefined) return pdf;
    throw new TimestampError(
        TimestampErrorCode.PDF_ERROR,
        "The PDF has text before its header, and its positions count from that text. Adobe Acrobat " +
            "would show the timestamp as invalid. Use the original file, or repair it first, for " +
            "example with qpdf; a repair breaks existing signatures"
    );
}
