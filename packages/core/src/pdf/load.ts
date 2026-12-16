import { ParseSpeeds, PDFDocument, PDFParser } from "pdf-lib-incremental-save";
import { TimestampError, TimestampErrorCode } from "../types.js";

/**
 * Bytes one load may read: a fixed allowance plus a multiple of the input
 * size. One pass, keyword probes included, reads each byte fewer than ten
 * times, so only repeated scanning of malformed input reaches the limit.
 */
const READ_BASE_BYTES = 16 * 1024 * 1024;
const READ_INPUT_FACTOR = 32;

export interface LoadPdfOptions {
    ignoreEncryption: boolean;
}

/** Private members of the exactly pinned dependency parser used below. */
interface ParserInternals {
    bytes: { offset(): number; moveTo(offset: number): void };
    parseDocument(): Promise<PDFDocument["context"]>;
}

type DocumentConstructor = new (
    context: PDFDocument["context"],
    ignoreEncryption: boolean,
    updateMetadata: boolean
) => PDFDocument;

/**
 * `PDFDocument.load(bytes, { updateMetadata: false, ... })` with a bound on
 * the total bytes the dependency parser reads from the file.
 *
 * Malformed input can make that parser scan the same bytes a quadratic number
 * of times, or forever. It can only read bytes again after `moveTo`, so this
 * counts the bytes read between seeks. Once the budget is spent every further
 * seek throws, including the ones in the parser's own recovery paths, so the
 * error cannot be swallowed. The override lives on this parser instance, never
 * on the shared prototype. See docs/pdf-lib-incremental-save-limitations.md.
 */
export async function loadPdfDocument(
    pdfBytes: Uint8Array,
    options: LoadPdfOptions
): Promise<PDFDocument> {
    const { ignoreEncryption } = options;
    if (!(pdfBytes instanceof Uint8Array)) {
        // Keep the dependency's own argument errors.
        return PDFDocument.load(pdfBytes, { updateMetadata: false, ignoreEncryption });
    }

    // Slow is the PDFDocument.load default: yield every 100 objects.
    const parser = PDFParser.forBytesWithOptions(
        pdfBytes,
        ParseSpeeds.Slow
    ) as unknown as ParserInternals;
    const { bytes } = parser;
    const seek = bytes.moveTo.bind(bytes);
    let remaining = READ_BASE_BYTES + READ_INPUT_FACTOR * pdfBytes.length;
    let readFrom = bytes.offset();
    bytes.moveTo = (offset) => {
        remaining -= bytes.offset() - readFrom;
        if (remaining < 0) {
            throw new TimestampError(
                TimestampErrorCode.PDF_ERROR,
                "malformed PDF exceeds the parser work budget"
            );
        }
        seek(offset);
        readFrom = offset;
    };

    const context = await parser.parseDocument();
    return new (PDFDocument as unknown as DocumentConstructor)(context, ignoreEncryption, false);
}
