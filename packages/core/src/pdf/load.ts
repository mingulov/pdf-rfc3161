import {
    decodePDFRawStream,
    ParseSpeeds,
    PDFArray,
    PDFDict,
    PDFDocument,
    type PDFHexString,
    PDFName,
    PDFObjectStreamParser,
    PDFParser,
    PDFRawStream,
    PDFXRefStreamParser,
    type PDFObject,
    type PDFRef,
} from "pdf-lib-incremental-save";
import { TimestampError, TimestampErrorCode } from "../types.js";

/**
 * Bytes one load may read from the file: a fixed allowance plus a multiple of
 * the input size. One pass, keyword probes included, reads each byte fewer
 * than ten times, so only repeated scanning reaches the limit.
 */
const READ_BASE_BYTES = 16 * 1024 * 1024;
const READ_INPUT_FACTOR = 32;

/** Bytes the structural streams of one file may expand to, all together. */
const DECODE_BASE_BYTES = 8 * 1024 * 1024;
const DECODE_INPUT_FACTOR = 16;

/** Extra reads granted per decoded byte, enough for one pass over it. */
const READ_DECODED_FACTOR = 8;

/** Work allowance for one operation on one untrusted PDF. */
export class PdfWorkBudget {
    private reads: number;
    private decoded: number;

    constructor(inputBytes: number) {
        this.reads = READ_BASE_BYTES + READ_INPUT_FACTOR * inputBytes;
        this.decoded = DECODE_BASE_BYTES + DECODE_INPUT_FACTOR * inputBytes;
    }

    /** Charges parser reads; keeps throwing once either allowance is spent. */
    read(bytes: number): void {
        this.reads -= bytes;
        if (this.reads < 0 || this.decoded < 0) {
            throw new TimestampError(
                TimestampErrorCode.PDF_ERROR,
                "malformed PDF exceeds the parser work budget"
            );
        }
    }

    /** Charges decoder output and grants the reads to parse it once. */
    decode(bytes: number): void {
        this.decoded -= bytes;
        this.read(-READ_DECODED_FACTOR * bytes);
    }
}

export interface LoadPdfOptions {
    ignoreEncryption: boolean;
}

/** Private members of the exactly pinned dependency parser used below. */
interface SeekableBytes {
    slice(start: number, end: number): Uint8Array;
    offset(): number;
    moveTo(offset: number): void;
}
interface ParserInternals {
    bytes: SeekableBytes;
    context: PDFDocument["context"];
    parseDocument(): Promise<PDFDocument["context"]>;
    parseIndirectObject(): Promise<PDFRef>;
    parseIndirectObjectHeader(): PDFRef;
    parseObject(): PDFObject;
    parseHexString(): PDFHexString;
    skipWhitespaceAndComments(): void;
    matchKeyword(keyword: number[]): boolean;
    shouldWaitForTick(): boolean;
}
interface GrowingDecoder {
    ensureBuffer?(requested: number): Uint8Array;
    decode(): Uint8Array;
}

type DocumentConstructor = new (
    context: PDFDocument["context"],
    ignoreEncryption: boolean,
    updateMetadata: boolean
) => PDFDocument;

const hexStringSpans = new WeakMap<PDFHexString, readonly [start: number, end: number]>();
/** Every timestamp token is longer; short strings are not worth remembering. */
const MIN_REMEMBERED_HEX_STRING = 256;

/**
 * Where a long hex string stands in its file, with its delimiters. Undefined
 * for one from an object stream, which has no place of its own.
 */
export function hexStringSpan(
    value: PDFHexString
): readonly [start: number, end: number] | undefined {
    return hexStringSpans.get(value);
}

const ENDOBJ = [0x65, 0x6e, 0x64, 0x6f, 0x62, 0x6a];

/**
 * Charges every byte a parser reads. It can only read bytes again after
 * `moveTo`, so counting the bytes read between seeks covers all repetition.
 */
function meterReads(bytes: SeekableBytes, budget: PdfWorkBudget): void {
    const seek = bytes.moveTo.bind(bytes);
    let readFrom = bytes.offset();
    bytes.moveTo = (offset) => {
        budget.read(bytes.offset() - readFrom);
        seek(offset);
        readFrom = offset;
    };
}

function decodeOnce(stream: PDFRawStream, budget: PdfWorkBudget): Uint8Array {
    const decoder = decodePDFRawStream(stream) as unknown as GrowingDecoder;
    // Decoders can emit a whole bomb from one block, so charge each buffer
    // growth before it is allocated. Unfiltered streams never grow a buffer.
    const grow = decoder.ensureBuffer?.bind(decoder);
    if (grow !== undefined) {
        let charged = 0;
        decoder.ensureBuffer = (requested) => {
            if (requested > charged) {
                budget.decode(requested - charged);
                charged = requested;
            }
            return grow(requested);
        };
    }
    return decoder.decode();
}

/**
 * Decodes a stream within the budget. Filters run one at a time because a
 * chained decoder already expands its source while being constructed.
 */
export function decodePdfStream(stream: PDFRawStream, budget: PdfWorkBudget): Uint8Array {
    const { dict } = stream;
    const filter = dict.lookup(PDFName.of("Filter"));
    // Input is charged too: a rejected stream may be reached again.
    budget.read(stream.contents.length);
    if (!(filter instanceof PDFArray)) return decodeOnce(stream, budget);

    const parameters = dict.lookup(PDFName.of("DecodeParms"));
    let { contents } = stream;
    for (let index = 0; index < filter.size(); index++) {
        const step = PDFDict.withContext(dict.context);
        step.set(PDFName.of("Filter"), filter.lookup(index, PDFName));
        const stepParameters =
            parameters instanceof PDFArray ? parameters.lookupMaybe(index, PDFDict) : undefined;
        if (stepParameters !== undefined) step.set(PDFName.of("DecodeParms"), stepParameters);
        contents = decodeOnce(PDFRawStream.of(step, contents), budget);
    }
    return contents;
}

/** Copy of a stream that is already decoded, so reading it expands nothing. */
function decodedCopy(stream: PDFRawStream, contents: Uint8Array): PDFRawStream {
    const dict = stream.dict.clone();
    dict.delete(PDFName.of("Filter"));
    return PDFRawStream.of(dict, contents);
}

/** The dependency's `parseIndirectObject`, with its nested parsers metered. */
async function parseIndirectObject(
    parser: ParserInternals,
    budget: PdfWorkBudget
): Promise<PDFRef> {
    const start = parser.bytes.offset();
    const ref = parser.parseIndirectObjectHeader();
    parser.skipWhitespaceAndComments();
    const object = parser.parseObject();
    parser.skipWhitespaceAndComments();
    parser.matchKeyword(ENDOBJ);
    // A negative stream /Length can end an object before it starts. The parser
    // would then reach this object again, forever.
    if (parser.bytes.offset() <= start) budget.read(Infinity);

    const type =
        object instanceof PDFRawStream ? object.dict.lookup(PDFName.of("Type")) : undefined;
    if (object instanceof PDFRawStream && type === PDFName.of("ObjStm")) {
        const nested = PDFObjectStreamParser.forStream(
            decodedCopy(object, decodePdfStream(object, budget)),
            () => parser.shouldWaitForTick()
        );
        meterReads((nested as unknown as ParserInternals).bytes, budget);
        await nested.parseIntoContext();
    } else if (object instanceof PDFRawStream && type === PDFName.of("XRef")) {
        // Decoding still decides whether the stream is usable. The entry list
        // is sized by the file's own numbers and the dependency discards it.
        const nested = PDFXRefStreamParser.forStream(
            decodedCopy(object, decodePdfStream(object, budget))
        );
        (nested as unknown as { parseEntries(): unknown[] }).parseEntries = () => [];
        nested.parseIntoContext();
    } else {
        parser.context.assign(ref, object);
    }
    return ref;
}

/**
 * `PDFDocument.load(bytes, { updateMetadata: false, ... })` with a bound on
 * the work the dependency parser does.
 *
 * That parser trusts sizes, offsets and lengths from the file, so a small
 * malformed input can make it scan, decode or allocate without limit. One
 * budget covers the whole load. Once it is spent every further seek throws,
 * including the ones in the parser's own recovery paths, so the error cannot
 * be swallowed. The overrides live on this parser instance, never on the
 * shared prototype. See docs/pdf-lib-incremental-save-limitations.md.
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
    const budget = new PdfWorkBudget(pdfBytes.length);
    // The parser copies the contents of every stream. They are only read, so a
    // view is enough. It would show later changes of the caller's array, but no
    // stream contents ever leave this library or get written again.
    parser.bytes.slice = (start, end) => pdfBytes.subarray(start, end);
    meterReads(parser.bytes, budget);
    parser.parseIndirectObject = () => parseIndirectObject(parser, budget);
    const parseHexString = parser.parseHexString.bind(parser);
    parser.parseHexString = () => {
        const start = parser.bytes.offset();
        const value = parseHexString();
        const end = parser.bytes.offset();
        if (end - start >= MIN_REMEMBERED_HEX_STRING) hexStringSpans.set(value, [start, end]);
        return value;
    };

    const context = await parser.parseDocument();
    return new (PDFDocument as unknown as DocumentConstructor)(context, ignoreEncryption, false);
}
