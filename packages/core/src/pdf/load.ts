import {
    decodePDFRawStream,
    PDFArray,
    PDFDict,
    PDFDocument,
    type PDFHexString,
    PDFName,
    PDFNumber,
    PDFObjectStreamParser,
    PDFParser,
    PDFRawStream,
    type PDFObject,
    PDFRef,
} from "@cantoo/pdf-lib";
import { TimestampError, TimestampErrorCode } from "../types.js";
import { readPassword, toBytes } from "../utils/input.js";
import { type PdfEncryption, setEncryption, streamContents } from "./encryption-state.js";
import { type GuardedParser, guardParser, PdfWorkBudget, wordSearch } from "./parser-guards.js";

export interface LoadPdfOptions {
    /** User or owner password. Without one, the empty password is tried. */
    password?: string | Uint8Array;
    /**
     * Loads an encrypted file as it is if no password opens it. Its strings and
     * streams are unreadable then, so nothing may be written to it.
     */
    ignoreEncryption?: boolean;
}

/** Private members of the library's parser of a whole document. */
interface DocumentParser extends GuardedParser {
    context: PDFDocument["context"];
    parseDocument(): Promise<PDFDocument["context"]>;
    parseIndirectObject(): Promise<PDFRef>;
    tryToParseInvalidIndirectObject(): PDFRef | undefined;
    parseObject(ref?: PDFRef): PDFObject;
    shouldWaitForTick(): boolean;
}
interface GrowingDecoder {
    ensureBuffer?(requested: number): Uint8Array;
    decode(): Uint8Array;
}

type DocumentConstructor = new (
    context: PDFDocument["context"],
    ignoreEncryption: boolean,
    updateMetadata: boolean,
    preserveXFA: boolean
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
export function decodePdfStream(source: PDFRawStream, budget: PdfWorkBudget): Uint8Array {
    const stream = PDFRawStream.of(source.dict, streamContents(source));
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

const OBJECT_ZERO = PDFRef.of(0);

/** How to read the objects of an encrypted file. */
interface Decryption {
    encryption: PdfEncryption;
    /** The object with the encryption dictionary, which is not encrypted itself. */
    dictRef: PDFRef | undefined;
    /** The objects of the first pass, still encrypted. */
    outline: PDFDocument["context"];
}

/**
 * The library searches for the end of a stream whose length is in another
 * object, and then a line break at the end of the data is lost. That spoils
 * encrypted data. After the first pass, all lengths are known.
 */
function withExactLength(
    stream: PDFRawStream,
    { outline }: Decryption,
    file: Uint8Array
): PDFRawStream {
    const { dict, contents } = stream;
    const reference = dict.get(PDFName.of("Length"));
    const length = reference instanceof PDFRef ? outline.lookup(reference) : undefined;
    if (!(length instanceof PDFNumber)) return stream;
    const missing = length.asNumber() - contents.length;
    // Anything else than a line break means that the length is wrong.
    if (missing === 0 || Math.abs(missing) > 2) return stream;
    const start = contents.byteOffset - file.byteOffset;
    return PDFRawStream.of(dict, file.subarray(start, start + length.asNumber()));
}

/**
 * What the library needs of a cross-reference stream: the dictionary, which is
 * a trailer. Nothing reads its entries, and the file decides how many there are.
 * Even a damaged one keeps its trailer: `/Encrypt` must not get lost.
 */
function trailerOnly({ dict }: PDFRawStream): PDFRawStream {
    const trailer = dict.clone();
    for (const key of ["Index", "W"]) trailer.set(PDFName.of(key), dict.context.obj([]));
    trailer.delete(PDFName.of("Filter"));
    if (!(dict.lookup(PDFName.of("Size")) instanceof PDFNumber)) {
        trailer.set(PDFName.of("Size"), PDFNumber.of(0));
    }
    return PDFRawStream.of(trailer, new Uint8Array(0));
}

/**
 * Stands between the library's parser and the objects it reads: decrypts them,
 * and keeps the two kinds of stream that the library decodes itself from it.
 * Object streams are left out for "outline", because they may be encrypted.
 */
function interceptObjects(
    parser: DocumentParser,
    budget: PdfWorkBudget,
    file: Uint8Array,
    decryption: Decryption | "outline" | undefined
): void {
    const parseObject = parser.parseObject.bind(parser);
    const parseIndirectObject = parser.parseIndirectObject.bind(parser);
    let isIndirect = false;
    let parsed: PDFObject | undefined;
    let objectStream: PDFRawStream | undefined;
    const expectIndirectObject = (): void => {
        isIndirect = true;
        parsed = objectStream = undefined;
    };

    // Also called for every value inside an object, but only the first call
    // after the header is about the object itself.
    parser.parseObject = (ref) => {
        if (!isIndirect) return parseObject(ref);
        isIndirect = false;
        parsed = parseObject(ref);
        const type =
            parsed instanceof PDFRawStream ? parsed.dict.lookup(PDFName.of("Type")) : undefined;
        if (parsed instanceof PDFRawStream && type === PDFName.of("XRef")) {
            return trailerOnly(parsed);
        }
        if (typeof decryption === "object" && ref !== undefined && ref !== decryption.dictRef) {
            if (parsed instanceof PDFRawStream) parsed = withExactLength(parsed, decryption, file);
            parsed = decryption.encryption.decryptObject(ref, parsed);
        }
        if (!(parsed instanceof PDFRawStream) || type !== PDFName.of("ObjStm")) return parsed;
        objectStream = parsed;
        return parsed.dict;
    };

    parser.parseIndirectObject = async () => {
        const start = parser.bytes.offset();
        expectIndirectObject();
        let ref: PDFRef;
        try {
            ref = await parseIndirectObject();
        } finally {
            isIndirect = false;
        }
        // A negative stream /Length can end an object before it starts. The
        // parser would then reach this object again, forever. No object at all
        // means that the library does not call parseObject anymore.
        if (parser.bytes.offset() <= start || parsed === undefined) {
            budget.read(Infinity);
            return ref;
        }
        if (objectStream !== undefined && decryption !== "outline") {
            const contents = decodePdfStream(objectStream, budget);
            const nested = PDFObjectStreamParser.forStream(
                decodedCopy(objectStream, contents),
                () => parser.shouldWaitForTick()
            );
            guardParser(nested as unknown as GuardedParser, contents, budget);
            await nested.parseIntoContext();
        }
        // The library got a stand-in for these streams.
        parser.context.assign(ref, parsed);
        // Always a free object. The library removes it too, but prints a line.
        parser.context.delete(OBJECT_ZERO);
        return ref;
    };

    // The library drops an object without an end and loads what is left. Such a
    // file is usually a partial download.
    const recover = parser.tryToParseInvalidIndirectObject.bind(parser);
    parser.tryToParseInvalidIndirectObject = () => {
        const ref = recover();
        if (ref === undefined) {
            throw new TimestampError(
                TimestampErrorCode.PDF_ERROR,
                "PDF is cut off or damaged: an object has no end"
            );
        }
        return ref;
    };
}

/**
 * Time after which reading lets other work run. The library pauses after every
 * 100 objects instead, however small, and a browser waits 4 ms each time.
 */
const MAX_BUSY_MS = 10;

/** Reads all objects of a file, with one budget for the whole load. */
async function parsePdf(
    pdfBytes: Uint8Array,
    decryption?: Decryption | "outline"
): Promise<PDFDocument["context"]> {
    const parser = PDFParser.forBytesWithOptions(pdfBytes) as unknown as DocumentParser;
    const budget = new PdfWorkBudget(pdfBytes.length);
    // Stream contents are views of the caller's array and would show later changes
    // to it, but they never leave this library and are never written again.
    guardParser(parser, pdfBytes, budget, (value, start, end) => {
        if (end - start >= MIN_REMEMBERED_HEX_STRING) hexStringSpans.set(value, [start, end]);
    });
    interceptObjects(parser, budget, pdfBytes, decryption);
    let busySince = performance.now();
    parser.shouldWaitForTick = () => {
        if (performance.now() - busySince < MAX_BUSY_MS) return false;
        busySince = performance.now();
        return true;
    };
    return parser.parseDocument();
}

/** Whether a name in the file starts with /Encrypt. Every PDF is searched, so it is fast. */
const findEncryption = wordSearch("/Encrypt");

/** Finds the encryption of a file and opens it; undefined if there is none. */
async function openDecryption(
    context: PDFDocument["context"],
    { password, ignoreEncryption }: LoadPdfOptions
): Promise<Decryption | undefined> {
    const entry = context.trailerInfo.Encrypt;
    if (entry === undefined) return undefined;
    try {
        const dict = context.lookup(entry);
        if (!(dict instanceof PDFDict)) {
            throw new TimestampError(
                TimestampErrorCode.PDF_ERROR,
                "PDF has a damaged encryption entry"
            );
        }
        const { openEncryption } = await import("./encryption.js");
        return {
            encryption: await openEncryption(context, dict, password),
            dictRef: entry instanceof PDFRef ? entry : undefined,
            outline: context,
        };
    } catch (error) {
        if (ignoreEncryption === true) return undefined;
        throw error;
    }
}

/**
 * Loads a PDF for reading or for an update, with a bound on the work.
 *
 * An encrypted file is read twice: its trailer, which names the encryption,
 * comes after the objects.
 */
export async function loadPdfDocument(
    pdf: Uint8Array,
    options: LoadPdfOptions = {}
): Promise<PDFDocument> {
    // Without a length, the parser would never reach the end of the file.
    const pdfBytes = toBytes(pdf, "pdf");
    const password = readPassword(options.password);
    const { ignoreEncryption = false } = options;

    const maybeEncrypted = findEncryption(pdfBytes, 0) >= 0;
    let context = await parsePdf(pdfBytes, maybeEncrypted ? "outline" : undefined);
    const decryption = await openDecryption(context, { password, ignoreEncryption });
    if (maybeEncrypted || decryption !== undefined) {
        context = await parsePdf(pdfBytes, decryption);
    }
    if (decryption !== undefined) setEncryption(context, decryption.encryption);
    // Without a key, the constructor refuses every file that still names an encryption.
    return new (PDFDocument as unknown as DocumentConstructor)(
        context,
        ignoreEncryption || decryption !== undefined,
        false,
        true
    );
}
