// What core does itself when it writes an update of a PDF.
// Not part of the public API.

import {
    PDFArray,
    PDFDict,
    type PDFDocument,
    PDFInvalidObject,
    PDFName,
    PDFNumber,
    PDFRef,
    PDFStream,
    PDFStreamWriter,
    PDFWriter,
    type PDFObject,
} from "@cantoo/pdf-lib";
import { type Bytes, TimestampError, TimestampErrorCode } from "../types.js";
import { encryptionOf } from "./encryption-state.js";

interface ObjectNumberContext {
    largestObjectNumber: number;
    enumerateIndirectObjects(): [PDFRef, unknown][];
}

/**
 * pdf-lib writes the classic xref /Size as largestObjectNumber + 1. Reserve
 * that final value so both an object number and the writer's /Size remain
 * exactly representable JavaScript integers.
 */
export const MAX_SUPPORTED_OBJECT_NUMBER = Number.MAX_SAFE_INTEGER - 1;

/**
 * References above this number are not reserved. It stays below the PDF 1.7
 * implementation limit of 8,388,607 objects, so new objects still fit.
 */
const MAX_RESERVED_REFERENCE = 8_000_000;

const MAX_OBJECT_HEADER_SEPARATOR_BYTES = 100;
const HEADER_SCAN_WORK_MULTIPLIER = 8;

function objectNumberError(message: string): TimestampError {
    return new TimestampError(TimestampErrorCode.PDF_ERROR, message);
}

function assertSupportedObjectNumber(value: number, description: string): void {
    if (!Number.isSafeInteger(value) || value < 0 || value > MAX_SUPPORTED_OBJECT_NUMBER) {
        throw objectNumberError(`${description} is outside the supported safe object number range`);
    }
}

function isPdfWhitespace(byte: number | undefined): boolean {
    return (
        byte === 0x00 ||
        byte === 0x09 ||
        byte === 0x0a ||
        byte === 0x0c ||
        byte === 0x0d ||
        byte === 0x20
    );
}

function isAsciiDigit(byte: number | undefined): boolean {
    return byte !== undefined && byte >= 0x30 && byte <= 0x39;
}

interface HeaderInteger {
    value: number;
    next: number;
    isSafe: boolean;
}

interface HeaderSeparators {
    next: number;
    exceedsLimit: boolean;
}

interface HeaderScanBudget {
    remaining: number;
}

/**
 * Reads a decimal token without ever converting an unsafe value through
 * Number.
 */
function readHeaderInteger(bytes: Uint8Array, offset: number): HeaderInteger {
    let next = offset;
    let value = 0;
    let isSafe = true;

    while (isAsciiDigit(bytes[next])) {
        const digit = (bytes[next] ?? 0) - 0x30;
        if (isSafe && value > Math.floor((MAX_SUPPORTED_OBJECT_NUMBER - digit) / 10)) {
            isSafe = false;
        } else if (isSafe) {
            value = value * 10 + digit;
        }
        next++;
    }

    return { value, next, isSafe };
}

/**
 * Models only the loader's whitespace/comment separators between the three
 * header tokens. The caller fails closed only after confirming the complete
 * loose header for the separator-size limit. A shared work budget also bounds
 * repeated scans of intentionally ambiguous literal/stream content.
 */
function scanHeaderSeparators(
    bytes: Uint8Array,
    offset: number,
    budget: HeaderScanBudget,
    allowEmpty = false
): HeaderSeparators | undefined {
    let next = offset;
    let count = 0;
    let sawSeparator = false;
    let exceedsLimit = false;

    for (;;) {
        while (isPdfWhitespace(bytes[next])) {
            consumeHeaderScanWork(budget);
            sawSeparator = true;
            count++;
            if (count > MAX_OBJECT_HEADER_SEPARATOR_BYTES) {
                exceedsLimit = true;
            }
            next++;
        }

        if (bytes[next] !== 0x25) {
            return sawSeparator || allowEmpty ? { next, exceedsLimit } : undefined;
        }

        sawSeparator = true;
        while (next < bytes.length && bytes[next] !== 0x0a && bytes[next] !== 0x0d) {
            consumeHeaderScanWork(budget);
            count++;
            if (count > MAX_OBJECT_HEADER_SEPARATOR_BYTES) {
                exceedsLimit = true;
            }
            next++;
        }
    }
}

function consumeHeaderScanWork(budget: HeaderScanBudget): void {
    if (budget.remaining === 0) {
        throw objectNumberError(
            "Physical PDF object header compatibility scan work budget exhausted"
        );
    }
    budget.remaining--;
}

function createHeaderScanBudget(byteLength: number): HeaderScanBudget {
    const largestMultipliableLength = Math.floor(
        Number.MAX_SAFE_INTEGER / HEADER_SCAN_WORK_MULTIPLIER
    );
    return {
        remaining:
            byteLength > largestMultipliableLength
                ? Number.MAX_SAFE_INTEGER
                : byteLength * HEADER_SCAN_WORK_MULTIPLIER,
    };
}

function isObjectKeyword(bytes: Uint8Array, offset: number): boolean {
    return bytes[offset] === 0x6f && bytes[offset + 1] === 0x62 && bytes[offset + 2] === 0x6a;
}

/**
 * Returns the largest number in a bounded loader-like `N G obj` candidate.
 * It deliberately can overestimate: a literal string or stream can contain
 * the same loose byte sequence. Overestimation reserves a safe later object
 * number; over-limit separators, unsafe matches, and exhausted scan work fail
 * closed. This is not an authoritative PDF parse.
 */
function largestPhysicalHeaderObjectNumber(pdfBytes: Uint8Array): number {
    let largest = 0;
    const budget = createHeaderScanBudget(pdfBytes.length);

    for (let offset = 0; offset < pdfBytes.length; offset++) {
        // Runs for every byte of the document, so the common case comes first.
        const byte = pdfBytes[offset] ?? 0;
        if (byte < 0x30 || byte > 0x39 || isAsciiDigit(pdfBytes[offset - 1])) continue;

        const object = readHeaderInteger(pdfBytes, offset);
        const generationSeparator = scanHeaderSeparators(pdfBytes, object.next, budget);
        if (
            generationSeparator === undefined ||
            !isAsciiDigit(pdfBytes[generationSeparator.next])
        ) {
            offset = object.next - 1;
            continue;
        }

        const generation = readHeaderInteger(pdfBytes, generationSeparator.next);
        const keywordSeparator = scanHeaderSeparators(pdfBytes, generation.next, budget, true);
        if (keywordSeparator === undefined || !isObjectKeyword(pdfBytes, keywordSeparator.next)) {
            offset = object.next - 1;
            continue;
        }

        if (generationSeparator.exceedsLimit || keywordSeparator.exceedsLimit) {
            throw objectNumberError(
                "Physical PDF object header separator exceeds the compatibility scan limit"
            );
        }

        if (!object.isSafe || !generation.isSafe) {
            throw objectNumberError(
                "Physical PDF object header contains an unsupported object or generation number"
            );
        }

        largest = Math.max(largest, object.value);
        offset = keywordSeparator.next + 2;
    }

    return largest;
}

/**
 * Largest object number that any parsed object refers to. A reference to a
 * missing object means null; giving its number to a new object would silently
 * attach that object to the old reference.
 */
function largestReferencedObjectNumber(objects: readonly [PDFRef, unknown][]): number {
    let largest = 0;
    const pending: unknown[] = objects.map(([, object]) => object);
    while (pending.length > 0) {
        const object = pending.pop();
        if (object instanceof PDFRef) {
            if (object.objectNumber <= MAX_RESERVED_REFERENCE) {
                largest = Math.max(largest, object.objectNumber);
            }
        } else if (object instanceof PDFArray) {
            for (let index = 0; index < object.size(); index++) pending.push(object.get(index));
        } else if (object instanceof PDFDict) {
            for (const [, value] of object.entries()) pending.push(value);
        } else if (object instanceof PDFStream) {
            pending.push(object.dict);
        }
    }
    return largest;
}

/**
 * Finds the largest object number in use, so that a new object never gets the
 * number of another one. The library knows only the objects that it could read;
 * damaged ones and missing ones that something still refers to count as well.
 */
export function restoreLargestObjectNumber(
    pdfBytes: Uint8Array,
    context: ObjectNumberContext
): void {
    assertSupportedObjectNumber(context.largestObjectNumber, "PDF context object number");

    let largest = context.largestObjectNumber;
    const objects = context.enumerateIndirectObjects();
    for (const [ref] of objects) {
        assertSupportedObjectNumber(ref.objectNumber, "Parsed PDF object number");
        largest = Math.max(largest, ref.objectNumber);
    }

    largest = Math.max(
        largest,
        largestReferencedObjectNumber(objects),
        largestPhysicalHeaderObjectNumber(pdfBytes)
    );
    assertSupportedObjectNumber(largest, "Computed PDF object number");
    context.largestObjectNumber = largest;
}

type DocumentSnapshot = ReturnType<PDFDocument["takeSnapshot"]>;

/** The library's own default: yield to the event loop every 50 objects. */
const WRITER_OBJECTS_PER_TICK = 50;

/**
 * Writes one update with a classic table. The library lowers `/Size` by one if
 * the highest object is not part of the update, and a reader may then ignore
 * that object. `/Size` has to stay above every object in the file.
 */
class TableUpdateWriter extends PDFWriter {
    static create(context: PDFDocument["context"], snapshot: DocumentSnapshot): TableUpdateWriter {
        return new TableUpdateWriter(context, WRITER_OBJECTS_PER_TICK, snapshot);
    }

    protected override createTrailerDict(prevStartXRef?: number): PDFDict {
        const trailer = super.createTrailerDict(prevStartXRef);
        trailer.set(PDFName.of("Size"), PDFNumber.of(this.context.largestObjectNumber + 1));
        return trailer;
    }
}

/** PDFStreamWriter's default objectsPerStream; one ObjStm reference per chunk. */
const WRITER_OBJECTS_PER_STREAM = 50;

/**
 * Counts the context's indirect objects without materializing them.
 * `enumerateIndirectObjects()` allocates an array and sorts it, which is pure
 * waste when only the count is wanted. pdf-lib keeps the objects in a Map whose
 * `.size` is O(1) but declares the field private, so read it defensively and
 * fall back to the public enumeration if a future build changes that shape.
 */
function countIndirectObjects(context: ObjectNumberContext): number {
    const objects: unknown = (context as unknown as { indirectObjects?: unknown }).indirectObjects;
    if (objects instanceof Map) {
        return objects.size;
    }
    return context.enumerateIndirectObjects().length;
}

/**
 * PDFStreamWriter invents object-stream container and cross-reference-stream
 * references starting at largestObjectNumber + 1, outside checkedRegister. It
 * creates one container per chunk of WRITER_OBJECTS_PER_STREAM compressed saved
 * objects plus one cross-reference stream, then writes /Size one past the
 * highest number it used. Counting every indirect object rather than only the
 * compressed saved subset keeps the bound conservative without walking the
 * snapshot, so proving headroom for (containers + 2) keeps every invented
 * number inside the supported safe-integer range.
 *
 * appendUpdate only uses that writer when pdfFileDetails.useObjectStreams is
 * set; the classic PDFWriter invents no references at all, and its /Size of
 * largestObjectNumber + 1 is already bounded by MAX_SUPPORTED_OBJECT_NUMBER.
 * Reserving for it too would reject classic updates that remain safe.
 */
export function assertIncrementalWriterHeadroom(
    context: ObjectNumberContext & { pdfFileDetails: { useObjectStreams: boolean } }
): void {
    if (!context.pdfFileDetails.useObjectStreams) {
        return;
    }
    const containers = Math.ceil(countIndirectObjects(context) / WRITER_OBJECTS_PER_STREAM);
    assertSupportedObjectNumber(
        context.largestObjectNumber + containers + 2,
        "PDF incremental save object allocation"
    );
}

/**
 * Returns the PDF followed by an incremental update and a line break. The
 * writer stops right after `%%EOF`; a tool that appends its own update
 * without a line break would then produce `%%EOF900 0 obj`.
 */
function concatUpdate(pdfBytes: Uint8Array, update: Uint8Array): Bytes {
    const result = new Uint8Array(pdfBytes.length + update.length + 1);
    result.set(pdfBytes, 0);
    result.set(update, pdfBytes.length);
    result[result.length - 1] = 0x0a;
    return result;
}

/**
 * Appends everything that the snapshot marks as changed, encrypted if the PDF
 * is. The only way to write an update: another one could leave out a check, or
 * put readable text into an encrypted file.
 *
 * The update has to use the cross-reference format of the last revision:
 * CoreGraphics refuses a section whose /Prev points at the other format (PR#63).
 * PDFStreamWriter invents references outside checkedRegister, so the format is
 * decided first, and then the headroom is proven.
 *
 * `PDFDocument.saveIncremental` is not used. It takes the format from the PDF
 * version, decodes the `/Metadata` stream of the catalog without a limit, and
 * refuses PDF/A-1 files with cross-reference streams.
 */
export async function appendUpdate(
    pdfBytes: Uint8Array,
    document: PDFDocument,
    snapshot: DocumentSnapshot
): Promise<Bytes> {
    const { context } = document;
    applyLastRevisionXrefFormat(pdfBytes, context);
    assertIncrementalWriterHeadroom(context);
    const encryption = encryptionOf(context);
    if (encryption !== undefined) {
        for (const [ref, object] of context.enumerateIndirectObjects()) {
            // The signature dictionary was encrypted when its bytes were fixed.
            if (snapshot.shouldSave(ref.objectNumber) && !(object instanceof PDFInvalidObject)) {
                context.assign(ref, encryption.encryptObject(ref, object));
            }
        }
    }
    const writer = context.pdfFileDetails.useObjectStreams
        ? PDFStreamWriter.forContextWithSnapshot(context, WRITER_OBJECTS_PER_TICK, snapshot)
        : TableUpdateWriter.create(context, snapshot);
    return concatUpdate(pdfBytes, await writer.serializeToBuffer());
}

/** Last position of an ASCII `keyword` at or after `from`, or -1. */
function lastKeywordIndex(bytes: Uint8Array, keyword: string, from = 0): number {
    const codes = Array.from(keyword, (character) => character.charCodeAt(0));
    const first = codes[0] ?? 0;
    let index = bytes.length - codes.length;
    while (index >= from) {
        index = bytes.lastIndexOf(first, index);
        if (index < from) return -1;
        if (codes.every((code, offset) => bytes[index + offset] === code)) return index;
        index -= 1;
    }
    return -1;
}

/** Bytes after `startxref` in which an unfinished update has to begin. */
const MAX_STARTXREF_PROBE_BYTES = 1024;

/**
 * Refuses a PDF whose end is missing. The parser repairs such a file as well as
 * it can, so it would be signed as if it were complete. A complete one names
 * its cross-reference section after its last object, and starts no other object
 * after that. Wrong offsets and text after the end are not a sign of a cut.
 */
export function assertPdfNotCutOff(pdfBytes: Uint8Array): void {
    const lastObject = lastKeywordIndex(pdfBytes, "endobj");
    // Not a PDF at all: the parser has the better message.
    if (lastObject < 0) return;
    const start = lastKeywordIndex(pdfBytes, "startxref", lastObject);
    const end = new TextDecoder("latin1").decode(
        pdfBytes.subarray(start, start < 0 ? 0 : start + MAX_STARTXREF_PROBE_BYTES)
    );
    if (!/^startxref\s{1,20}\d{1,20}\s/.test(end) || /\d\s{1,20}\d{1,5}\s{1,20}obj/.test(end)) {
        throw new TimestampError(
            TimestampErrorCode.PDF_ERROR,
            "The PDF is cut off or damaged: no cross-reference information follows its last object"
        );
    }
}

/**
 * Bytes of the file tail scanned for the terminal `startxref`. A conforming
 * trailer keeps it within the last few dozen bytes; 2 KiB absorbs generous
 * padding and stray comments without ever walking a large file.
 */
const MAX_PDF_TAIL_SCAN = 2048;

/** Enough bytes at the recorded offset to classify `xref` or an `N G obj` header. */
const MAX_XREF_PROBE_BYTES = 40;

function isXrefKeyword(bytes: Uint8Array): boolean {
    return (
        bytes[0] === 0x78 &&
        bytes[1] === 0x72 &&
        bytes[2] === 0x65 &&
        bytes[3] === 0x66 &&
        isPdfWhitespace(bytes[4])
    );
}

/**
 * The position that the file's terminal `startxref` names. Undefined whenever the
 * tail cannot be read with confidence -- notably a linearized `startxref 0`
 * sentinel, or an offset past the end of the file.
 */
export function lastStartXref(pdfBytes: Uint8Array): number | undefined {
    const decoder = new TextDecoder("latin1");
    const tail = pdfBytes.subarray(Math.max(0, pdfBytes.length - MAX_PDF_TAIL_SCAN));
    // Bounded quantifiers: these bytes are untrusted PDF input.
    const matches = [...decoder.decode(tail).matchAll(/startxref\s{1,16}(\d{1,20})/g)];
    const offset = Number(matches.at(-1)?.[1] ?? 0);
    return Number.isSafeInteger(offset) && offset > 0 && offset < pdfBytes.length
        ? offset
        : undefined;
}

/**
 * Classifies the cross-reference section at `offset`. Undefined if the bytes are
 * neither `xref` nor an object header. This is a compatibility heuristic, not a
 * PDF parse.
 */
export function xrefFormatAt(pdfBytes: Uint8Array, offset: number): "table" | "stream" | undefined {
    const probe = pdfBytes.subarray(offset, offset + MAX_XREF_PROBE_BYTES);
    if (isXrefKeyword(probe)) return "table";
    const text = new TextDecoder("latin1").decode(probe);
    return /^\d{1,20}\s{1,4}\d{1,5}\s{1,4}obj/.test(text) ? "stream" : undefined;
}

/**
 * Chooses the cross-reference format for the next incremental section.
 *
 * pdf-lib sets `pdfFileDetails.useObjectStreams` in the xref-stream parser's
 * constructor, so ANY cross-reference stream anywhere in the file's history
 * turns it on. An update chains to the LAST revision through /Prev, and a
 * section whose /Prev points at the other format is what macOS CoreGraphics
 * and strict Ghostscript refuse to follow. Sniff the physical format at the
 * final startxref offset instead.
 *
 * When the tail cannot be read, fall back to the classic table -- do NOT leave
 * pdf-lib's flag alone. Leaving it is not neutral: for a hybrid-history file
 * (xref-stream base, classic-table last revision, exactly what v0.2.0 itself
 * emitted) the flag is on, so an unreadable tail would append a cross-reference
 * STREAM over a classic TABLE. That is the inverse of the shape this fix
 * removes and strictly worse than v0.2.0, which appended a table there.
 * Clearing the flag reproduces v0.2.0's behaviour exactly for the whole
 * unreadable-tail class, which is what makes "never worse than v0.2.0" a total
 * guarantee. The accepted cost is that a stream-terminated file whose tail we
 * cannot read keeps v0.2.0's macOS bug: not a regression, and better than
 * emitting a shape no reader accepts.
 */
export function applyLastRevisionXrefFormat(
    pdfBytes: Uint8Array,
    context: { pdfFileDetails: { useObjectStreams: boolean } }
): void {
    const offset = lastStartXref(pdfBytes);
    context.pdfFileDetails.useObjectStreams =
        offset !== undefined && xrefFormatAt(pdfBytes, offset) === "stream";
}

/**
 * Allocate through pdf-lib only while its next object number remains exactly
 * representable. Callers must use this for every mutation-time registration.
 */
export function checkedRegister<T extends PDFObject>(
    context: ObjectNumberContext & { register(object: T): PDFRef },
    object: T
): PDFRef {
    assertSupportedObjectNumber(context.largestObjectNumber, "PDF context object number");
    if (context.largestObjectNumber >= MAX_SUPPORTED_OBJECT_NUMBER) {
        throw objectNumberError(
            "PDF object number allocation exceeds the supported safe integer range"
        );
    }
    const expected = context.largestObjectNumber + 1;
    const ref = context.register(object);
    if (ref.objectNumber !== expected || !Number.isSafeInteger(ref.objectNumber)) {
        throw objectNumberError(
            "PDF object allocation did not produce the expected safe object number"
        );
    }
    return ref;
}
