// Limits for the parser of the PDF library. It trusts sizes, offsets and
// lengths from the file, and builds texts one character at a time, so a small
// file can make it work for minutes or use gigabytes.
//
// Every guard changes one method of our own parser instance, never the shared
// prototype, and names the file that made it necessary in the hostile samples
// of the tests. `pnpm --filter pdf-rfc3161-tests check:parser-guards` reads
// these samples with the library alone and reports the guards that an update
// has made unnecessary. See docs/pdf-library-limitations.md.

import { PDFHexString, PDFString } from "@cantoo/pdf-lib";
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

/** Members of the library's byte reader. */
export interface ParserBytes {
    peek(): number | undefined;
    peekAt(offset: number): number | undefined;
    slice(start: number, end: number): Uint8Array;
    offset(): number;
    moveTo(offset: number): void;
    next(): number;
}

/** Private members of the library's parsers that the guards replace. */
export interface GuardedParser {
    bytes: ParserBytes;
    matchKeyword(keyword: number[]): boolean;
    parseRawInt(): number;
    parseRawNumber(): number;
    parseString(): PDFString;
    parseHexString(): PDFHexString;
    parseName(): unknown;
    /** Only in the parser of a whole document. */
    matchIndirectObjectHeader?(): boolean;
    findEndOfStreamFallback?(...details: unknown[]): number;
    /** Only in versions after 2.11.1. */
    looksLikeInlineIndirectObjectHeader?(): boolean;
    lookupTrailerDict?(offset: number): unknown;
    trailerSections?: { offsets: number[]; dict: unknown }[];
}

const isDigit = (byte: number | undefined): boolean =>
    byte !== undefined && byte >= 0x30 && byte <= 0x39;
/** Digits, plus, minus and period. */
const isNumeric = (byte: number | undefined): boolean =>
    isDigit(byte) || byte === 0x2b || byte === 0x2d || byte === 0x2e;
const isLineEnd = (byte: number | undefined): boolean => byte === 0x0a || byte === 0x0d;
const isWhitespace = (byte: number | undefined): boolean =>
    byte === 0x20 || isLineEnd(byte) || byte === 0x09 || byte === 0x0c || byte === 0x00;
const DELIMITERS = new Set(Array.from("()<>[]{}/%", (character) => character.charCodeAt(0)));

/** Below this size, one character at a time is faster. */
const SHORT_TEXT_BYTES = 64;

/** Arguments of one call; far below the limit of every engine. */
const TEXT_CHUNK_BYTES = 8192;

function textBetween(bytes: ParserBytes, start: number, end: number): string {
    let text = "";
    if (end - start < SHORT_TEXT_BYTES) {
        for (let at = start; at < end; at += 1) text += String.fromCharCode(bytes.peekAt(at) ?? 0);
        return text;
    }
    for (let at = start; at < end; at += TEXT_CHUNK_BYTES) {
        const chunk = bytes.slice(at, Math.min(end, at + TEXT_CHUNK_BYTES));
        // Ten times as fast as a spread, which reads the bytes one by one.
        text += Reflect.apply(String.fromCharCode, String, chunk) as string;
    }
    return text;
}

/**
 * Charges every byte a parser reads. It can only read bytes again after
 * `moveTo`, so counting the bytes read between seeks covers all repetition.
 */
function meterReads(bytes: ParserBytes, budget: PdfWorkBudget): void {
    const seek = bytes.moveTo.bind(bytes);
    let readFrom = bytes.offset();
    bytes.moveTo = (offset) => {
        budget.read(bytes.offset() - readFrom);
        seek(offset);
        readFrom = offset;
    };
}

/** Every whole number with this many digits is exact. */
const EXACT_DIGITS = 15;

/**
 * Numbers without a line on the console for each one above the safe range,
 * and without a string that grows by one digit at a time.
 */
function readNumbersInOnePiece(parser: GuardedParser, budget: PdfWorkBudget): void {
    const { bytes } = parser;
    /** Reads digits, after what is already known to belong to the number. */
    const readNumber = (digitsFrom: number): number => {
        const start = bytes.offset();
        let end = digitsFrom;
        let value = 0;
        for (let byte = bytes.peekAt(end); isDigit(byte); byte = bytes.peekAt(end)) {
            value = value * 10 + ((byte ?? 0) - 0x30);
            end += 1;
        }
        budget.read(end - start);
        // Most numbers are short and whole.
        if (digitsFrom > start || end - start > EXACT_DIGITS || end === start) {
            value = end === start ? NaN : Number(textBetween(bytes, start, end));
        }
        if (!Number.isFinite(value)) throw new Error("PDF has an invalid number");
        bytes.moveTo(end);
        return value;
    };
    parser.parseRawInt = () => readNumber(bytes.offset());
    parser.parseRawNumber = () => {
        const start = bytes.offset();
        let offset = start;
        let byte = bytes.peekAt(offset);
        while (isDigit(byte)) byte = bytes.peekAt((offset += 1));
        if (!isNumeric(byte)) return readNumber(start);
        // Signs, digits and one period; the library accepts signs anywhere.
        while (isNumeric(byte) && byte !== 0x2e) byte = bytes.peekAt((offset += 1));
        return readNumber(byte === 0x2e ? offset + 1 : offset);
    };
}

/**
 * Strings that do not grow by one character at a time: that takes about 50
 * bytes of memory for each one, so 9 KB of compressed data needed 500 MB.
 */
function readStringsInOnePiece(
    parser: GuardedParser,
    budget: PdfWorkBudget,
    onHexString?: HexStringListener
): void {
    const { bytes } = parser;
    /** The text up to `end`, without its delimiters. */
    const take = (end: number): string => {
        const start = bytes.offset();
        budget.read(end - start);
        if (bytes.peekAt(end - 1) === undefined) throw new Error("PDF has a string without an end");
        bytes.moveTo(end);
        return textBetween(bytes, start + 1, end - 1);
    };
    parser.parseString = () => {
        let end = bytes.offset();
        let depth = 0;
        do {
            const byte = bytes.peekAt(end);
            if (byte === 0x5c) end += 1;
            else if (byte === 0x28) depth += 1;
            else if (byte === 0x29 || byte === undefined) depth -= 1;
            end += 1;
        } while (depth > 0);
        return PDFString.of(take(end));
    };
    parser.parseHexString = () => {
        const start = bytes.offset();
        let end = start;
        for (let byte = bytes.peek(); byte !== undefined && byte !== 0x3e; end += 1) {
            byte = bytes.peekAt(end + 1);
        }
        end += 1;
        const value = PDFHexString.of(take(end));
        onHexString?.(value, start, end);
        return value;
    };
}

/** PDF 1.7 allows 127 bytes; PDF 2.0 has no limit. */
const MAX_NAME_BYTES = 65_536;

/** The library keeps every name until the process ends, and grows it like a string. */
function limitNames(parser: GuardedParser, budget: PdfWorkBudget): void {
    const { bytes } = parser;
    const parseName = parser.parseName.bind(parser);
    parser.parseName = () => {
        const start = bytes.offset() + 1;
        let end = start;
        for (;;) {
            const byte = bytes.peekAt(end);
            if (byte === undefined || isWhitespace(byte) || DELIMITERS.has(byte)) break;
            end += 1;
            if (end - start > MAX_NAME_BYTES) budget.read(Infinity);
        }
        return parseName();
    };
}

/** The library seeks back after every probe, and most probes fail at the first byte. */
function matchKeywordsQuickly({ bytes }: GuardedParser): GuardedParser["matchKeyword"] {
    return (keyword) => {
        const start = bytes.offset();
        for (let index = 0; index < keyword.length; index += 1) {
            if (bytes.peekAt(start + index) !== keyword[index]) return false;
        }
        bytes.moveTo(start + keyword.length);
        return true;
    };
}

/** A search for one short word that skips most bytes of the file. */
export function wordSearch(word: string): (bytes: Uint8Array, from: number) => number {
    const codes = Array.from(word, (character) => character.charCodeAt(0));
    const last = codes.length - 1;
    // How far the search can move on when it finds a byte at the end of its window.
    const skips = new Uint8Array(256).fill(codes.length);
    codes.forEach((code, index) => (skips[code] = last - index));
    return (bytes, from) => {
        let end = from + last;
        while (end < bytes.length) {
            const skip = skips[bytes[end] ?? 0] ?? 1;
            if (skip === 0 && codes.every((code, index) => bytes[end - last + index] === code)) {
                return end - last;
            }
            end += skip || 1;
        }
        return -1;
    };
}

const findStreamKeyword = wordSearch("stream");
/** Bytes before "stream" in the longest keyword with it, "\r\nendstream". */
const STREAM_KEYWORD_LEAD = 5;

/**
 * Streams whose length is in another object. The library probes five keywords
 * at every byte of the stream: 11 s for 100 MB. All of them contain "stream".
 */
function findStreamEndsQuickly(
    parser: GuardedParser,
    budget: PdfWorkBudget,
    source: Uint8Array
): void {
    const { bytes } = parser;
    const next = bytes.next.bind(bytes);
    const findEnd = parser.findEndOfStreamFallback?.bind(parser);
    if (findEnd === undefined) return;
    parser.findEndOfStreamFallback = (...details) => {
        let keyword = -1;
        bytes.next = () => {
            const offset = bytes.offset() + 1;
            if (keyword < offset) {
                keyword = findStreamKeyword(source, offset);
                if (keyword < 0) keyword = source.length + STREAM_KEYWORD_LEAD;
            }
            const target = Math.max(offset, keyword - STREAM_KEYWORD_LEAD);
            budget.read(target - offset);
            bytes.moveTo(target);
            return 0;
        };
        try {
            return findEnd(...details);
        } finally {
            bytes.next = next;
        }
    };
}

const OBJ = Array.from("obj", (character) => character.charCodeAt(0));

/** The first offset after any whitespace and comments. */
function afterSeparators(bytes: ParserBytes, start: number, budget: PdfWorkBudget): number {
    let offset = start;
    for (;;) {
        const byte = bytes.peekAt(offset);
        if (byte === 0x25) {
            while (bytes.peekAt(offset) !== undefined && !isLineEnd(bytes.peekAt(offset))) {
                offset += 1;
            }
        } else if (isWhitespace(byte)) {
            offset += 1;
        } else {
            budget.read(offset - start);
            return offset;
        }
    }
}

/**
 * Text between two objects. The library tries to read an object at every byte
 * of it, and throws and catches an error each time: 6 s for 1 MB.
 */
function skipTextQuickly(parser: GuardedParser, budget: PdfWorkBudget): void {
    const { bytes } = parser;
    const matchHeader = parser.matchIndirectObjectHeader?.bind(parser);
    if (matchHeader === undefined) return;
    const looksLikeHeader = (): boolean => {
        let offset = bytes.offset();
        for (let count = 0; count < 2; count += 1) {
            const start = afterSeparators(bytes, offset, budget);
            offset = start;
            while (isDigit(bytes.peekAt(offset))) offset += 1;
            budget.read(offset - start);
            if (offset === start) return false;
        }
        offset = afterSeparators(bytes, offset, budget);
        return OBJ.every((code, index) => bytes.peekAt(offset + index) === code);
    };
    parser.matchIndirectObjectHeader = () => looksLikeHeader() && matchHeader();
}

/**
 * Comments that contain digits. Versions after 2.11.1 look for an object at
 * every digit of a comment, and read all digits that follow each time.
 */
function skipCommentsQuickly(parser: GuardedParser): void {
    const { bytes } = parser;
    const looksLikeHeader = parser.looksLikeInlineIndirectObjectHeader?.bind(parser);
    if (looksLikeHeader === undefined) return;
    // If the first digit does not start an object, the ones after it do not either.
    parser.looksLikeInlineIndirectObjectHeader = () =>
        !isDigit(bytes.peekAt(bytes.offset() - 1)) && looksLikeHeader();
}

/**
 * Trailers that name each other. Versions after 2.11.1 search all trailers of
 * the file for every link of the chain: 6 s for 1.2 MB.
 */
function findTrailersQuickly(parser: GuardedParser, budget: PdfWorkBudget): void {
    const { bytes } = parser;
    if (parser.lookupTrailerDict === undefined) return;
    let trailers: Map<number, { order: number; dict: unknown }> | undefined;
    parser.lookupTrailerDict = (offset) => {
        // The chain is followed after the last trailer was read.
        if (trailers === undefined) {
            trailers = new Map();
            for (const [order, { offsets, dict }] of (parser.trailerSections ?? []).entries()) {
                for (const at of offsets) if (!trailers.has(at)) trailers.set(at, { order, dict });
            }
        }
        const exact = trailers.get(offset);
        const next = trailers.get(offset < 0 ? offset : afterSeparators(bytes, offset, budget));
        if (exact === undefined || next === undefined) return (exact ?? next)?.dict;
        return exact.order < next.order ? exact.dict : next.dict;
    };
}

/** Told about every hexadecimal string and where it stands. */
type HexStringListener = (value: PDFHexString, start: number, end: number) => void;

/**
 * Puts all limits into one parser: of a document, or of an object stream.
 * `source` is what it reads. The parser copies the contents of every stream, and
 * many objects may share the same bytes. They are only read, so a view is enough.
 */
export function guardParser(
    parser: GuardedParser,
    source: Uint8Array,
    budget: PdfWorkBudget,
    onHexString?: HexStringListener
): void {
    parser.bytes.slice = (start, end) => source.subarray(start, end);
    meterReads(parser.bytes, budget);
    parser.matchKeyword = matchKeywordsQuickly(parser);
    readNumbersInOnePiece(parser, budget);
    readStringsInOnePiece(parser, budget, onHexString);
    limitNames(parser, budget);
    skipTextQuickly(parser, budget);
    skipCommentsQuickly(parser);
    findTrailersQuickly(parser, budget);
    findStreamEndsQuickly(parser, budget, source);
}
