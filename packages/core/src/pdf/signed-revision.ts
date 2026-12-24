export type ByteRange = [number, number, number, number];

const EOF_MARKER = [0x25, 0x25, 0x45, 0x4f, 0x46];

/** Bounded, because many timestamps can end at the same place. */
const MAX_WHITESPACE_AFTER_EOF = 1024;

function isPdfWhitespace(byte: number | undefined): boolean {
    return (
        byte === 0x20 ||
        byte === 0x0a ||
        byte === 0x0d ||
        byte === 0x09 ||
        byte === 0x0c ||
        byte === 0x00
    );
}

function hexDigit(byte: number | undefined): number | undefined {
    if (byte === undefined) return undefined;
    if (byte >= 0x30 && byte <= 0x39) return byte - 0x30;
    const lower = byte | 0x20;
    return lower >= 0x61 && lower <= 0x66 ? lower - 0x57 : undefined;
}

/** Whether `bytes[start, end)` is exactly one hex string with the value `expected`. */
function isHexStringOf(
    bytes: Uint8Array,
    start: number,
    end: number,
    expected: Uint8Array
): boolean {
    if (end - start < 2 || bytes[start] !== 0x3c || bytes[end - 1] !== 0x3e) return false;
    const expectedDigit = (index: number): number | undefined => {
        const byte = expected[index >> 1];
        return byte === undefined ? undefined : index % 2 === 0 ? byte >> 4 : byte & 0x0f;
    };
    let digits = 0;
    for (let index = start + 1; index < end - 1; index += 1) {
        if (isPdfWhitespace(bytes[index])) continue;
        const digit = hexDigit(bytes[index]);
        if (digit === undefined || digit !== expectedDigit(digits)) return false;
        digits += 1;
    }
    // ISO 32000-1, 7.3.4.3: a missing last digit counts as zero.
    if (digits % 2 === 1 && expectedDigit(digits) === 0) digits += 1;
    return digits === expected.length * 2;
}

function endsWithEofMarker(bytes: Uint8Array, end: number): boolean {
    const limit = Math.max(0, end - MAX_WHITESPACE_AFTER_EOF);
    let markerEnd = end;
    while (markerEnd > limit && isPdfWhitespace(bytes[markerEnd - 1])) markerEnd -= 1;
    const markerStart = markerEnd - EOF_MARKER.length;
    return EOF_MARKER.every((byte, index) => bytes[markerStart + index] === byte);
}

/**
 * Checks that a /ByteRange leaves out exactly one hex string, the given
 * /Contents, and that it ends where the file ends or ended before an update.
 *
 * Nothing else has to be located in the file: a second copy of the token cannot
 * hide in the covered bytes, because the token contains their hash.
 */
export function assertTimestampByteRange(
    pdfBytes: Uint8Array,
    byteRange: ByteRange,
    contents: Uint8Array
): void {
    const [offset1, length1, offset2, length2] = byteRange;
    if (!byteRange.every((value) => Number.isSafeInteger(value) && value >= 0)) {
        throw new Error(
            "RFC 3161 document timestamp /ByteRange must contain non-negative safe integers"
        );
    }
    if (offset1 !== 0) {
        throw new Error("RFC 3161 document timestamp /ByteRange must begin at offset zero");
    }
    const end = offset2 + length2;
    if (!Number.isSafeInteger(end)) {
        throw new Error("RFC 3161 document timestamp /ByteRange has an unsafe endpoint");
    }
    if (length1 >= offset2) {
        throw new Error(
            "RFC 3161 document timestamp /ByteRange must be ordered, disjoint, and leave a non-empty gap"
        );
    }
    if (end > pdfBytes.length) {
        throw new Error("RFC 3161 document timestamp /ByteRange extends beyond the PDF");
    }
    if (!isHexStringOf(pdfBytes, length1, offset2, contents)) {
        throw new Error(
            "RFC 3161 document timestamp /ByteRange gap must exactly exclude its /Contents hex string"
        );
    }
    if (end !== pdfBytes.length && !endsWithEofMarker(pdfBytes, end)) {
        throw new Error(
            "RFC 3161 document timestamp /ByteRange endpoint must be the current PDF end or an earlier one"
        );
    }
}
