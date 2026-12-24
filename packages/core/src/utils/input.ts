import { TimestampError, TimestampErrorCode } from "../types.js";

/** Names what a caller passed, for an error message. */
function describeValue(value: unknown): string {
    if (value === undefined || value === null) return String(value);
    if (Array.isArray(value)) return "an array";
    return typeof value === "object" ? "an object" : `a ${typeof value}`;
}

export function invalidArgument(message: string): TimestampError {
    return new TimestampError(TimestampErrorCode.INVALID_ARGUMENT, message);
}

/** Checks the password of a PDF, and copies it if the caller could change it. */
export function readPassword(value: unknown): string | Uint8Array | undefined {
    if (value === undefined || typeof value === "string") return value;
    if (value instanceof Uint8Array) return new Uint8Array(value);
    throw invalidArgument(`password must be a string or a Uint8Array, not ${describeValue(value)}`);
}

/** Refuses a call without its options object, which plain JavaScript allows. */
export function assertOptions(options: unknown): void {
    if (typeof options !== "object" || options === null) {
        throw invalidArgument(`options must be an object, not ${describeValue(options)}`);
    }
}

/**
 * Returns the bytes that a caller passed. It accepts an ArrayBuffer, because
 * `file.arrayBuffer()` returns one, and bytes from another realm, such as an
 * iframe. Without this check, wrong types gave wrong answers instead of errors.
 */
export function toBytes(value: unknown, name: string): Uint8Array {
    if (value instanceof Uint8Array) return value;
    const type = Object.prototype.toString.call(value);
    if (type === "[object ArrayBuffer]") return new Uint8Array(value as ArrayBuffer);
    if (ArrayBuffer.isView(value) && type === "[object Uint8Array]") {
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    throw invalidArgument(
        `${name} must be a Uint8Array or an ArrayBuffer, not ${describeValue(value)}`
    );
}
