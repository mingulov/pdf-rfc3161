// What the rest of the library knows about the encryption of a loaded PDF. The
// ciphers are in `encryption.ts`, which is loaded only for encrypted files.

import type {
    PDFContext,
    PDFInvalidObject,
    PDFObject,
    PDFRawStream,
    PDFRef,
} from "pdf-lib-incremental-save";

export interface PdfEncryption {
    /** Decrypts the strings of a parsed object in place; streams wait until they are read. */
    decryptObject(ref: PDFRef, object: PDFObject): PDFObject;
    /** Serializes an object of an update. */
    encryptObject(ref: PDFRef, object: PDFObject): PDFInvalidObject;
}

const encryptions = new WeakMap<PDFContext, PdfEncryption>();
const lockedStreams = new WeakMap<PDFRawStream, () => Uint8Array>();

export function setEncryption(context: PDFContext, encryption: PdfEncryption): void {
    encryptions.set(context, encryption);
}

export function encryptionOf(context: PDFContext): PdfEncryption | undefined {
    return encryptions.get(context);
}

export function lockStream(stream: PDFRawStream, decrypt: () => Uint8Array): void {
    lockedStreams.set(stream, decrypt);
}

/** The contents of a stream without encryption, but with its filters. */
export function streamContents(stream: PDFRawStream): Uint8Array {
    return lockedStreams.get(stream)?.() ?? stream.contents;
}
