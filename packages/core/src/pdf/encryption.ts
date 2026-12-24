// The standard security handler of ISO 32000-2, 7.6: everything that a password
// protects, in revisions 2 to 6. It covers what an update needs: to open the key,
// to read strings and streams, and to encrypt the objects that are appended.

import {
    PDFArray,
    PDFBool,
    type PDFContext,
    PDFDict,
    pdfDocEncodingDecode,
    PDFHexString,
    PDFInvalidObject,
    PDFName,
    PDFNumber,
    type PDFObject,
    PDFRawStream,
    type PDFRef,
    PDFStream,
    PDFString,
} from "@cantoo/pdf-lib";
import { TimestampError, TimestampErrorCode } from "../types.js";
import { bytesToHex, toArrayBuffer } from "../utils.js";
import { subtleCrypto } from "../utils/web-crypto.js";
import { Aes, concat, md5, rc4 } from "./ciphers.js";
import { lockStream, type PdfEncryption, streamContents } from "./encryption-state.js";

const PASSWORD_PADDING = Uint8Array.of(
    ...[0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa],
    ...[0x01, 0x08, 0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe],
    ...[0x64, 0x53, 0x69, 0x7a]
);
const AES_SALT = Uint8Array.of(0x73, 0x41, 0x6c, 0x54);
const NOTHING = new Uint8Array(0);

type Method = "none" | "rc4" | "aes";

interface Cipher {
    encrypt(data: Uint8Array): Uint8Array;
    decrypt(data: Uint8Array): Uint8Array;
}
const NO_CIPHER: Cipher = { encrypt: (data) => data, decrypt: (data) => data };

function pdfError(message: string): TimestampError {
    return new TimestampError(TimestampErrorCode.PDF_ERROR, message);
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return left.length === right.length && left.every((value, index) => value === right[index]);
}

// ---- The key of the file ----

interface EncryptionValues {
    version: number;
    revision: number;
    /** Bytes of the file key in revisions 2 to 4. */
    keyLength: number;
    owner: Uint8Array;
    user: Uint8Array;
    ownerKey: Uint8Array;
    userKey: Uint8Array;
    permissions: number;
    encryptMetadata: boolean;
    fileId: Uint8Array;
}

function readValues(context: PDFContext, dict: PDFDict): EncryptionValues {
    if (dict.lookup(PDFName.of("Filter")) !== PDFName.of("Standard")) {
        throw pdfError("PDF is encrypted for certificates; only passwords are supported");
    }
    const number = (key: string, fallback: number): number => {
        const value = dict.lookup(PDFName.of(key));
        return value instanceof PDFNumber ? value.asNumber() : fallback;
    };
    const string = (key: string, length: number): Uint8Array => {
        const value = dict.lookup(PDFName.of(key));
        const bytes =
            value instanceof PDFString || value instanceof PDFHexString ? value.asBytes() : NOTHING;
        if (bytes.length < length) throw pdfError(`PDF has a damaged encryption entry /${key}`);
        return bytes.subarray(0, length);
    };

    const version = number("V", 0);
    const revision = number("R", 0);
    const isAes256 = version === 5 && (revision === 5 || revision === 6);
    if (!isAes256 && !([1, 2, 4].includes(version) && [2, 3, 4].includes(revision))) {
        throw pdfError(
            `PDF uses an unsupported encryption (version ${String(version)}, revision ${String(revision)})`
        );
    }
    const metadata = dict.lookup(PDFName.of("EncryptMetadata"));
    const rawIds = context.trailerInfo.ID;
    const ids = rawIds === undefined ? undefined : context.lookup(rawIds);
    const id = ids instanceof PDFArray && ids.size() > 0 ? ids.lookup(0) : undefined;
    const bits = number("Length", 40);
    return {
        version,
        revision,
        keyLength: version === 1 ? 5 : version === 4 ? 16 : Math.min(16, Math.max(5, bits >> 3)),
        owner: string("O", isAes256 ? 48 : 32),
        user: string("U", isAes256 ? 48 : 32),
        ownerKey: isAes256 ? string("OE", 32) : NOTHING,
        userKey: isAes256 ? string("UE", 32) : NOTHING,
        permissions: number("P", 0) | 0,
        encryptMetadata: !(metadata instanceof PDFBool && !metadata.asBoolean()),
        fileId: id instanceof PDFString || id instanceof PDFHexString ? id.asBytes() : NOTHING,
    };
}

/** RC4 with the key, and from revision 3 on 19 more times with a changed one. */
function rc4Rounds(
    key: Uint8Array,
    data: Uint8Array,
    revision: number,
    backwards = false
): Uint8Array {
    if (revision === 2) return rc4(key, data);
    let out = data;
    for (let step = 0; step < 20; step++) {
        const round = backwards ? 19 - step : step;
        out = rc4(
            key.map((value) => value ^ round),
            out
        );
    }
    return out;
}

/** Algorithms 2, 4, 5 and 6: the key of revisions 2 to 4, if the user password is right. */
function keyFromUserPassword(
    values: EncryptionValues,
    password: Uint8Array
): Uint8Array | undefined {
    const { revision, keyLength, fileId } = values;
    const permissions = new Uint8Array(4);
    new DataView(permissions.buffer).setInt32(0, values.permissions, true);
    let key = md5(
        concat(password, PASSWORD_PADDING).subarray(0, 32),
        values.owner,
        permissions,
        fileId,
        revision === 4 && !values.encryptMetadata ? new Uint8Array(4).fill(0xff) : NOTHING
    );
    for (let turn = 0; revision > 2 && turn < 50; turn++) key = md5(key.subarray(0, keyLength));
    key = key.slice(0, keyLength);
    const expected =
        revision === 2
            ? rc4(key, PASSWORD_PADDING)
            : rc4Rounds(key, md5(PASSWORD_PADDING, fileId), revision);
    return sameBytes(expected, values.user.subarray(0, expected.length)) ? key : undefined;
}

/** Algorithm 7: the owner password opens the user password. */
function keyFromOwnerPassword(
    values: EncryptionValues,
    password: Uint8Array
): Uint8Array | undefined {
    let key = md5(concat(password, PASSWORD_PADDING).subarray(0, 32));
    for (let turn = 0; values.revision > 2 && turn < 50; turn++) key = md5(key);
    const userPassword = rc4Rounds(
        key.slice(0, values.keyLength),
        values.owner,
        values.revision,
        true
    );
    return keyFromUserPassword(values, userPassword);
}

async function sha(bits: number, ...parts: Uint8Array[]): Promise<Uint8Array> {
    const data = toArrayBuffer(concat(...parts));
    return new Uint8Array(await subtleCrypto().digest(`SHA-${String(bits)}`, data));
}

/** Algorithm 2.B; revision 5 uses only its first step. */
async function passwordHash(
    revision: number,
    password: Uint8Array,
    salt: Uint8Array,
    user: Uint8Array
): Promise<Uint8Array> {
    let key = await sha(256, password, salt, user);
    // The last byte of a round is at most 255, so there are at most 287 rounds.
    for (let round = 0, last = 0; revision > 5 && (round < 64 || last > round - 32); round++) {
        const unit = concat(password, key, user);
        const repeated = new Uint8Array(unit.length * 64);
        for (let index = 0; index < 64; index++) repeated.set(unit, index * unit.length);
        const mixed = new Aes(key.subarray(0, 16)).encryptBlocks(key.subarray(16, 32), repeated);
        const sum = mixed.subarray(0, 16).reduce((total, value) => total + value, 0);
        key = await sha(256 + 128 * (sum % 3), mixed);
        last = mixed.at(-1) ?? 0;
    }
    return key.subarray(0, 32);
}

/** Algorithm 2.A: the key of revisions 5 and 6. */
async function keyOfAes256(
    values: EncryptionValues,
    password: Uint8Array
): Promise<Uint8Array | undefined> {
    const { revision, user } = values;
    for (const [check, wrappedKey, extra] of [
        [user, values.userKey, NOTHING],
        [values.owner, values.ownerKey, user],
    ] as const) {
        const hash = await passwordHash(revision, password, check.subarray(32, 40), extra);
        if (!sameBytes(hash, check.subarray(0, 32))) continue;
        const key = await passwordHash(revision, password, check.subarray(40, 48), extra);
        return new Aes(key).decryptBlocks(new Uint8Array(16), wrappedKey);
    }
    return undefined;
}

/** The byte forms that programs give to a password. */
function encodingsOf(password: string | Uint8Array, revision: number): Uint8Array[] {
    if (password instanceof Uint8Array) return [password];
    const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
    if (revision >= 5) return [utf8(password.normalize("NFKC")), utf8(password)];
    const alphabet = pdfDocEncodingDecode(Uint8Array.from({ length: 256 }, (_, index) => index));
    const codes = Array.from(password, (character) => alphabet.indexOf(character));
    return codes.includes(-1) ? [utf8(password)] : [Uint8Array.from(codes), utf8(password)];
}

async function openKey(
    values: EncryptionValues,
    password: string | Uint8Array | undefined
): Promise<Uint8Array> {
    for (const encoded of encodingsOf(password ?? "", values.revision)) {
        const key =
            values.version === 5
                ? await keyOfAes256(values, encoded.subarray(0, 127))
                : (keyFromUserPassword(values, encoded) ?? keyFromOwnerPassword(values, encoded));
        if (key !== undefined) return key;
    }
    throw new TimestampError(
        TimestampErrorCode.PASSWORD_ERROR,
        password === undefined
            ? "PDF is encrypted and needs a password"
            : "PDF is encrypted and the password is wrong"
    );
}

// ---- The objects of the file ----

const IDENTITY = PDFName.of("Identity");

/** The cipher that a crypt filter names. */
function methodOf(dict: PDFDict, version: number, name: PDFObject | undefined): Method {
    if (version < 4) return "rc4";
    if (name === undefined || name === IDENTITY) return "none";
    const filters = dict.lookup(PDFName.of("CF"));
    const filter =
        filters instanceof PDFDict && name instanceof PDFName ? filters.lookup(name) : undefined;
    const method = filter instanceof PDFDict ? filter.lookup(PDFName.of("CFM")) : undefined;
    if (method === PDFName.of(version === 5 ? "AESV3" : "AESV2")) return "aes";
    if (method === PDFName.of("V2") && version === 4) return "rc4";
    throw pdfError(`PDF uses an unsupported encryption (cipher ${String(method)})`);
}

/** The /Contents of a signature is never encrypted (ISO 32000-2, 7.6.2). */
function isSignature(dict: PDFDict): boolean {
    const type = dict.get(PDFName.of("Type"));
    return (
        type === PDFName.of("Sig") ||
        type === PDFName.of("DocTimeStamp") ||
        dict.has(PDFName.of("ByteRange"))
    );
}

/** Changes every string inside an object, but follows no references. */
function mapStrings(value: PDFObject, change: (bytes: Uint8Array) => Uint8Array): PDFObject {
    if (value instanceof PDFString || value instanceof PDFHexString) {
        return PDFHexString.of(bytesToHex(change(value.asBytes())));
    }
    if (value instanceof PDFArray) {
        for (let index = 0; index < value.size(); index++) {
            value.set(index, mapStrings(value.get(index), change));
        }
    } else if (value instanceof PDFDict) {
        const contents = isSignature(value) ? PDFName.of("Contents") : undefined;
        for (const [key, entry] of value.entries()) {
            if (key !== contents) value.set(key, mapStrings(entry, change));
        }
    } else if (value instanceof PDFStream) {
        mapStrings(value.dict, change);
    }
    return value;
}

function deepCopy(value: PDFObject): PDFObject {
    if (value instanceof PDFArray) {
        const copy = value.clone();
        for (let index = 0; index < copy.size(); index++)
            copy.set(index, deepCopy(copy.get(index)));
        return copy;
    }
    return value instanceof PDFDict ? copyDict(value) : value;
}

function copyDict(dict: PDFDict): PDFDict {
    const copy = dict.clone();
    for (const [key, entry] of copy.entries()) copy.set(key, deepCopy(entry));
    return copy;
}

class PasswordEncryption implements PdfEncryption {
    private readonly aes256: Aes | undefined;

    constructor(
        private readonly dict: PDFDict,
        private readonly values: EncryptionValues,
        private readonly key: Uint8Array,
        private readonly strings: Method,
        private readonly streams: Method
    ) {
        this.aes256 = values.version === 5 ? new Aes(key) : undefined;
    }

    decryptObject(ref: PDFRef, object: PDFObject): PDFObject {
        if (object instanceof PDFRawStream) {
            // The library may still correct the contents after it has read the whole file.
            lockStream(object, () =>
                this.cipher(this.methodOfStream(object), ref).decrypt(object.contents)
            );
        }
        if (this.strings === "none") return object;
        // Most objects have no string, so they need no key.
        let cipher: Cipher | undefined;
        return mapStrings(object, (bytes) => {
            cipher ??= this.cipher(this.strings, ref);
            return cipher.decrypt(bytes);
        });
    }

    encryptObject(ref: PDFRef, object: PDFObject): PDFInvalidObject {
        // ISO/TS 32004: such a file has a code over all its bytes in the trailer.
        if (this.dict.has(PDFName.of("KDFSalt"))) {
            throw pdfError("PDF has an integrity code, which an appended timestamp would break");
        }
        let copy: PDFObject;
        if (object instanceof PDFStream) {
            const contents =
                object instanceof PDFRawStream ? streamContents(object) : object.getContents();
            copy = PDFRawStream.of(
                copyDict(object.dict),
                this.cipher(this.methodOfStream(object), ref).encrypt(contents)
            );
        } else {
            copy = deepCopy(object);
        }
        if (this.strings !== "none") {
            const cipher = this.cipher(this.strings, ref);
            copy = mapStrings(copy, (bytes) => cipher.encrypt(bytes));
        }
        const bytes = new Uint8Array(copy.sizeInBytes());
        copy.copyBytesInto(bytes, 0);
        // The writer never packs this kind of object into an object stream,
        // where its strings must not be encrypted.
        return PDFInvalidObject.of(bytes);
    }

    private methodOfStream({ dict }: PDFStream): Method {
        const filter = dict.lookup(PDFName.of("Filter"));
        const parameters = dict.lookup(PDFName.of("DecodeParms"));
        const first = filter instanceof PDFArray && filter.size() > 0 ? filter.lookup(0) : filter;
        if (first === PDFName.of("Crypt")) {
            const own =
                parameters instanceof PDFArray && parameters.size() > 0
                    ? parameters.lookup(0)
                    : parameters;
            const name = own instanceof PDFDict ? own.lookup(PDFName.of("Name")) : undefined;
            return methodOf(this.dict, this.values.version, name);
        }
        const isMetadata = dict.lookup(PDFName.of("Type")) === PDFName.of("Metadata");
        return isMetadata && !this.values.encryptMetadata ? "none" : this.streams;
    }

    /** Before AES-256, every object has a key of its own (algorithm 1). */
    private cipher(method: Method, ref: PDFRef): Cipher {
        if (method === "none") return NO_CIPHER;
        if (this.aes256 !== undefined) return this.aes256;
        const { objectNumber: number, generationNumber: generation } = ref;
        const key = md5(
            this.key,
            Uint8Array.of(number, number >> 8, number >> 16, generation, generation >> 8),
            method === "aes" ? AES_SALT : NOTHING
        ).subarray(0, Math.min(this.key.length + 5, 16));
        if (method === "aes") return new Aes(key);
        return { encrypt: (data) => rc4(key, data), decrypt: (data) => rc4(key, data) };
    }
}

/**
 * Opens the encryption of a file.
 *
 * @param context - The file, read without decryption
 * @param dict - The dictionary that the trailer names as /Encrypt
 * @throws `PASSWORD_ERROR` when the password is missing or wrong
 */
export async function openEncryption(
    context: PDFContext,
    dict: PDFDict,
    password: string | Uint8Array | undefined
): Promise<PdfEncryption> {
    const values = readValues(context, dict);
    const method = (key: string): Method =>
        methodOf(dict, values.version, dict.lookup(PDFName.of(key)));
    const [strings, streams] = [method("StrF"), method("StmF")];
    return new PasswordEncryption(dict, values, await openKey(values, password), strings, streams);
}
