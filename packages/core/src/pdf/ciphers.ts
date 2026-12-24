// The ciphers of encrypted PDFs. Web Crypto has no MD5 and no RC4, and its AES
// needs several awaits for each string, of which a PDF can have many thousands.
// No small arrays or closures in the inner loops: they made AES 13 times slower.

const BLOCK = 16;

/** Tables are always read inside their bounds; this only satisfies the compiler. */
const at = (table: Uint8Array | Uint32Array, index: number): number => table[index] ?? 0;

const rotate = (word: number, bits: number): number => (word >>> bits) | (word << (32 - bits));

// ---- MD5, RFC 1321 ----

const MD5_SHIFTS = Uint8Array.of(7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21);
const MD5_CONSTANTS = Uint32Array.from({ length: 64 }, (_, index) =>
    Math.floor(Math.abs(Math.sin(index + 1)) * 0x100000000)
);

export function md5(...parts: Uint8Array[]): Uint8Array {
    const message = concat(...parts);
    const data = new Uint8Array((((message.length + 8) >> 6) + 1) << 6);
    data.set(message);
    data[message.length] = 0x80;
    const view = new DataView(data.buffer);
    view.setUint32(data.length - 8, message.length * 8, true);

    const state = Uint32Array.of(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for (let offset = 0; offset < data.length; offset += 64) {
        let a = at(state, 0);
        let b = at(state, 1);
        let c = at(state, 2);
        let d = at(state, 3);
        for (let step = 0; step < 64; step++) {
            const round = step >> 4;
            let mixed = c ^ (b | ~d);
            let word = 7 * step;
            if (round === 0) {
                mixed = (b & c) | (~b & d);
                word = step;
            } else if (round === 1) {
                mixed = (d & b) | (~d & c);
                word = 5 * step + 1;
            } else if (round === 2) {
                mixed = b ^ c ^ d;
                word = 3 * step + 5;
            }
            const input = view.getUint32(offset + (word & 15) * 4, true);
            const sum = (a + mixed + at(MD5_CONSTANTS, step) + input) | 0;
            const next = (b + rotate(sum, 32 - at(MD5_SHIFTS, round * 4 + (step & 3)))) | 0;
            a = d;
            d = c;
            c = b;
            b = next;
        }
        state[0] = at(state, 0) + a;
        state[1] = at(state, 1) + b;
        state[2] = at(state, 2) + c;
        state[3] = at(state, 3) + d;
    }

    const digest = new Uint8Array(16);
    const out = new DataView(digest.buffer);
    state.forEach((value, index) => {
        out.setUint32(index * 4, value, true);
    });
    return digest;
}

// ---- RC4 ----

/** Encrypts and decrypts. */
export function rc4(key: Uint8Array, data: Uint8Array): Uint8Array {
    const state = Uint8Array.from({ length: 256 }, (_, index) => index);
    for (let i = 0, j = 0; i < 256; i++) {
        const value = at(state, i);
        j = (j + value + at(key, i % key.length)) & 255;
        state[i] = at(state, j);
        state[j] = value;
    }
    const out = new Uint8Array(data.length);
    for (let index = 0, i = 0, j = 0; index < data.length; index++) {
        i = (i + 1) & 255;
        const value = at(state, i);
        j = (j + value) & 255;
        const other = at(state, j);
        state[i] = other;
        state[j] = value;
        out[index] = at(data, index) ^ at(state, (value + other) & 255);
    }
    return out;
}

// ---- AES, FIPS 197 ----

/** One direction of the cipher: its byte substitution, and one column of a round. */
interface AesTables {
    box: Uint8Array;
    column: Uint32Array;
    /** Distance between the columns that meet in one new column. */
    step: 1 | 3;
}

const ENCRYPT: AesTables = { box: new Uint8Array(256), column: new Uint32Array(256), step: 1 };
const DECRYPT: AesTables = { box: new Uint8Array(256), column: new Uint32Array(256), step: 3 };
{
    const power = new Uint8Array(255);
    const log = new Uint8Array(256);
    for (let index = 0, value = 1; index < 255; index++) {
        power[index] = value;
        log[value] = index;
        value ^= (value << 1) ^ (value & 0x80 ? 0x11b : 0);
        value &= 255;
    }
    const multiply = (left: number, right: number): number =>
        left === 0 || right === 0 ? 0 : at(power, (at(log, left) + at(log, right)) % 255);
    const column = (value: number, ...factors: number[]): number =>
        factors.reduce((word, factor) => (word << 8) | multiply(value, factor), 0);
    for (let index = 0; index < 256; index++) {
        const inverse = index === 0 ? 0 : at(power, (255 - at(log, index)) % 255);
        let mixed = inverse;
        for (let turn = 1; turn < 5; turn++) mixed ^= (inverse << turn) | (inverse >> (8 - turn));
        const substituted = (mixed ^ 0x63) & 255;
        ENCRYPT.box[index] = substituted;
        DECRYPT.box[substituted] = index;
        ENCRYPT.column[index] = column(substituted, 2, 1, 1, 3);
        DECRYPT.column[substituted] = column(index, 14, 9, 13, 11);
    }
}

function substitute(word: number): number {
    const { box } = ENCRYPT;
    return (
        (at(box, word >>> 24) << 24) |
        (at(box, (word >>> 16) & 255) << 16) |
        (at(box, (word >>> 8) & 255) << 8) |
        at(box, word & 255)
    );
}

function encryptionKeys(key: Uint8Array): Uint32Array {
    const length = key.length / 4;
    const view = new DataView(key.buffer, key.byteOffset, key.byteLength);
    const words = new Uint32Array(4 * (length + 7));
    for (let index = 0, constant = 1; index < words.length; index++) {
        if (index < length) {
            words[index] = view.getUint32(index * 4);
            continue;
        }
        let word = at(words, index - 1);
        if (index % length === 0) {
            word = substitute(rotate(word, 24)) ^ (constant << 24);
            constant = (constant << 1) ^ (constant & 0x80 ? 0x11b : 0);
        } else if (length > 6 && index % length === 4) {
            word = substitute(word);
        }
        words[index] = at(words, index - length) ^ word;
    }
    return words;
}

/** The same keys from the last to the first, changed for the tables of `DECRYPT`. */
function decryptionKeys(keys: Uint32Array): Uint32Array {
    const { column } = DECRYPT;
    const last = keys.length - 4;
    return keys.map((_, index) => {
        const word = at(keys, last - (index & ~3) + (index & 3));
        if (index < 4 || index >= last) return word;
        const mixed = substitute(word);
        return mix(column, mixed, mixed, mixed, mixed);
    });
}

/** One column of a round. */
function mix(column: Uint32Array, w: number, x: number, y: number, z: number): number {
    return (
        at(column, w >>> 24) ^
        rotate(at(column, (x >>> 16) & 255), 8) ^
        rotate(at(column, (y >>> 8) & 255), 16) ^
        rotate(at(column, z & 255), 24)
    );
}

function finish(box: Uint8Array, w: number, x: number, y: number, z: number): number {
    return (
        (at(box, w >>> 24) << 24) |
        (at(box, (x >>> 16) & 255) << 16) |
        (at(box, (y >>> 8) & 255) << 8) |
        at(box, z & 255)
    );
}

function cryptBlock(block: Uint32Array, keys: Uint32Array, tables: AesTables): void {
    const { box, column, step } = tables;
    const last = keys.length - 4;
    // Decryption walks the columns backwards, so the second and fourth change places.
    const second = step;
    const fourth = 4 - step;
    let a = at(block, 0) ^ at(keys, 0);
    let b = at(block, second) ^ at(keys, second);
    let c = at(block, 2) ^ at(keys, 2);
    let d = at(block, fourth) ^ at(keys, fourth);
    for (let round = 4; round < last; round += 4) {
        const nextA = mix(column, a, b, c, d) ^ at(keys, round);
        const nextB = mix(column, b, c, d, a) ^ at(keys, round + second);
        const nextC = mix(column, c, d, a, b) ^ at(keys, round + 2);
        d = mix(column, d, a, b, c) ^ at(keys, round + fourth);
        a = nextA;
        b = nextB;
        c = nextC;
    }
    block[0] = finish(box, a, b, c, d) ^ at(keys, last);
    block[second] = finish(box, b, c, d, a) ^ at(keys, last + second);
    block[2] = finish(box, c, d, a, b) ^ at(keys, last + 2);
    block[fourth] = finish(box, d, a, b, c) ^ at(keys, last + fourth);
}

/** AES in CBC mode with a key of 128 or 256 bits. */
export class Aes {
    private readonly keys: Uint32Array;
    private inverseKeys: Uint32Array | undefined;

    constructor(key: Uint8Array) {
        this.keys = encryptionKeys(key);
    }

    /** Encrypts whole blocks, without padding. */
    encryptBlocks(iv: Uint8Array, data: Uint8Array): Uint8Array {
        const out = new Uint8Array(data);
        const view = new DataView(out.buffer);
        const block = wordsOf(iv);
        for (let offset = 0; offset < out.length; offset += BLOCK) {
            for (let index = 0; index < 4; index++) {
                block[index] = at(block, index) ^ view.getUint32(offset + index * 4);
            }
            cryptBlock(block, this.keys, ENCRYPT);
            for (let index = 0; index < 4; index++) {
                view.setUint32(offset + index * 4, at(block, index));
            }
        }
        return out;
    }

    /** Decrypts whole blocks, without looking at the padding. */
    decryptBlocks(iv: Uint8Array, data: Uint8Array): Uint8Array {
        this.inverseKeys ??= decryptionKeys(this.keys);
        // No `slice`: for a Node Buffer it is a view of the caller's memory.
        const out = new Uint8Array(data.subarray(0, data.length - (data.length % BLOCK)));
        const view = new DataView(out.buffer);
        let previous = wordsOf(iv);
        let encrypted = new Uint32Array(4);
        const block = new Uint32Array(4);
        for (let offset = 0; offset < out.length; offset += BLOCK) {
            for (let index = 0; index < 4; index++) {
                encrypted[index] = view.getUint32(offset + index * 4);
            }
            block.set(encrypted);
            cryptBlock(block, this.inverseKeys, DECRYPT);
            for (let index = 0; index < 4; index++) {
                view.setUint32(offset + index * 4, at(block, index) ^ at(previous, index));
            }
            [previous, encrypted] = [encrypted, previous];
        }
        return out;
    }

    /** Encrypts a string or stream of a PDF: a random IV, then the padded data. */
    encrypt(data: Uint8Array): Uint8Array {
        const iv = crypto.getRandomValues(new Uint8Array(BLOCK));
        const padding = BLOCK - (data.length % BLOCK);
        const padded = new Uint8Array(data.length + padding).fill(padding, data.length);
        padded.set(data);
        return concat(iv, this.encryptBlocks(iv, padded));
    }

    /** Decrypts a string or stream of a PDF; wrong padding is kept as data. */
    decrypt(data: Uint8Array): Uint8Array {
        if (data.length < 2 * BLOCK) return new Uint8Array(0);
        const plain = this.decryptBlocks(data.subarray(0, BLOCK), data.subarray(BLOCK));
        const padding = plain.at(-1) ?? 0;
        return padding >= 1 && padding <= BLOCK ? plain.subarray(0, plain.length - padding) : plain;
    }
}

function wordsOf(iv: Uint8Array): ReturnType<typeof Uint32Array.of> {
    const view = new DataView(iv.buffer, iv.byteOffset, BLOCK);
    return Uint32Array.from({ length: 4 }, (_, index) => view.getUint32(index * 4));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}
