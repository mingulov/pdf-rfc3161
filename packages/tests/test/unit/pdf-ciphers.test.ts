import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Aes, md5, rc4 } from "../../../core/src/pdf/ciphers.js";

const bytes = (length: number): Uint8Array => new Uint8Array(randomBytes(length));
const hex = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "hex"));
const LENGTHS = [0, 1, 15, 16, 17, 55, 56, 63, 64, 65, 1000];

describe("ciphers of encrypted PDFs, compared with Node", () => {
    it("computes MD5", () => {
        for (const length of LENGTHS) {
            const data = bytes(length);
            const expected = createHash("md5").update(data).digest();
            expect(md5(data)).toEqual(new Uint8Array(expected));
            expect(md5(data.subarray(0, 9), data.subarray(9))).toEqual(new Uint8Array(expected));
        }
    });

    it.each([16, 32])("encrypts and decrypts AES-CBC with a key of %i bytes", (size) => {
        for (const length of LENGTHS) {
            const key = bytes(size);
            const data = bytes(length);
            const name = `aes-${String(size * 8)}-cbc`;
            const aes = new Aes(key);

            const encrypted = aes.encrypt(data);
            const decipher = createDecipheriv(name, key, encrypted.subarray(0, 16));
            const plain = Buffer.concat([
                decipher.update(encrypted.subarray(16)),
                decipher.final(),
            ]);
            expect(new Uint8Array(plain)).toEqual(data);

            const iv = bytes(16);
            const cipher = createCipheriv(name, key, iv);
            const foreign = Buffer.concat([iv, cipher.update(data), cipher.final()]);
            expect(aes.decrypt(new Uint8Array(foreign))).toEqual(data);
        }
    });

    it("uses a new random start for every encryption", () => {
        const aes = new Aes(bytes(32));
        const data = bytes(40);
        expect(aes.encrypt(data)).not.toEqual(aes.encrypt(data));
    });

    // A slice of a Node Buffer is no copy, and it can stand anywhere in its memory.
    it("does not write into the memory of a Buffer", () => {
        const aes = new Aes(bytes(16));
        const data = bytes(40);
        const memory = Buffer.concat([bytes(7), aes.encrypt(data), bytes(9)]);
        const before = new Uint8Array(memory);
        const encrypted = memory.subarray(7, memory.length - 9);

        expect(new Uint8Array(aes.decrypt(encrypted))).toEqual(data);
        expect(new Uint8Array(aes.encryptBlocks(bytes(16), encrypted))).toHaveLength(64);
        expect(new Uint8Array(memory)).toEqual(before);
    });

    it("survives damaged AES data", () => {
        const aes = new Aes(bytes(16));
        for (const length of [0, 1, 16, 31]) expect(aes.decrypt(bytes(length))).toHaveLength(0);
        expect(aes.decrypt(bytes(47)).length).toBeLessThanOrEqual(16);
    });

    // RFC 6229 has only key streams; Node no longer offers RC4 without its legacy provider.
    it("computes the RC4 key stream of RFC 6229", () => {
        const zeros = new Uint8Array(16);
        expect(rc4(hex("0102030405"), zeros)).toEqual(hex("b2396305f03dc027ccc3524a0a1118a8"));
        expect(rc4(hex("0102030405060708090a0b0c0d0e0f10"), zeros)).toEqual(
            hex("9ac7cc9a609d1ef7b2932899cde41b97")
        );
    });
});
