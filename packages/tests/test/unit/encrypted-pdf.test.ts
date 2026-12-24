import { Buffer } from "node:buffer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
    PDFDict,
    PDFArray,
    PDFHexString,
    PDFName,
    PDFRawStream,
    PDFRef,
    PDFString,
} from "@cantoo/pdf-lib";
import {
    archiveTimestamp,
    extractTimestamps,
    inspectPdfTimestamps,
    TimestampErrorCode,
    TimestampSession,
    timestampPdf,
    timestampPdfMultiple,
    verifyPdfTimestamps,
} from "../../../core/src/index.js";
import { getDSSInfo } from "../../../core/src/internals.js";
import { encryptionOf } from "../../../core/src/pdf/encryption-state.js";
import { loadPdfDocument } from "../../../core/src/pdf/load.js";
import {
    ENCRYPTED_SAMPLES,
    encryptedPdf,
    OWNER_PASSWORD,
    userPasswordOf,
    type EncryptedSample,
} from "../fixtures/encrypted-pdfs.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { makeInput, stubTsaFetch } from "../utils/timestamp-fixtures.js";

const tsa = { url: "https://timestamp.mock.test", retry: 0 };
const reason = "Grund (\u00e4\u00f6 \u20ac)";
const latin1 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("latin1");

/** Replaces text of the same length, so every offset stays right. */
function patch(pdf: Uint8Array, from: string, to: string): Uint8Array {
    const text = latin1(pdf);
    expect(text.split(from)).toHaveLength(2);
    expect(to).toHaveLength(from.length);
    return new Uint8Array(
        Buffer.from(
            text.replace(from, () => to),
            "latin1"
        )
    );
}

async function signSession(pdf: Uint8Array, password: string): Promise<Uint8Array> {
    const session = new TimestampSession(pdf, { password, reason });
    const { request } = await session.createTimestampRequest();
    const { input } = await createRFC3161TokenFixtureFromRequest(request);
    return session.embedTimestampToken(input);
}

function textOf(value: unknown): string {
    if (value instanceof PDFString || value instanceof PDFHexString) return value.decodeText();
    throw new Error("not a string");
}

/** The strings of the sample, read with our loader. */
async function readStrings(pdf: Uint8Array, password?: string): Promise<string[]> {
    const document = await loadPdfDocument(pdf, { password });
    const nested = document.catalog.lookup(PDFName.of("Nested"), PDFArray).lookup(0, PDFDict);
    const form = document.catalog.lookup(PDFName.of("AcroForm"), PDFDict);
    const field = form.lookup(PDFName.of("Fields"), PDFArray).lookup(0, PDFDict);
    const info = document.context.lookup(document.context.trailerInfo.Info, PDFDict);
    return [
        textOf(info.lookup(PDFName.of("Title"))),
        textOf(nested.lookup(PDFName.of("Note"))),
        textOf(field.lookup(PDFName.of("T"))),
        textOf(field.lookup(PDFName.of("V"))),
    ];
}

const STRINGS = [
    "Geheimer Titel (\u00e4\u00f6\u00fc \u20ac)",
    "nested note",
    "existing",
    "field value",
];

beforeEach(() => stubTsaFetch());
afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
});

describe("encrypted PDFs", () => {
    describe.each(ENCRYPTED_SAMPLES)("%s", (name) => {
        const pdf = encryptedPdf(name);
        const user = userPasswordOf(name);

        it("is read with the user and the owner password", async () => {
            expect(await readStrings(pdf, user)).toEqual(STRINGS);
            expect(await readStrings(pdf, OWNER_PASSWORD)).toEqual(STRINGS);
        });

        it("gets a timestamp whose texts are encrypted too", async () => {
            for (const password of [user, OWNER_PASSWORD]) {
                const signed = await signSession(pdf, password);
                expect(signed.subarray(0, pdf.length)).toEqual(pdf);

                const [timestamp, ...others] = await verifyPdfTimestamps(signed, { password });
                expect(others).toEqual([]);
                expect(timestamp).toMatchObject({
                    status: "valid",
                    coversWholeDocument: true,
                    fieldName: "Timestamp",
                    reason,
                });
                expect(await readStrings(signed, password)).toEqual(STRINGS);

                const update = latin1(signed.subarray(pdf.length));
                expect(update).toContain("/Encrypt");
                for (const text of ["Timestamp", reason]) {
                    const utf16 = Buffer.from(`\ufeff${text}`, "utf16le").swap16();
                    expect(update.toLowerCase()).not.toContain(utf16.toString("hex"));
                }
                expect(update).not.toContain("(Timestamp)");
            }
        });

        it("gets encrypted LTV data, and can be renewed", async () => {
            const { pdf: signed, ltvData } = await timestampPdf({
                pdf,
                tsa,
                password: user,
                enableLTV: true,
            });
            const certificate = ltvData?.certificates[0];
            if (certificate === undefined) throw new Error("the fixture TSA sends a certificate");
            // The certificate is in the token in hex, but nowhere in the clear.
            expect(Buffer.from(signed).includes(certificate)).toBe(false);
            expect((await getDSSInfo(signed, { password: user }))?.certs).toBeGreaterThan(0);

            const { pdf: renewed } = await archiveTimestamp({ pdf: signed, tsa, password: user });
            const results = await verifyPdfTimestamps(renewed, { password: OWNER_PASSWORD });
            expect(results.map(({ status }) => status)).toEqual(["valid", "valid"]);
            // Found again in the encrypted store, so it is not embedded twice.
            expect((await getDSSInfo(renewed, { password: user }))?.certs).toBe(
                (await getDSSInfo(signed, { password: user }))?.certs
            );
        });

        it("is refused with a wrong password, before any request", async () => {
            const failure = {
                code: TimestampErrorCode.PASSWORD_ERROR,
                message: /password is wrong/,
            };
            await expect(timestampPdf({ pdf, tsa, password: "wrong" })).rejects.toMatchObject({
                code: failure.code,
                message: expect.stringMatching(failure.message) as string,
            });
            await expect(extractTimestamps(pdf, { password: "wrong" })).rejects.toMatchObject({
                code: failure.code,
                message: expect.stringMatching(failure.message) as string,
            });
            expect(fetch).not.toHaveBeenCalled();
        });
    });

    it("asks for the missing password", async () => {
        const failure = {
            code: TimestampErrorCode.PASSWORD_ERROR,
            message: "PDF is encrypted and needs a password",
        };
        const pdf = encryptedPdf("aes-256");
        await expect(timestampPdf({ pdf, tsa })).rejects.toMatchObject(failure);
        await expect(
            timestampPdfMultiple({ pdf, tsaList: [tsa, tsa], enableLTV: true })
        ).rejects.toMatchObject(failure);
        await expect(archiveTimestamp({ pdf, tsa })).rejects.toMatchObject(failure);
        await expect(new TimestampSession(pdf).createTimestampRequest()).rejects.toMatchObject(
            failure
        );
        await expect(verifyPdfTimestamps(pdf)).rejects.toMatchObject(failure);
        await expect(inspectPdfTimestamps(pdf)).rejects.toMatchObject(failure);
        expect(fetch).not.toHaveBeenCalled();
    });

    it("needs no password if everybody may open the file", async () => {
        const pdf = encryptedPdf("aes-256-no-user");
        const { pdf: signed } = await timestampPdf({ pdf, tsa, reason, enableLTV: true });
        expect(await verifyPdfTimestamps(signed)).toMatchObject([{ status: "valid", reason }]);
        expect(await readStrings(signed)).toEqual(STRINGS);
    });

    it("signs with several TSAs, and with an ArrayBuffer and a password in bytes", async () => {
        const password = new TextEncoder().encode("user");
        const { pdf } = await timestampPdfMultiple({
            pdf: encryptedPdf("aes-128").slice().buffer,
            tsaList: [tsa, tsa],
            password,
            enableLTV: true,
        });
        const results = await verifyPdfTimestamps(pdf, { password });
        expect(results.map(({ status }) => status)).toEqual(["valid", "valid"]);
    });

    it.each([
        ["Uint8Array", (text: string) => new TextEncoder().encode(text)],
        ["Buffer", (text: string) => Buffer.from(text)],
    ])("does not see a password %s that the caller changes later", async (_, encode) => {
        const password = encode("user");
        const pending = timestampPdf({
            pdf: encryptedPdf("aes-256"),
            tsa,
            password,
            enableLTV: true,
        });
        const session = new TimestampSession(encryptedPdf("aes-256"), { password });
        password.fill(0);
        await expect(session.createTimestampRequest()).resolves.toBeDefined();
        await expect(pending).resolves.toBeDefined();
    });

    // What `readFile` returns: its slices are no copies, and it can start anywhere.
    it("leaves a Buffer unchanged", async () => {
        const { pdf: signed } = await timestampPdf({
            pdf: Buffer.from(encryptedPdf("aes-256")),
            tsa,
            password: "user",
            enableLTV: true,
        });
        const memory = Buffer.concat([Buffer.alloc(5, 1), signed, Buffer.alloc(5, 2)]);
        const before = new Uint8Array(memory);
        const pdf = memory.subarray(5, memory.length - 5);
        const { pdf: renewed } = await archiveTimestamp({ pdf, tsa, password: "user" });
        expect(new Uint8Array(memory)).toEqual(before);
        const results = await verifyPdfTimestamps(Buffer.from(renewed), { password: "user" });
        expect(results.map(({ status }) => status)).toEqual(["valid", "valid"]);
    });

    it("ignores a password for a PDF that is not encrypted", async () => {
        const { pdf } = await timestampPdf({ pdf: await makeInput(true), tsa, password: "x" });
        expect(await verifyPdfTimestamps(pdf, { password: "y" })).toMatchObject([
            { status: "valid" },
        ]);
    });

    it.each([42, null, ["user"]])("refuses %j as password", async (value) => {
        const password = value as unknown as string;
        const failure = {
            code: TimestampErrorCode.INVALID_ARGUMENT,
            message: expect.stringContaining("password must be a string or a Uint8Array") as string,
        };
        const pdf = encryptedPdf("aes-256");
        await expect(timestampPdf({ pdf, tsa, password, enableLTV: true })).rejects.toMatchObject(
            failure
        );
        await expect(extractTimestamps(pdf, { password })).rejects.toMatchObject(failure);
        expect(() => new TimestampSession(pdf, { password })).toThrow(
            expect.objectContaining(failure) as Error
        );
    });

    describe("ignoreEncryption", () => {
        it("reads timestamps without a password, but not their texts", async () => {
            const signed = await signSession(encryptedPdf("aes-256-r5"), "user");
            const [timestamp] = await verifyPdfTimestamps(signed, { ignoreEncryption: true });
            expect(timestamp?.status).toBe("valid");
            expect(timestamp?.reason).not.toBe(reason);
            // A right password makes the texts readable all the same.
            expect(
                await verifyPdfTimestamps(signed, { ignoreEncryption: true, password: "user" })
            ).toMatchObject([{ status: "valid", reason }]);
        });

        it.each(["rc4-40", "aes-256"] as EncryptedSample[])(
            "no longer lets %s be signed into a damaged file",
            async (name) => {
                const pdf = encryptedPdf(name);
                const failure = { code: TimestampErrorCode.PASSWORD_ERROR };
                const options = { pdf, tsa, ignoreEncryption: true };
                await expect(timestampPdf(options)).rejects.toMatchObject(failure);
                await expect(archiveTimestamp(options)).rejects.toMatchObject(failure);
                await expect(
                    new TimestampSession(pdf, options).createTimestampRequest()
                ).rejects.toMatchObject(failure);
                expect(fetch).not.toHaveBeenCalled();
            }
        );
    });

    describe("other kinds of encryption", () => {
        it("names what is not supported", async () => {
            const pdf = encryptedPdf("aes-256");
            const byCertificate = patch(pdf, "/Filter /Standard", "/Filter /CertOnly");
            await expect(
                timestampPdf({ pdf: byCertificate, tsa, password: "user" })
            ).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("only passwords are supported") as string,
            });
            const unknownCipher = patch(pdf, "/CFM /AESV3", "/CFM /AESV9");
            await expect(
                timestampPdf({ pdf: unknownCipher, tsa, password: "user" })
            ).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("unsupported encryption") as string,
            });
            const unknownRevision = patch(pdf, "/R 6", "/R 7");
            await expect(extractTimestamps(unknownRevision)).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("unsupported encryption") as string,
            });
        });

        it.each(["(text)", "99 0 R"])("names the damaged entry %s", async (entry) => {
            const text = Buffer.from(encryptedPdf("aes-256")).toString("latin1");
            const pdf = Buffer.from(
                text.replace(/\/Encrypt \d+ 0 R/, `/Encrypt ${entry}`),
                "latin1"
            );
            const damaged = {
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringMatching(/PDF has a damaged encryption entry$/) as string,
            };
            await expect(
                new TimestampSession(pdf, { password: "user" }).createTimestampRequest()
            ).rejects.toMatchObject(damaged);
            await expect(extractTimestamps(pdf)).rejects.toMatchObject(damaged);
            expect(await extractTimestamps(pdf, { ignoreEncryption: true })).toEqual([]);
        });

        it("reads a file with an integrity code, but does not change it", async () => {
            const signed = await signSession(encryptedPdf("aes-256-r5"), "user");
            // ISO/TS 32004: an appended update would break the code of the trailer.
            const [entry = ""] = /\/Perms <[0-9a-f]{32}>/.exec(latin1(signed)) ?? [];
            const protectedPdf = patch(signed, entry, `/KDFSalt <${"0".repeat(30)}>`);
            expect(await extractTimestamps(protectedPdf, { password: "user" })).toHaveLength(1);
            await expect(
                timestampPdf({ pdf: protectedPdf, tsa, password: "user", enableLTV: true })
            ).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("integrity code") as string,
            });
            expect(fetch).not.toHaveBeenCalled();
        });

        it("does not mistake an encrypted file with a hidden entry for a plain one", async () => {
            const hidden = latin1(encryptedPdf("aes-256-r5")).replace("/Encrypt ", "/Encr#79pt ");
            const pdf = new Uint8Array(Buffer.from(hidden, "latin1"));
            await expect(timestampPdf({ pdf, tsa, enableLTV: true })).rejects.toBeDefined();
            expect(await readStrings(pdf, "user")).toEqual(STRINGS);
            expect(fetch).not.toHaveBeenCalled();
        });
    });

    it("keeps the encryption dictionary and the file identifier as they are", async () => {
        const pdf = encryptedPdf("aes-128-open-metadata");
        const signed = await signSession(pdf, "user");
        const before = await loadPdfDocument(pdf, { password: "user" });
        const after = await loadPdfDocument(signed, { password: "user" });
        const { Encrypt, ID } = after.context.trailerInfo;
        expect(Encrypt).toBe(before.context.trailerInfo.Encrypt);
        expect(Encrypt).toBeInstanceOf(PDFRef);
        expect(String(ID)).toBe(String(before.context.trailerInfo.ID));
        expect(String(after.context.lookup(Encrypt))).toBe(String(before.context.lookup(Encrypt)));
    });

    it("forgets the password of a disposed session", () => {
        const session = new TimestampSession(encryptedPdf("aes-256"), { password: "user" });
        session.dispose();
        expect(JSON.stringify(Object.values(session))).not.toContain("user");
    });

    it("reads a stream whose encrypted data ends with a line break", async () => {
        // The length is in another object, so the parser searches for the end of
        // the stream and takes the last byte of the data for a line break.
        const pdf = encryptedPdf("aes-128");
        const { context } = await loadPdfDocument(pdf, { password: userPasswordOf("aes-128") });
        const entry = "901 0 ";
        const packed = PDFRawStream.of(
            context.obj({ Type: "ObjStm", N: 1, First: entry.length }),
            new TextEncoder().encode(`${entry}(${"a".repeat(38)})`)
        );
        let object = "";
        // Every try has a new initialization vector.
        for (let attempt = 0; !object.endsWith("\r\nendstream"); attempt += 1) {
            expect(attempt).toBeLessThan(10_000);
            const encrypted = encryptionOf(context)?.encryptObject(PDFRef.of(900), packed);
            const bytes = new Uint8Array(encrypted?.sizeInBytes() ?? 0);
            encrypted?.copyBytesInto(bytes, 0);
            object = latin1(bytes);
        }
        const length = /\/Length (\d{1,5})/.exec(object)?.[1] ?? "";
        const update = `900 0 obj\n${object.replace(/\/Length \d{1,5}/, "/Length 902 0 R")}\nendobj\n`;
        const end = `902 0 obj\n${length}\nendobj\n`;
        const file = new Uint8Array(Buffer.concat([pdf, Buffer.from(`${update}${end}`, "latin1")]));

        const loaded = await loadPdfDocument(file, { password: userPasswordOf("aes-128") });

        expect(loaded.context.lookup(PDFRef.of(901))?.toString()).toBe(`(${"a".repeat(38)})`);
    });
});
