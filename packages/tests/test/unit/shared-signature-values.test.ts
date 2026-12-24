import { describe, expect, it, vi } from "vitest";
import {
    PDFDocument,
    PDFHexString,
    PDFName,
    PDFString,
} from "pdf-lib-incremental-save";
import * as pkijs from "pkijs";
import {
    extractTimestamps,
    inspectPdfTimestamps,
    verifyPdfTimestamps,
    verifyTimestampList,
} from "../../../core/src/pdf/extract.js";
import * as signedRevision from "../../../core/src/pdf/signed-revision.js";
import * as pkiUtils from "../../../core/src/pki/pki-utils.js";
import { createTimestampRequest } from "../../../core/src/tsa/index.js";
import * as tokenValidation from "../../../core/src/tsa/token-validation.js";
import type { TrustStore } from "../../../core/src/pki/trust-store.js";
import { TimestampErrorCode } from "../../../core/src/types.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

type ByteRange = [number, number, number, number];

interface ContentsSpan {
    start: number;
    end: number;
}

function contentsSpans(text: string): ContentsSpan[] {
    const result: ContentsSpan[] = [];
    let position = 0;
    while (position < text.length) {
        const key = text.indexOf("/Contents", position);
        if (key < 0) break;
        const start = text.indexOf("<", key);
        const end = start < 0 ? -1 : text.indexOf(">", start);
        if (start < 0 || end < 0) throw new Error("Fixture has an unterminated Contents value");
        result.push({ start, end });
        position = end + 1;
    }
    return result;
}

function byteRangeSpans(text: string): { start: number; end: number }[] {
    const result: { start: number; end: number }[] = [];
    let position = 0;
    while (position < text.length) {
        const start = text.indexOf("/ByteRange", position);
        if (start < 0) break;
        const end = text.indexOf("]", start);
        if (end < 0) throw new Error("Fixture has an unterminated ByteRange");
        result.push({ start, end: end + 1 });
        position = end + 1;
    }
    return result;
}

function replaceByteRanges(pdf: Uint8Array, byteRanges: ByteRange[]): Uint8Array {
    const result = new Uint8Array(pdf);
    const text = new TextDecoder("latin1").decode(result);
    const spans = byteRangeSpans(text);
    if (spans.length !== byteRanges.length) throw new Error("Fixture ByteRange count does not match");
    for (let index = 0; index < spans.length; index += 1) {
        const span = spans[index];
        const byteRange = byteRanges[index];
        if (span === undefined || byteRange === undefined) throw new Error("Fixture ByteRange is missing");
        const replacement = `/ByteRange [${byteRange.map(String).join(" ")}]`;
        if (replacement.length > span.end - span.start) {
            throw new Error("Fixture ByteRange placeholder is too small");
        }
        result.set(
            new TextEncoder().encode(replacement.padEnd(span.end - span.start, " ")),
            span.start
        );
    }
    return result;
}

function coveredBytes(pdf: Uint8Array, byteRange: ByteRange): Uint8Array {
    const [offset1, length1, offset2, length2] = byteRange;
    const result = new Uint8Array(length1 + length2);
    result.set(pdf.subarray(offset1, offset1 + length1));
    result.set(pdf.subarray(offset2, offset2 + length2), length1);
    return result;
}

function tokenHex(token: Uint8Array): string {
    return Array.from(token, (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function directSignatureDictionaryPdf(
    firstHasExactMarkers: boolean,
    secondHasExactMarkers?: boolean
): Promise<Uint8Array> {
    const document = await PDFDocument.create();
    document.addPage([100, 100]);
    const context = document.context;
    const contentsLength = 4096 * 2;
    const signature = (hasExactMarkers: boolean) =>
        context.obj({
            ...(hasExactMarkers && { Type: PDFName.of("DocTimeStamp") }),
            SubFilter: PDFName.of("ETSI.RFC3161"),
            Contents: PDFHexString.of("0".repeat(contentsLength)),
            ByteRange: context.obj([0, 111111111111, 111111111111, 111111111111]),
        });
    const first = context.obj({
        FT: PDFName.of("Sig"),
        T: PDFString.of("First"),
        V: signature(firstHasExactMarkers),
    });
    const fields = context.register(
        context.obj([
            first,
            ...(secondHasExactMarkers === undefined
                ? []
                : [
                      context.obj({
                          FT: PDFName.of("Sig"),
                          T: PDFString.of("Second"),
                          V: signature(secondHasExactMarkers),
                      }),
                  ]),
        ])
    );
    document.catalog.set(PDFName.of("AcroForm"), context.obj({ Fields: fields }));

    const unsigned = await document.save({ useObjectStreams: false });
    const text = new TextDecoder("latin1").decode(unsigned);
    const spans = contentsSpans(text);
    if (spans.length !== (secondHasExactMarkers === undefined ? 1 : 2)) {
        throw new Error("Fixture has the wrong direct Contents count");
    }
    const firstSpan = spans[0];
    if (firstSpan === undefined) throw new Error("Fixture has no first Contents value");
    const range: ByteRange = [
        0,
        firstSpan.start,
        firstSpan.end + 1,
        unsigned.length - (firstSpan.end + 1),
    ];
    const prepared = replaceByteRanges(unsigned, spans.map(() => range));
    const { request } = await createTimestampRequest(coveredBytes(prepared, range), {
        hashAlgorithm: "SHA-256",
        requestCertificate: true,
    });
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "raw" });
    const hex = tokenHex(fixture.rawToken);
    if (hex.length > contentsLength) throw new Error("Fixture token does not fit");
    const result = new Uint8Array(prepared);
    for (const span of spans) result.set(new TextEncoder().encode(hex), span.start + 1);
    return result;
}

async function manyFieldsSharingOneSignaturePdf(
    fieldCount = 128,
    includeSharedMetadata = false
): Promise<Uint8Array> {
    const document = await PDFDocument.create();
    document.addPage([100, 100]);
    const context = document.context;
    const padding = context.register(PDFString.of("x".repeat(1024 * 1024)));
    document.catalog.set(PDFName.of("Padding"), padding);
    const contentsLength = 4096 * 2;
    const signature = context.obj({
        Type: PDFName.of("DocTimeStamp"),
        SubFilter: PDFName.of("ETSI.RFC3161"),
        Contents: PDFHexString.of("0".repeat(contentsLength)),
        ByteRange: context.obj([0, 111111111111, 111111111111, 111111111111]),
        ...(includeSharedMetadata
            ? {
                  Reason: PDFHexString.of("526561736f6e"),
                  Location: PDFHexString.of("48656c73696e6b69"),
                  ContactInfo: PDFHexString.of("747361406578616d706c652e74657374"),
                  M: PDFString.of("D:20260825000000Z"),
              }
            : {}),
    });
    const signatureRef = context.register(signature);
    // Keep the field graph large enough to exercise shared /V deduplication
    // without turning this unit test into a wall-clock benchmark.
    const fieldArray = context.obj([]);
    for (let index = 0; index < fieldCount; index += 1) {
        fieldArray.push(
            context.register(
                context.obj({
                    FT: PDFName.of("Sig"),
                    T: PDFString.of(`Shared${index.toString()}`),
                    V: signatureRef,
                })
            )
        );
    }
    document.catalog.set(PDFName.of("AcroForm"), context.obj({ Fields: fieldArray }));

    const unsigned = await document.save({ useObjectStreams: false });
    const text = new TextDecoder("latin1").decode(unsigned);
    const [span] = contentsSpans(text);
    if (span === undefined) throw new Error("Fixture has no shared Contents value");
    const range: ByteRange = [0, span.start, span.end + 1, unsigned.length - (span.end + 1)];
    const prepared = replaceByteRanges(unsigned, [range]);
    const { request } = await createTimestampRequest(coveredBytes(prepared, range), {
        hashAlgorithm: "SHA-256",
        requestCertificate: true,
    });
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "raw" });
    const hex = tokenHex(fixture.rawToken);
    if (hex.length > contentsLength) throw new Error("Fixture token does not fit");
    const result = new Uint8Array(prepared);
    result.set(new TextEncoder().encode(hex), span.start + 1);
    return result;
}

describe("signature values in fields", () => {
    it.each([true, false])(
        "names a copied signature value unreadable (copy has a /Type: %s)",
        async (typed: boolean) => {
            // Both fields hold the same token and range. The range leaves out the
            // first one, so the second token is a change of the signed bytes.
            const pdf = await directSignatureDictionaryPdf(true, typed);
            await expect(inspectPdfTimestamps(pdf)).resolves.toMatchObject({
                timestamps: [
                    {
                        fieldName: "First",
                        verified: false,
                        verificationError: expect.stringContaining("hash mismatch") as string,
                    },
                ],
                unreadable: [
                    {
                        fieldName: "Second",
                        reason: expect.stringContaining("its own /Contents") as string,
                    },
                ],
            });
        }
    );

    it("does not scan a gap that belongs to another signature value", async () => {
        // Thousands of small values could otherwise make the reader scan one
        // long gap again and again.
        const pdf = await directSignatureDictionaryPdf(true, true);
        const scan = vi.spyOn(signedRevision, "assertTimestampByteRange");
        try {
            await expect(extractTimestamps(pdf)).resolves.toHaveLength(1);
            expect(scan).toHaveBeenCalledTimes(1);
        } finally {
            scan.mockRestore();
        }
    });

    it("keeps a direct SubFilter-only legacy signature value publicly extractable", async () => {
        const timestamps = await extractTimestamps(await directSignatureDictionaryPdf(false));
        expect(timestamps.map((timestamp) => timestamp.fieldName)).toEqual(["First"]);
    });

    it("decodes, parses, and binds a shared signature value once", async () => {
        const pdf = await manyFieldsSharingOneSignaturePdf();
        const decode = vi.spyOn(PDFHexString.prototype, "asBytes");
        const parse = vi.spyOn(pkiUtils, "parseTimestampToken");
        const bind = vi.spyOn(signedRevision, "assertTimestampByteRange");

        try {
            await expect(extractTimestamps(pdf)).resolves.toHaveLength(128);
            expect(decode).toHaveBeenCalledTimes(1);
            expect(parse).toHaveBeenCalledTimes(1);
            expect(bind).toHaveBeenCalledTimes(1);
        } finally {
            decode.mockRestore();
            parse.mockRestore();
            bind.mockRestore();
        }
    });

    it("shares cached signature buffers and decodes shared metadata once", async () => {
        const pdf = await manyFieldsSharingOneSignaturePdf(4, true);
        // T10 S5 decodes hex metadata via decodeText (asString returns raw
        // hex digits); the shared-value single-decode contract is unchanged.
        const metadataDecode = vi.spyOn(PDFHexString.prototype, "decodeText");

        try {
            const timestamps = await extractTimestamps(pdf);
            const first = timestamps[0];
            const second = timestamps[1];
            if (first === undefined || second === undefined) throw new Error("Fixture has too few timestamps");

            expect(first.token).toBe(second.token);
            expect(first.contentsValueBytes).toBe(second.contentsValueBytes);
            expect(first.info.nonce).toBe(second.info.nonce);
            expect(first.info.genTime).not.toBe(second.info.genTime);
            expect(first.m).not.toBe(second.m);
            expect(metadataDecode).toHaveBeenCalledTimes(3);
        } finally {
            metadataDecode.mockRestore();
        }
    });

    it("verifies a shared signature value once while retaining every field result", async () => {
        const pdf = await manyFieldsSharingOneSignaturePdf(4);
        const verifyCms = vi.spyOn(tokenValidation, "verifyTimestampCmsSignature");

        try {
            const verified = await verifyPdfTimestamps(pdf, { strictESSValidation: true });

            expect(verified).toHaveLength(4);
            expect(verified.every((timestamp) => timestamp.verified)).toBe(true);
            expect(verifyCms).toHaveBeenCalledTimes(1);
        } finally {
            verifyCms.mockRestore();
        }
    });

    it("carries verificationErrorCode to aliased fields sharing one value (T09b-F3)", async () => {
        const pdf = await manyFieldsSharingOneSignaturePdf(2);
        // Legacy-shaped store (no verifyChainAtTime): the "genTime"
        // request fails with coded INVALID_ARGUMENT on the original, and
        // the alias must carry the same machine-readable code.
        const legacyStore: TrustStore = {
            addCertificate(): void {},
            verifyChain: () => Promise.resolve(true),
        };
        const verified = await verifyPdfTimestamps(pdf, {
            trustStore: legacyStore,
            chainValidationTime: "genTime",
        });
        expect(verified).toHaveLength(2);
        for (const result of verified) {
            expect(result.verified).toBe(false);
            expect(result.verificationErrorCode).toBe(TimestampErrorCode.INVALID_ARGUMENT);
        }
    });

    it.each([true, false])(
        "replaces polluted shared-value verdicts with current evidence (trusted=%s)",
        async (trusted: boolean) => {
            const pdf = await manyFieldsSharingOneSignaturePdf(2, true);
            const discovered = await extractTimestamps(pdf);
            const inputs = discovered.map((timestamp, index) =>
                Object.freeze({
                    ...timestamp,
                    info: Object.freeze({ ...timestamp.info, policy: `1.2.3.99.${String(index)}` }),
                    verified: true,
                    verificationError: "old failure",
                    verificationErrorCode: TimestampErrorCode.TSA_ERROR,
                    certificates: [],
                    crlCount: 99,
                    ocspCount: 98,
                })
            );
            const store: TrustStore = {
                addCertificate: () => undefined,
                verifyChain: () => Promise.resolve(trusted),
            };

            const results = await verifyTimestampList(inputs, {
                pdf,
                trustStore: store,
            });
            expect(results.map((result) => result.fieldName)).toEqual(["Shared0", "Shared1"]);
            for (const [index, result] of results.entries()) {
                const input = inputs[index];
                if (input === undefined) throw new Error("Missing shared input");
                expect(result).not.toBe(input);
                expect(result.verified).toBe(trusted);
                expect(result.info.policy).toBe("1.2.3.4.5");
                expect(result.certificates).toHaveLength(1);
                if (trusted) {
                    expect(Object.hasOwn(result, "verificationError")).toBe(false);
                    expect(Object.hasOwn(result, "verificationErrorCode")).toBe(false);
                    expect(result.crlCount).toBe(0);
                    expect(result.ocspCount).toBe(0);
                } else {
                    expect(result.verificationError).toBe("Certificate chain not trusted");
                    expect(result.verificationErrorCode).toBe(
                        TimestampErrorCode.VERIFICATION_FAILED
                    );
                    expect(Object.hasOwn(result, "crlCount")).toBe(false);
                    expect(Object.hasOwn(result, "ocspCount")).toBe(false);
                }
                for (const key of [
                    "token",
                    "contentsValueBytes",
                    "byteRange",
                    "coversWholeDocument",
                    "reason",
                    "location",
                    "contactInfo",
                    "m",
                ] as const) {
                    expect(result[key]).toBe(input[key]);
                }
                expect(input.info.policy).toBe(`1.2.3.99.${String(index)}`);
                expect(input.verificationError).toBe("old failure");
                expect(input.crlCount).toBe(99);
                expect(input.ocspCount).toBe(98);
            }
            expect(results[0]?.info).not.toBe(results[1]?.info);
        }
    );

    it("retains each alias's unverified input info when shared token parsing fails", async () => {
        const pdf = await manyFieldsSharingOneSignaturePdf(2);
        const successful = await verifyPdfTimestamps(pdf);
        const inputs = successful.map((timestamp, index) =>
            Object.freeze({
                ...timestamp,
                token: new Uint8Array([0x30, 0x01]),
                info: Object.freeze({ ...timestamp.info, policy: `1.2.3.99.${String(index)}` }),
                verificationError: "old failure",
                verificationErrorCode: TimestampErrorCode.TSA_ERROR,
            })
        );

        const results = await verifyTimestampList(inputs, { pdf });
        expect(results).toHaveLength(2);
        for (const [index, result] of results.entries()) {
            expect(result.verified).toBe(false);
            expect(result.verificationError).not.toBe("old failure");
            expect(result.verificationErrorCode).toBe(TimestampErrorCode.INVALID_RESPONSE);
            expect(result.info).toBe(inputs[index]?.info);
            expect(result.fieldName).toBe(`Shared${String(index)}`);
            for (const key of ["certificates", "crlCount", "ocspCount"]) {
                expect(Object.hasOwn(result, key)).toBe(false);
            }
            expect(inputs[index]?.verified).toBe(true);
            expect(inputs[index]?.certificates).toHaveLength(1);
        }
    });

    it("shares a large cached certificate array across duplicate verification results", async () => {
        const pdf = await manyFieldsSharingOneSignaturePdf(4);
        const initial = await verifyPdfTimestamps(pdf, { strictESSValidation: true });
        const certificate = initial[0]?.certificates?.[0];
        if (certificate === undefined) throw new Error("Fixture has no signer certificate");
        const certificates = [
            certificate,
            ...Array.from({ length: 16_383 }, () => new pkijs.Certificate()),
        ];
        const getCertificates = vi
            .spyOn(tokenValidation, "getEmbeddedCertificates")
            .mockReturnValue(certificates);

        try {
            const verified = await verifyPdfTimestamps(pdf, { strictESSValidation: true });
            const first = verified[0];
            const second = verified[1];
            if (first === undefined || second === undefined) {
                throw new Error("Fixture has too few verified timestamps");
            }

            expect(first.certificates).toBe(certificates);
            expect(second.certificates).toBe(first.certificates);
        } finally {
            getCertificates.mockRestore();
        }
    });
});
