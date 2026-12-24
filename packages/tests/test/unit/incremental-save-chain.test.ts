import { describe, expect, it } from "vitest";
import { TimestampSession, verifyPdfTimestamps } from "pdf-rfc3161";
import { updateValidationStore } from "../../../core/src/pdf/validation-store.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { appendClassicTableRevision } from "../utils/incremental-revision.js";
import { linearizedXrefStreamPdf } from "../utils/linearized-pdf.js";
import { makeInput } from "../utils/timestamp-fixtures.js";
import { lastXrefFormat } from "../utils/xref-format.js";

// The property this library exists for: every save only appends, so earlier
// bytes, and with them earlier timestamps, stay exactly as they were.

async function stamp(pdf: Uint8Array): Promise<Uint8Array> {
    const session = new TimestampSession(pdf, { signatureSize: 8192 });
    const { request } = await session.createTimestampRequest({
        hashAlgorithm: "SHA-256",
        requestCertificate: true,
    });
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return session.embedTimestampToken(fixture.response);
}

const addValidationData = (pdf: Uint8Array): Promise<Uint8Array> =>
    updateValidationStore(pdf, {
        validationData: {
            certificates: [Uint8Array.of(0x30, 0x00)],
            crls: [],
            ocspResponses: [],
        },
    });

describe("append-only saves across a timestamp chain", () => {
    it.each([
        ["a classic xref table", () => makeInput(false)],
        ["an XRef stream", () => makeInput(true)],
        ["a hybrid history", async () => appendClassicTableRevision(await makeInput(true))],
        ["a linearized file with XRef streams", () => Promise.resolve(linearizedXrefStreamPdf())],
    ])(
        "keeps earlier bytes, xref format and timestamps for %s",
        async (_: string, build: () => Promise<Uint8Array>) => {
            const input = await build();
            const format = lastXrefFormat(input);
            let pdf = input;
            for (const save of [stamp, addValidationData, stamp, stamp]) {
                const next = await save(pdf);
                expect(next.length).toBeGreaterThan(pdf.length);
                expect(Buffer.from(next.subarray(0, pdf.length)).equals(Buffer.from(pdf))).toBe(
                    true
                );
                expect(lastXrefFormat(next)).toBe(format);
                pdf = next;
            }

            const timestamps = await verifyPdfTimestamps(pdf, { trustStore: null });
            expect(timestamps.map((timestamp) => timestamp.verified)).toEqual([true, true, true]);
        }
    );
});
