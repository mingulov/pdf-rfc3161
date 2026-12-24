import { afterEach, describe, expect, it, vi } from "vitest";
import { PDFDocument } from "pdf-lib-incremental-save";
import {
    TimestampErrorCode,
    TimestampSession,
    archiveTimestamp,
    timestampPdf,
    verifyPdfTimestamps,
} from "pdf-rfc3161";
import * as embed from "../../../core/src/pdf/embed.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

const tsa = { url: "https://tsa.example.test", retry: 0 };

async function onePage(): Promise<Uint8Array> {
    const document = await PDFDocument.create();
    document.addPage([100, 100]);
    return document.save({ useObjectStreams: false });
}

/** Answers every timestamp request; `onRequest` runs before each answer. */
function stubTsa(onRequest: () => void = () => undefined): void {
    vi.stubGlobal("fetch", async (_url: string, init: { body: Uint8Array }) => {
        onRequest();
        const request = new Uint8Array(init.body);
        const { response } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
        });
        return new Response(response.slice(), {
            headers: { "content-type": "application/timestamp-reply" },
        });
    });
}

describe("a signed result", () => {
    afterEach(() => {
        vi.unstubAllGlobals();
        vi.restoreAllMocks();
    });

    /** Stands for any bug that makes the result unreadable. */
    function damageResults(): void {
        const original = embed.embedTimestampToken;
        vi.spyOn(embed, "embedTimestampToken").mockImplementation((prepared, token) => {
            const text = new TextDecoder("latin1").decode(original(prepared, token));
            const at = text.lastIndexOf("/ETSI.RFC3161");
            return Uint8Array.from(`${text.slice(0, at)}/XTSI${text.slice(at + 5)}`, (char) =>
                char.charCodeAt(0)
            );
        });
    }

    it.each([true, false])(
        "is not returned when its timestamp cannot be read (LTV: %s)",
        async (enableLTV: boolean) => {
            stubTsa();
            damageResults();
            await expect(
                timestampPdf({ pdf: await onePage(), tsa, enableLTV })
            ).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("cannot be read back") as string,
            });
        }
    );

    it.each([true, false])(
        "is not returned by a session either (LTV: %s)",
        async (enableLTV: boolean) => {
            damageResults();
            const session = new TimestampSession(await onePage(), { enableLTV });
            const { response } = await createRFC3161TokenFixtureFromRequest(
                (await session.createTimestampRequest()).request,
                { form: "response" }
            );
            await expect(session.embedTimestampToken(response)).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("cannot be read back") as string,
            });
        }
    );
});

describe("archiveTimestamp", () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it("keeps to the PDF it was called with", async () => {
        stubTsa();
        const { pdf } = await timestampPdf({ pdf: await onePage(), tsa, enableLTV: false });
        const buffer = pdf.slice();
        const pending = archiveTimestamp({ pdf: buffer, tsa });
        buffer.fill(0x20, 100, 200);
        const result = await pending;

        expect(result.pdf.subarray(0, pdf.length)).toEqual(pdf);
        const verified = await verifyPdfTimestamps(result.pdf);
        expect(verified.map((timestamp) => timestamp.verified)).toEqual([true, true]);
    });
});
