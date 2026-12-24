import { describe, it, expect } from "vitest";
import { TimestampSession } from "../../../core/src/session.js";
import { TimestampError, TimestampErrorCode } from "../../../core/src/types.js";
import { PDFDocument } from "pdf-lib-incremental-save";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

// Synthetic PDF bytes for the smallest valid signed-PDF skeleton suffice -- we
// only care about the session state machine, never the cryptographic payload.
const SYNTHETIC_PDF = new Uint8Array([
    0x25,
    0x50,
    0x44,
    0x46,
    0x2d,
    0x31,
    0x2e,
    0x37,
    0x0a, // %PDF-1.7
]);

describe("TimestampSession dispose() semantics", () => {
    it("reports empty input on a fresh session as PDF_ERROR, not disposed", async () => {
        const session = new TimestampSession(new Uint8Array(0));

        let caught: unknown;
        try {
            await session.createTimestampRequest();
        } catch (e) {
            caught = e;
        }
        expect(caught).toBeInstanceOf(TimestampError);
        expect((caught as TimestampError).code).toBe(TimestampErrorCode.PDF_ERROR);
    });

    it("dispose before createTimestampRequest blocks the call", async () => {
        const session = new TimestampSession(SYNTHETIC_PDF);
        session.dispose();

        let caught: unknown;
        try {
            await session.createTimestampRequest();
        } catch (e) {
            caught = e;
        }
        expect(caught).toBeInstanceOf(TimestampError);
        expect((caught as TimestampError).code).toBe(TimestampErrorCode.STATE_ERROR);
    });

    it("dispose between createTimestampRequest and embedTimestampToken blocks the embed", async () => {
        const pdf = await PDFDocument.create();
        pdf.addPage([100, 100]);
        const session = new TimestampSession(await pdf.save(), { enableLTV: false });
        const request = (await session.createTimestampRequest()).request;
        const fixture = await createRFC3161TokenFixtureFromRequest(request);
        session.dispose();

        let caught: unknown;
        try {
            await session.embedTimestampToken(fixture.input);
        } catch (e) {
            caught = e;
        }
        expect(caught).toBeInstanceOf(TimestampError);
        expect((caught as TimestampError).code).toBe(TimestampErrorCode.STATE_ERROR);
        expect((caught as TimestampError).message).toContain("disposed");
    });

    it("dispose is idempotent", () => {
        const session = new TimestampSession(SYNTHETIC_PDF);
        expect(() => {
            session.dispose();
            session.dispose();
        }).not.toThrow();
    });
});
