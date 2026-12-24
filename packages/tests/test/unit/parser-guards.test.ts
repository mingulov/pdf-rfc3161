import { describe, expect, it, vi } from "vitest";
import { extractTimestamps } from "pdf-rfc3161";
import { HOSTILE_PDFS } from "../utils/hostile-pdfs.js";
import { expectQuick } from "../utils/time-limit.js";

describe("guards around the parser of the PDF library", () => {
    // Without its guard, a file takes up to 14 seconds, minutes, or over 400 MB.
    // The memory is checked in test/integration/hostile-memory.test.ts.
    it.each(Object.entries(HOSTILE_PDFS))("reads %s quickly", async (_name, { build, size }) => {
        const pdf = build(size);
        const started = performance.now();
        const outcome = await extractTimestamps(pdf).catch((error: unknown) => error);
        expectQuick(started, 4_000);
        if (outcome instanceof Error) {
            expect(outcome).toMatchObject({
                code: "PDF_ERROR",
                message: expect.stringContaining("work budget") as string,
            });
        } else {
            expect(outcome).toEqual([]);
        }
    });

    it("reads ordinary text between objects, and comments with digits", async () => {
        for (const name of ["text between objects", "a comment of digits"]) {
            const pdf = HOSTILE_PDFS[name]?.build(1200);
            await expect(extractTimestamps(pdf ?? new Uint8Array())).resolves.toEqual([]);
        }
    });

    it("prints nothing for numbers above the safe range and for an object 0", async () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
        const pdf = Buffer.from(
            "%PDF-1.7\n0 0 obj\n1\nendobj\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n" +
                `2 0 obj\n<</Type/Pages/Kids[]/Count 0/X[${"99999999999999999999 ".repeat(5)}]>>\nendobj\n` +
                "trailer\n<</Root 1 0 R/Size 3>>\nstartxref\n0\n%%EOF\n",
            "latin1"
        );
        await expect(extractTimestamps(pdf)).resolves.toEqual([]);
        expect(warn).not.toHaveBeenCalled();
    });
});
