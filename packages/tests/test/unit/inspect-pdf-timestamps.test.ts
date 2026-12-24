import { afterEach, describe, expect, it, vi } from "vitest";
import { inspectPdfTimestamps, TimestampSession, setLogger } from "pdf-rfc3161";
import * as loader from "../../../core/src/pdf/load.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

function pdf(catalog = "", fourth = "<< >>"): Uint8Array {
    const objects = [
        `<< /Type /Catalog /Pages 2 0 R ${catalog} >>`,
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
        fourth,
    ];
    let text = "%PDF-1.4\n";
    let entries = "0000000000 65535 f \n";
    objects.forEach((body, index) => {
        entries += `${text.length.toString().padStart(10, "0")} 00000 n \n`;
        text += `${(index + 1).toString()} 0 obj\n${body}\nendobj\n`;
    });
    text += `xref\n0 5\n${entries}trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n${text.length.toString()}\n%%EOF\n`;
    return new TextEncoder().encode(text);
}

async function stamp(input: Uint8Array): Promise<Uint8Array> {
    const session = new TimestampSession(input, {
        enableLTV: true,
        prepareOptions: { signatureSize: 8192 },
    });
    const request = await session.createTimestampRequest({ requestCertificate: true });
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return session.embedTimestampToken(fixture.response);
}

/** Breaks the DER header of the newest token; nothing else changes. */
function breakNewestToken(signed: Uint8Array): Uint8Array {
    const result = new Uint8Array(signed);
    const text = new TextDecoder("latin1").decode(signed);
    const contents = Math.max(text.lastIndexOf("/Contents <30"), text.lastIndexOf("/Contents<30"));
    expect(contents).toBeGreaterThan(0);
    result.set(new TextEncoder().encode("FF"), text.indexOf("<", contents) + 1);
    return result;
}

describe("inspectPdfTimestamps", () => {
    const warnings: string[] = [];
    const silent = (): void => undefined;
    const logger = { debug: silent, info: silent, warn: (m: string) => warnings.push(m), error: silent };

    afterEach(() => {
        warnings.length = 0;
        vi.restoreAllMocks();
        setLogger(logger);
    });

    it("verifies the timestamps, counts the LTV data and parses the PDF once", async () => {
        const signed = await stamp(pdf());
        const load = vi.spyOn(loader, "loadPdfDocument");
        const result = await inspectPdfTimestamps(signed);

        expect(result.timestamps.map((entry) => entry.verified)).toEqual([true]);
        expect(result.unreadable).toEqual([]);
        expect(result.dss?.certs).toBeGreaterThan(0);
        expect(load).toHaveBeenCalledTimes(1);
    });

    it("names a timestamp that cannot be read next to one that can", async () => {
        const result = await inspectPdfTimestamps(breakNewestToken(await stamp(await stamp(pdf()))));
        expect(result.timestamps).toHaveLength(1);
        expect(result.unreadable).toEqual([
            { fieldName: "Timestamp_2", reason: expect.stringMatching(/\w{3}/) },
        ]);
    });

    it("does not count an odd ordinary form field as an unreadable timestamp", async () => {
        setLogger(logger);
        // A root field without a name and without /Subtype.
        const input = pdf("/AcroForm << /Fields [4 0 R] >>", "<< /FT /Tx /V (x) >>");
        const result = await inspectPdfTimestamps(await stamp(input));
        expect(result.timestamps.map((entry) => entry.verified)).toEqual([true]);
        expect(result.unreadable).toEqual([]);
        expect(warnings.join("\n")).not.toContain("RFC 3161 document timestamp");
        expect(warnings.join("\n")).toContain("form field");
    });

    it("reports an unsigned PDF as having nothing", async () => {
        expect(await inspectPdfTimestamps(pdf())).toEqual({
            timestamps: [],
            unreadable: [],
            dss: null,
        });
    });
});
