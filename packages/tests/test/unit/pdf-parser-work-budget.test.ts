import { describe, expect, it } from "vitest";
import { PDFDocument } from "pdf-lib-incremental-save";
import { extractTimestamps, TimestampSession } from "pdf-rfc3161";
import { getDSSInfo } from "../../../core/src/pdf/ltv.js";
import { updateValidationStore } from "../../../core/src/pdf/validation-store.js";

const encoder = new TextEncoder();
const HEAD = "%PDF-1.7\n1 0 obj\n<<\n/Type /Pages\n>>\nendobj\n";

function malformed(body: string): Uint8Array {
    return encoder.encode(`${HEAD}${body}\n%%EOF\n`);
}

/** Inserts bytes after the last object of a PDF whose xref is not needed to load it. */
async function pdfWithJunkBetweenObjects(junk: string): Promise<Uint8Array> {
    const doc = await PDFDocument.create();
    doc.addPage();
    const text = Buffer.from(await doc.save({ useObjectStreams: false })).toString("latin1");
    const boundary = text.indexOf("endobj") + "endobj\n".length;
    return Uint8Array.from(
        Buffer.from(`${text.slice(0, boundary)}${junk}\n${text.slice(boundary)}`, "latin1")
    );
}

// Each shape made the dependency parser rescan the same bytes once per input
// byte (or once per broken object). Assert on the budget error, not on time.
const SIZE = 64_000;
const quadraticShapes: [name: string, body: string][] = [
    ["digit run in an object header", `2 0 ${"0".repeat(SIZE)}`],
    ["digit run between objects", `x${"0".repeat(SIZE)}`],
    ["space run between objects", `x${" ".repeat(SIZE)}`],
    ["percent run between objects", `x${"%".repeat(SIZE)}`],
    ["comment lines between objects", `x${"%\n".repeat(SIZE / 2)}`],
    ["unterminated literal strings", "2 0 obj (endobj\n".repeat(SIZE / 16)],
    ["unterminated hexadecimal strings", "2 0 obj <endobj\n".repeat(SIZE / 16)],
    ["unterminated streams", "2 0 obj<<>>stream\nendobj\n".repeat(SIZE / 25)],
    // Endless, not just quadratic: the "end" of object 3 is the endstream of
    // object 2, so the parser reaches object 3 again after every pass.
    [
        "loop through a negative stream /Length",
        "2 0 obj<<>>stream\nendstream endobj\n3 0 obj<</Length -46>>stream\nendstream endobj",
    ],
    [
        "set of valid streams whose /Length points into one shared run",
        Array.from({ length: 1_500 }, (_, index) => {
            const toRun = (1_500 - index) * 46 + 100;
            return `2 0 obj<</Length ${String(toRun).padStart(8)}>>stream\nendstream\n`;
        }).join("") + " ".repeat(SIZE),
    ],
];

const BUDGET_ERROR = {
    code: "PDF_ERROR",
    message: expect.stringContaining("malformed PDF exceeds the parser work budget") as string,
};

describe("dependency parser work budget", () => {
    it.each(quadraticShapes)("rejects a quadratic %s", async (_name, body) => {
        await expect(extractTimestamps(malformed(body))).rejects.toMatchObject(BUDGET_ERROR);
    });

    it("protects timestamp preparation", async () => {
        const session = new TimestampSession(malformed(`x${"0".repeat(SIZE)}`));
        await expect(session.createTimestampRequest()).rejects.toMatchObject(BUDGET_ERROR);
    });

    it("protects DSS updates", async () => {
        const pdf = malformed(`x${"0".repeat(SIZE)}`);
        await expect(updateValidationStore(pdf, {})).rejects.toMatchObject(BUDGET_ERROR);
    });

    it("protects DSS inspection, which reports any load failure as null", async () => {
        const started = performance.now();
        await expect(getDSSInfo(malformed(`x${"0".repeat(SIZE)}`))).resolves.toBeNull();
        // The result alone cannot show the bound: unguarded, this takes ~25 s.
        expect(performance.now() - started).toBeLessThan(10_000);
    });

    it.each([
        ["digits", `x${"0".repeat(2_000)}`],
        ["spaces", `x${" ".repeat(2_000)}`],
        ["a broken object", "90 0 obj (endobj\n"],
    ])("still loads a PDF with ordinary junk between objects: %s", async (_name, junk) => {
        const pdf = await pdfWithJunkBetweenObjects(junk);
        await expect(extractTimestamps(pdf)).resolves.toEqual([]);
    });

    it("still loads many streams whose /Length points far past the end", async () => {
        const junk = "90 0 obj<</Length 99999999999>>stream\nendstream\nendobj\n".repeat(5_000);
        await expect(extractTimestamps(await pdfWithJunkBetweenObjects(junk))).resolves.toEqual([]);
    });

    it("keeps yielding to the event loop while loading many objects", async () => {
        const pdf = await pdfWithJunkBetweenObjects("90 0 obj 1 endobj\n".repeat(5_000));
        let ticks = 0;
        const timer = setInterval(() => (ticks += 1), 0);
        try {
            await extractTimestamps(pdf);
        } finally {
            clearInterval(timer);
        }
        expect(ticks).toBeGreaterThan(5);
    });

    it("does not charge long runs inside valid objects", async () => {
        const pdf = await pdfWithJunkBetweenObjects(
            `90 0 obj\n<< /Contents <${"0".repeat(200_000)}> >>\nendobj`
        );
        await expect(extractTimestamps(pdf)).resolves.toEqual([]);
    });
});
