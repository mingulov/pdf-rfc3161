import { deflateSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { PDFCatalog, PDFContext, PDFDocument } from "@cantoo/pdf-lib";
import { extractTimestamps, TimestampSession } from "pdf-rfc3161";
import { loadPdfDocument } from "../../../core/src/pdf/load.js";
import { getDSSInfo } from "../../../core/src/pdf/ltv.js";
import { preparePdfForTimestamp } from "../../../core/src/pdf/prepare.js";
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

    it("rejects an object that ends before it starts without looping first", async () => {
        const [, loop] = quadraticShapes.find(([name]) => name.includes("negative")) ?? [];
        const started = performance.now();
        await expect(extractTimestamps(malformed(loop ?? ""))).rejects.toMatchObject(BUDGET_ERROR);
        // Spending the whole budget on the loop takes over two seconds.
        expect(performance.now() - started).toBeLessThan(1_000);
    });

    it("protects timestamp preparation", async () => {
        const session = new TimestampSession(malformed(`x${"0".repeat(SIZE)}\nstartxref\n0`));
        await expect(session.createTimestampRequest()).rejects.toMatchObject(BUDGET_ERROR);
    });

    it("protects DSS updates", async () => {
        const pdf = malformed(`x${"0".repeat(SIZE)}\nstartxref\n0`);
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
        const pdf = await pdfWithJunkBetweenObjects("90 0 obj 1 endobj\n".repeat(60_000));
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

const PAGES =
    "2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n" +
    "3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]>>\nendobj\n";
const ONE_PAGE = `1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n${PAGES}`;
const WITH_DSS = `1 0 obj\n<</Type/Catalog/Pages 2 0 R/DSS 60 0 R>>\nendobj\n${PAGES}`;

function pdfOf(...parts: (string | Uint8Array)[]): Uint8Array {
    const trailer = "trailer\n<</Root 1 0 R/Size 99>>\nstartxref\n0\n%%EOF\n";
    return Uint8Array.from(
        Buffer.concat(
            ["%PDF-1.7\n", ...parts, trailer].map((part) => Buffer.from(part as string, "latin1"))
        )
    );
}

function streamObject(number: number, dict: string, body: Uint8Array): Buffer {
    return Buffer.concat([
        Buffer.from(`${String(number)} 0 obj\n<<${dict}/Length ${String(body.length)}>>\nstream\n`),
        body,
        Buffer.from("\nendstream\nendobj\n"),
    ]);
}

function objectStream(entries: string, count: number, object: string): Uint8Array {
    return streamObject(
        50,
        `/Type/ObjStm/N ${String(count)}/First ${String(entries.length)}/Filter/FlateDecode`,
        deflateSync(Buffer.from(entries + object))
    );
}

const spaces = (mebibytes: number): Buffer => Buffer.alloc(mebibytes * 1024 * 1024, 0x20);

describe("stream content work budget", () => {
    it.each([
        ["/Size", "/Size 100000000000/W[1 1 1]"],
        ["/Index", "/Size 5/Index[0 100000000000]/W[1 1 1]"],
        ["/W", "/Size 5/W[1 100000000000 1]"],
    ])("ignores an absurd XRef stream %s and keeps its trailer", async (_name, dict) => {
        const xref = streamObject(50, `/Type/XRef/Root 1 0 R${dict}`, Buffer.from("abc"));
        await expect(extractTimestamps(pdfOf(ONE_PAGE, xref))).resolves.toEqual([]);
        // Without the classic trailer, /Root can only come from the stream.
        const { catalog } = await loadPdfDocument(
            Uint8Array.from(Buffer.concat([Buffer.from(`%PDF-1.7\n${ONE_PAGE}`), xref])),
            { ignoreEncryption: false }
        );
        expect(catalog).toBeInstanceOf(PDFCatalog);
    });

    it.each([
        ["one filter", "/FlateDecode", deflateSync(spaces(64))],
        ["nested filters", "[/FlateDecode/FlateDecode]", deflateSync(deflateSync(spaces(64)))],
    ])("rejects a decompression bomb through %s", async (_name, filter, body) => {
        const pdf = pdfOf(
            ONE_PAGE,
            streamObject(50, `/Type/ObjStm/N 0/First 0/Filter${filter}`, body)
        );
        await expect(extractTimestamps(pdf)).rejects.toMatchObject(BUDGET_ERROR);
    });

    it("does not parse one object again for every entry of an object stream", async () => {
        const entries = Array.from({ length: 20_000 }, (_, index) => `${String(100 + index)} 0 `);
        const pdf = pdfOf(
            ONE_PAGE,
            objectStream(entries.join(""), entries.length, `(${"a".repeat(200_000)})`)
        );
        const started = performance.now();
        const outcome = await extractTimestamps(pdf).catch((error: unknown) => error);
        // Without a limit, version 2.11.1 needs minutes. Later ones read the
        // shared object only once, so the file is accepted.
        expect(performance.now() - started).toBeLessThan(5_000);
        if (outcome instanceof Error) expect(outcome).toMatchObject(BUDGET_ERROR);
        else expect(outcome).toEqual([]);
    });

    it("loads object-stream contents exactly like the dependency", async () => {
        const entries = Array.from(
            { length: 500 },
            (_, i) => `${String(100 + i)} ${String(i * 12)} `
        );
        const objects = Array.from({ length: 500 }, (_, i) => `[${String(i).padStart(9)} ]`).join(
            ""
        );
        const pdf = pdfOf(ONE_PAGE, objectStream(entries.join(""), 500, objects));
        const dump = (document: PDFDocument): string[] =>
            document.context
                .enumerateIndirectObjects()
                .map(([ref, object]) => `${ref.toString()} ${object.toString()}`);
        const expected = dump(await PDFDocument.load(pdf, { updateMetadata: false }));
        // 500 entries, three ordinary objects and the stream that holds them.
        expect(expected).toHaveLength(504);
        expect(dump(await loadPdfDocument(pdf, { ignoreEncryption: false }))).toEqual(expected);
    });

    it("rejects compressed DSS streams that expand past the budget", async () => {
        const pdf = pdfOf(
            WITH_DSS,
            "60 0 obj\n<</Certs[61 0 R]>>\nendobj\n",
            streamObject(61, "/Filter/FlateDecode", deflateSync(spaces(64)))
        );
        await expect(updateValidationStore(pdf, {})).rejects.toMatchObject({ code: "PDF_ERROR" });
    });

    it("decodes a DSS stream once however often it is referenced", async () => {
        const pdf = pdfOf(
            WITH_DSS,
            `60 0 obj\n<</Certs[${"61 0 R ".repeat(5_000)}]>>\nendobj\n`,
            streamObject(61, "/Filter/FlateDecode", deflateSync(spaces(1)))
        );
        await expect(updateValidationStore(pdf, {})).resolves.toBeInstanceOf(Uint8Array);
    });
});

describe("first page lookup", () => {
    const sign = (pdf: Uint8Array): Promise<Uint8Array> =>
        new TimestampSession(pdf, { enableLTV: false })
            .createTimestampRequest()
            .then(({ request }) => request);
    const catalog = "1 0 obj\n<</Type/Catalog/Pages 10 0 R>>\nendobj\n";

    it("visits a shared page-tree node once", async () => {
        const levels = Array.from({ length: 40 }, (_, level) => {
            const kid = `${String(level + 11)} 0 R`;
            return `${String(level + 10)} 0 obj\n<</Type/Pages/Count 2/Kids[${kid} ${kid}]>>\nendobj\n`;
        }).join("");
        await expect(sign(pdfOf(catalog + levels))).rejects.toMatchObject({
            code: "PDF_ERROR",
            message: "PDF has no pages",
        });
        const page = "50 0 obj\n<</Type/Page/MediaBox[0 0 9 9]>>\nendobj\n";
        await expect(sign(pdfOf(catalog + levels + page))).resolves.toBeInstanceOf(Uint8Array);
    });

    it("reads a /Kids array shared by many page-tree nodes once", async () => {
        const nodes = Array.from({ length: 200 }, (_, index) => String(100 + index));
        const tree =
            `10 0 obj\n<</Type/Pages/Count 1/Kids[${nodes.join(" 0 R ")} 0 R]>>\nendobj\n` +
            `11 0 obj\n[${"12 0 R ".repeat(200)}]\nendobj\n12 0 obj\n7\nendobj\n` +
            nodes.map((n) => `${n} 0 obj\n<</Type/Pages/Count 1/Kids 11 0 R>>\nendobj\n`).join("");
        const lookup = vi.spyOn(PDFContext.prototype, "lookup");
        try {
            await expect(sign(pdfOf(catalog + tree))).rejects.toMatchObject({
                code: "PDF_ERROR",
                message: "PDF has no pages",
            });
            // Reading the shared array once per node takes over 40,000 lookups.
            expect(lookup.mock.calls.length).toBeLessThan(5_000);
        } finally {
            lookup.mockRestore();
        }
    });

    it("reports a self-referencing page tree as a PDF error", async () => {
        const tree = "10 0 obj\n<</Type/Pages/Count 1/Kids[10 0 R]>>\nendobj\n";
        await expect(sign(pdfOf(catalog + tree))).rejects.toMatchObject({ code: "PDF_ERROR" });
    });

    it("puts the widget on the first page in reading order", async () => {
        const tree =
            "10 0 obj\n<</Type/Pages/Count 3/Kids[11 0 R 14 0 R]>>\nendobj\n" +
            "11 0 obj\n<</Type/Pages/Count 2/Kids[12 0 R 13 0 R]>>\nendobj\n" +
            [12, 13, 14]
                .map((n) => `${String(n)} 0 obj\n<</Type/Page/MediaBox[0 0 9 9]>>\nendobj\n`)
                .join("");
        const { bytes } = await preparePdfForTimestamp(pdfOf(catalog + tree));
        const saved = await PDFDocument.load(bytes);
        const annotated = saved.getPages().map((page) => page.node.Annots()?.size() ?? 0);
        expect(annotated).toEqual([1, 0, 0]);
    });
});
