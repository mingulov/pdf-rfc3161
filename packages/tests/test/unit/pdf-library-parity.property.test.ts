import * as fc from "fast-check";
import { deflateSync } from "node:zlib";
import { PDFDocument } from "@cantoo/pdf-lib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadPdfDocument } from "../../../core/src/pdf/load.js";

// The guards replace small parts of the library's parser. Random pieces of PDF
// syntax, valid and broken, have to give the same objects with and without them.

const latin1 = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "latin1"));

const separator = fc.constantFrom(" ", "\n", "\r\n", "\t", "\0", "  ", "% note 1 0 obj\n", "%7\r");
const number = fc.oneof(
    fc.constantFrom("0", "-0", "7", "+3", "-12", "3.25", ".5", "-.002", "4.", "007", "1e5"),
    fc.constantFrom("123456789012345", "9007199254740993", "0.30000000000000004", "--1", "+-2"),
    fc.constantFrom("9".repeat(25), `0.${"3".repeat(30)}`, "9".repeat(400), "1-2", "1.2.3", "."),
    fc.integer({ min: -99_999, max: 99_999 }).map(String)
);
const string = fc.oneof(
    fc.constantFrom("(a)", "()", "(a(b)c)", "(\\()", "(\\\\)", "(\\)\\()", "(a\nb)", "(\\061\\r)"),
    fc.constantFrom("(\x80\x9f\xff)", "(endobj)", "(stream)", "(% no comment)", "(open", "(a\\"),
    fc.constantFrom("<>", "<41 4>", "<4\n1>", "<GG>", "<feff0041>", "<41")
);
const name = fc.constantFrom("/A", "/", "/A#20B", "/a#zz", "/Type", "/N\xe9", "/x!", "/#41");
const leaf = fc.oneof(
    { weight: 3, arbitrary: number },
    { weight: 3, arbitrary: string },
    { weight: 2, arbitrary: name },
    fc.constantFrom("true", "false", "null", "3 0 R", "3 0R", "3 1 R", "99999999999 0 R")
);
const { value } = fc.letrec<{ value: string }>((tie) => ({
    value: fc.oneof(
        { maxDepth: 3, depthSize: "small" },
        { weight: 3, arbitrary: leaf },
        fc
            .tuple(fc.array(tie("value"), { maxLength: 4 }), separator)
            .map(([items, space]) => `[${items.join(space)}]`),
        fc
            .array(fc.tuple(name, separator, tie("value")), { maxLength: 3 })
            .map((entries) => `<<${entries.map((entry) => entry.join("")).join(" ")}>>`)
    ),
}));
const data = fc.constantFrom("q Q", "", "a\nendstream b", "stream\nx", "\r", "x\r", "1 0 obj");
const stream = fc
    .tuple(
        data,
        fc.constantFrom("direct", "wrong", "missing", "later", "earlier"),
        fc.constantFrom("\n", "\r\n"),
        fc.constantFrom("\n", "\r\n", "\r", "")
    )
    .map(([contents, kind, start, end]) => {
        const lengths = { direct: String(contents.length), wrong: "3", missing: "" };
        const length = { ...lengths, later: "90 0 R", earlier: "4 0 R" }[kind];
        return `<<${length && `/Length ${length}`}>>\nstream${start}${contents}${end}endstream`;
    });
const between = fc.oneof(
    { weight: 6, arbitrary: fc.constant("") },
    separator,
    fc.constantFrom(
        "text\n",
        "1 2 3\n",
        "x 5 0 ob\n",
        "%%x 1 0\n",
        "12 \n",
        "\x80\xff\n",
        "endobj\n"
    ),
    fc.constantFrom("xre 5\n", "trail\n", "7 0\nobj 5\n", "5% 1\n")
);
const header = fc.constantFrom(" 0 obj\n", " 0 obj", "\n0\nobj ", " 0obj ", " 0 % x\nobj\n");
const body = fc.array(
    fc
        .tuple(
            between,
            header,
            fc.oneof(value, stream),
            fc.constantFrom("\nendobj\n", " endobj ", "\n")
        )
        .map((parts) => parts),
    { minLength: 1, maxLength: 6 }
);
const packed = fc.array(value, { maxLength: 4 }).map((values) => {
    let offset = 0;
    const entries = values.map((text, index) => {
        const entry = `${String(60 + index)} ${String(offset)}`;
        offset += text.length + 1;
        return entry;
    });
    const first = `${entries.join(" ")} `;
    const contents = deflateSync(latin1(first + values.join(" ") + " "));
    const dict = `/Type/ObjStm/N ${String(values.length)}/First ${String(first.length)}/Filter/FlateDecode`;
    return `50 0 obj\n<<${dict}/Length ${String(contents.length)}>>\nstream\n${contents.toString("latin1")}\nendstream\nendobj\n`;
});

const pdf = fc.tuple(body, packed).map(([objects, objectStream]) => {
    const head =
        "%PDF-1.7\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n" +
        "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n4 0 obj\n3\nendobj\n";
    const middle = objects
        .map(
            ([gap, start, content, end], index) => gap + String(10 + index) + start + content + end
        )
        .join("");
    return `${head}${middle}${objectStream}90 0 obj\n3\nendobj\ntrailer\n<</Root 1 0 R/Size 99>>\nstartxref\n0\n%%EOF\n`;
});

const dump = ({ context }: PDFDocument): string[] =>
    context.enumerateIndirectObjects().map(([ref, object]) => {
        const bytes = new Uint8Array(object.sizeInBytes());
        object.copyBytesInto(bytes, 0);
        const text = Buffer.from(bytes).toString("latin1");
        return `${ref.toString()} ${object.constructor.name} ${text}`;
    });

describe("random PDF syntax", () => {
    beforeEach(() => {
        // The library prints a line for every number above the safe range.
        vi.spyOn(console, "warn").mockImplementation(() => undefined);
    });
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("is read exactly as the library reads it", async () => {
        let compared = 0;
        await fc.assert(
            fc.property(pdf, async (text) => {
                const actual = await loadPdfDocument(latin1(text)).catch((error: unknown) => error);
                // The library drops an object without an end; we refuse the file.
                if (actual instanceof Error) {
                    expect(actual.message).toContain("an object has no end");
                    return;
                }
                const expected = await PDFDocument.load(latin1(text), { updateMetadata: false });
                expect(dump(actual as PDFDocument)).toEqual(dump(expected));
                compared += 1;
            }),
            { seed: 20261224, numRuns: 1_500 }
        );
        expect(compared).toBeGreaterThan(1_000);
    });
});
