// Small PDFs that make the parser of the PDF library slow or hungry for memory.
// Each one names the guard that stops it, in core/src/pdf/parser-guards.ts or
// load.ts. scripts/check-parser-guards.ts reads them with the library alone.
import { deflateSync } from "node:zlib";

const latin1 = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "latin1"));

const FIRST = "%PDF-1.7\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n";
const PAGES =
    "2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n" +
    "3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]>>\nendobj\n";
const END = "trailer\n<</Root 1 0 R/Size 99>>\nstartxref\n0\n%%EOF\n";

/** A one-page PDF with text after its first object, or with more objects. */
const pdfWith = (between: string, objects = ""): Uint8Array =>
    latin1(`${FIRST}${between}\n${PAGES}${objects}${END}`);

function streamObject(dict: string, data: Uint8Array): string {
    const contents = Buffer.from(data).toString("latin1");
    return `4 0 obj\n<<${dict}/Length ${String(data.length)}>>\nstream\n${contents}\nendstream\nendobj\n`;
}

/** An object stream whose entries all start at its first object. */
function objectStream(contents: string, count = 1): string {
    const entries = Array.from({ length: count }, (_, index) => `${String(9 + index)} 0 `).join("");
    const data = deflateSync(Buffer.from(entries + contents, "latin1"), { level: 9 });
    const dict = `/Type/ObjStm/N ${String(count)}/First ${String(entries.length)}`;
    return streamObject(`${dict}/Filter/FlateDecode`, data);
}

/** Many empty revisions, each with a trailer that names the one before. */
function trailerChain(count: number): Uint8Array {
    const base = `${FIRST}${PAGES}`;
    const parts = [base];
    let offset = base.length;
    let previous = 0;
    for (let index = 0; index < count; index += 1) {
        const prev = previous > 0 ? `/Prev ${String(previous)}` : "";
        const part = `xref\n0 0\ntrailer\n<</Size 4/Root 1 0 R${prev}>>\nstartxref\n${String(offset)}\n%%EOF\n`;
        parts.push(part);
        previous = offset;
        offset += part.length;
    }
    return latin1(parts.join(""));
}

/** Streams whose indirect lengths all end at the last `endstream` of the file. */
function sharedStreamEnd(count: number): Uint8Array {
    const build = (length: (index: number) => number): string =>
        Array.from({ length: count }, (_, index) => {
            const number = 10 + 2 * index;
            const value = String(length(index)).padStart(8, "0");
            return (
                `${String(number)} 0 obj\n<</Length ${String(number + 1)} 0 R>>\nstream\nx\nendstream\nendobj\n` +
                `${String(number + 1)} 0 obj\n${value}\nendobj\n`
            );
        }).join("");
    const draft = build(() => 0);
    const end = draft.lastIndexOf("\nendstream");
    const starts = [...draft.matchAll(/\nstream\n/g)].map(({ index }) => index + 8);
    return pdfWith(
        "",
        build((index) => end - (starts[index] ?? 0))
    );
}

const MEBIBYTE = 1024 * 1024;

export interface HostilePdf {
    /** The guard that stops it. */
    guard: string;
    /** Builds it; `size` is its size, or what it expands to, in bytes. */
    build: (size: number) => Uint8Array;
    /** Set if the library is affected only after this version. */
    notBefore?: string;
    /** Large enough that the library alone is clearly too slow or too hungry. */
    size: number;
}

export const HOSTILE_PDFS: Record<string, HostilePdf> = {
    "text between objects": {
        guard: "skipTextQuickly",
        build: (size) => pdfWith("Lorem ipsum ".repeat(size / 12)),
        size: MEBIBYTE,
    },
    "numbers between objects": {
        guard: "skipTextQuickly",
        build: (size) => pdfWith("x 17 4 ".repeat(size / 7)),
        size: MEBIBYTE,
    },
    "digits before a long comment": {
        guard: "skipTextQuickly",
        build: (size) => pdfWith(`${"1".repeat(5_000)} 0 %${"c".repeat(size)}\nx`),
        size: 1.5 * MEBIBYTE,
    },
    "a comment of digits": {
        guard: "skipCommentsQuickly",
        notBefore: "2.11.1",
        build: (size) => pdfWith(`%${"1".repeat(size)}`),
        size: 160_000,
    },
    "a long chain of trailers": {
        guard: "findTrailersQuickly",
        notBefore: "2.11.1",
        build: (size) => trailerChain(Math.floor(size / 75)),
        size: 1.2 * MEBIBYTE,
    },
    "a compressed string": {
        guard: "readStringsInOnePiece",
        build: (size) => pdfWith("", objectStream(`(${"a".repeat(size)})`)),
        size: 8 * MEBIBYTE - 2000,
    },
    "a compressed hexadecimal string": {
        guard: "readStringsInOnePiece",
        build: (size) => pdfWith("", objectStream(`<${"a".repeat(size)}>`)),
        size: 8 * MEBIBYTE - 2000,
    },
    "a compressed name": {
        guard: "limitNames",
        build: (size) => pdfWith("", objectStream(`/${"a".repeat(size)} `)),
        size: 8 * MEBIBYTE - 2000,
    },
    "streams that share one end": {
        guard: "views in guardParser",
        notBefore: "2.11.1",
        build: (size) => sharedStreamEnd(Math.floor(size / 90)),
        size: 0.7 * MEBIBYTE,
    },
    "a large stream with its length in another object": {
        guard: "findStreamEndsQuickly",
        build: (size) =>
            pdfWith(
                "",
                `4 0 obj\n<</Length 5 0 R>>\nstream\n${"s".repeat(size)}\nendstream\nendobj\n` +
                    `5 0 obj\n${String(size)}\nendobj\n`
            ),
        size: 32 * MEBIBYTE,
    },
    "a decompression bomb": {
        guard: "PdfWorkBudget.decode",
        build: (size) => {
            const data = deflateSync(Buffer.alloc(size, 0x20), { level: 9 });
            return pdfWith("", streamObject("/Type/ObjStm/N 0/First 0/Filter/FlateDecode", data));
        },
        size: 256 * MEBIBYTE,
    },
    "one object for every entry of an object stream": {
        guard: "PdfWorkBudget.read",
        build: (size) => pdfWith("", objectStream(`(${"a".repeat(size)})`, Math.floor(size / 10))),
        size: 200_000,
    },
    "a stream that all entries of an object stream share": {
        guard: "views in guardParser",
        build: (size) =>
            pdfWith(
                "",
                objectStream(
                    `<</Length ${String(size)}>>\nstream\n${"s".repeat(size)}\nendstream`,
                    400
                )
            ),
        size: 7_000_000,
    },
    "strings without an end": {
        guard: "PdfWorkBudget.read",
        build: (size) => pdfWith("6 0 obj (endobj\n".repeat(size / 16)),
        size: 256_000,
    },
    "an XRef stream with millions of entries": {
        guard: "trailerOnly",
        build: (size) =>
            pdfWith(
                "",
                streamObject(
                    `/Type/XRef/Size ${String(size)}/W[1 0 0]/Root 1 0 R/Filter/FlateDecode`,
                    deflateSync(Buffer.alloc(size), { level: 9 })
                )
            ),
        size: 4 * MEBIBYTE,
    },
    "an object that ends before it starts": {
        guard: "interceptObjects",
        build: () =>
            pdfWith(
                "6 0 obj<<>>stream\nendstream endobj\n7 0 obj<</Length -46>>stream\nendstream endobj"
            ),
        size: 0,
    },
};
