import { describe, expect, it } from "vitest";
import { TimestampSession, verifyPdfTimestamps } from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";

// Base PDFs that other readers accept and that this library signs. The reader
// used to skip the library's own timestamp on them as "malformed", because it
// tried to follow every revision of the ORIGINAL file.

const latin1 = (text: string): Uint8Array => Uint8Array.from(text, (char) => char.charCodeAt(0));
const CATALOG = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
const PAGES = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
const PAGE =
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n";
const CONTENT = "0 0 m 9 9 l S";

/** A one-revision classic-xref PDF made of objects numbered 1..n in order. */
function classicPdf(objects: string[]): string {
    let pdf = "%PDF-1.4\n";
    let entries = "0000000000 65535 f \n";
    for (const object of objects) {
        entries += `${pdf.length.toString().padStart(10, "0")} 00000 n \n`;
        pdf += object;
    }
    const size = (objects.length + 1).toString();
    return `${pdf}xref\n0 ${size}\n${entries}trailer\n<< /Size ${size} /Root 1 0 R >>\nstartxref\n${pdf.length.toString()}\n%%EOF\n`;
}

const latin1Text = (bytes: Uint8Array): string => new TextDecoder("latin1").decode(bytes);

/** Last stream data byte touches `endstream`, and /Length is indirect. */
function gluedEndstreamPdf(payload = CONTENT): Uint8Array {
    return latin1(
        classicPdf([
            CATALOG,
            PAGES,
            PAGE,
            `4 0 obj\n<< /Length 5 0 R >>\nstream\n${payload}endstream\nendobj\n`,
            `5 0 obj\n${payload.length.toString()}\nendobj\n`,
        ])
    );
}

/** The same, with a direct /Length (ISO 32000-1, 7.3.8.1 only recommends the line ending). */
function gluedDirectLengthPdf(): Uint8Array {
    return latin1(
        classicPdf([
            CATALOG,
            PAGES,
            PAGE,
            `4 0 obj\n<< /Length ${CONTENT.length.toString()} >>\nstream\n${CONTENT}endstream\nendobj\n`,
        ])
    );
}

/**
 * How Microsoft Word ends every exported PDF: a complete classic section,
 * then a second one with an empty "0 0" subsection whose trailer names the
 * XRef stream for readers that understand it.
 */
function wordHybridPdf(): Uint8Array {
    const objects = [
        CATALOG,
        PAGES,
        PAGE,
        `4 0 obj\n<< /Length ${CONTENT.length.toString()} >>\nstream\n${CONTENT}\nendstream\nendobj\n`,
        "5 0 obj\n<< /Type /XRef /W [1 2 1] /Index [0 1] /Size 6 /Root 1 0 R /Length 4 >>\nstream\n\0\0\0\0\nendstream\nendobj\n",
    ];
    const base = classicPdf(objects);
    const table = base.lastIndexOf("xref\n0 6");
    const xrefStream = base.indexOf("5 0 obj");
    return latin1(
        `${base}xref\n0 0\ntrailer\n<< /Size 6 /Root 1 0 R /Prev ${table.toString()} /XRefStm ${xrefStream.toString()} >>\nstartxref\n${base.length.toString()}\n%%EOF`
    );
}

/** Characters between the `stream` keyword and its line ending. */
function streamKeywordPdf(padding: string): Uint8Array {
    return latin1(
        classicPdf([
            CATALOG,
            PAGES,
            PAGE,
            `4 0 obj\n<< /Length ${CONTENT.length.toString()} >>\nstream${padding}\r\n${CONTENT}\nendstream\nendobj\n`,
        ])
    );
}

/** An unusable first xref, superseded by a later section that starts over. */
function supersededHistoryPdf(): Uint8Array {
    const content = `4 0 obj\n<< /Length ${CONTENT.length.toString()} >>\nstream\n${CONTENT}\nendstream\nendobj\n`;
    const objects = [CATALOG, PAGES, PAGE, content];
    const broken = classicPdf(objects).replace(/startxref\n\d{1,10}\n/, "startxref\n20\n");
    let pdf = broken;
    let entries = "0000000000 65535 f \n";
    for (const object of objects) {
        entries += `${pdf.length.toString().padStart(10, "0")} 00000 n \n`;
        pdf += object;
    }
    return latin1(
        `${pdf}xref\n0 5\n${entries}trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n${pdf.length.toString()}\n%%EOF\n`
    );
}

/** A linearized PDF whose two cross-reference sections are XRef streams. */
function linearizedXrefStreamPdf(): Uint8Array {
    const pad = (value: number): string => value.toString().padStart(10, "0");
    const offsets = new Map<number, number>();
    let length = 0;
    let pdf = "";
    // Every offset is written with a fixed width, so a second pass is exact.
    for (let pass = 0; pass < 2; pass += 1) {
        pdf = "%PDF-1.5\n";
        const add = (objectNumber: number, body: string): void => {
            offsets.set(objectNumber, pdf.length);
            pdf += `${objectNumber.toString()} 0 obj\n${body}\nendobj\n`;
        };
        const xref = (objectNumbers: number[], index: string, extra: string): string => {
            const rows = objectNumbers.map((objectNumber) => {
                const offset = offsets.get(objectNumber) ?? 0;
                const type = objectNumber === 0 ? 0 : 1;
                return String.fromCharCode(type, (offset >> 8) & 0xff, offset & 0xff, 0);
            });
            const data = rows.join("");
            return `<< /Type /XRef /W [1 2 1] /Index [${index}] /Size 8 /Root 1 0 R${extra} /Length ${data.length.toString()} >>\nstream\n${data}\nendstream`;
        };
        add(5, `<< /Linearized 1 /L ${pad(length)} /N 1 /O 3 >>`);
        add(6, xref([1, 3, 4, 5, 6], "1 1 3 4", ` /Prev ${pad(offsets.get(7) ?? 0)}`));
        pdf += "startxref\n0\n%%EOF\n";
        offsets.set(1, pdf.length);
        pdf += CATALOG;
        offsets.set(3, pdf.length);
        pdf += PAGE;
        add(4, `<< /Length ${CONTENT.length.toString()} >>\nstream\n${CONTENT}\nendstream`);
        offsets.set(2, pdf.length);
        pdf += PAGES;
        add(7, xref([0, 2, 7], "0 1 2 1 7 1", ""));
        pdf += `startxref\n${(offsets.get(6) ?? 0).toString()}\n%%EOF\n`;
        length = pdf.length;
    }
    return latin1(pdf);
}

async function stamp(pdf: Uint8Array, enableLTV = true): Promise<Uint8Array> {
    const session = new TimestampSession(pdf, {
        prepareOptions: { signatureSize: 8192 },
        enableLTV,
    });
    const request = await session.createTimestampRequest({
        hashAlgorithm: "SHA-256",
        requestCertificate: true,
    });
    const fixture = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return session.embedTimestampToken(fixture.response);
}

const embedded = classicPdf([
    CATALOG,
    "2 0 obj\n<< /Length 1 >>\nstream\nx\nendstream\nendobj\n",
]);

describe("reading timestamps back from unusual but usable base PDFs", () => {
    it.each([
        ["a linearized base with XRef streams", linearizedXrefStreamPdf()],
        ["stream data that touches endstream", gluedEndstreamPdf()],
        ["stream data of a direct length that touches endstream", gluedDirectLengthPdf()],
        ["a space after the stream keyword", streamKeywordPdf(" ")],
        ["the empty last section of a Microsoft Word export", wordHybridPdf()],
        ["a broken history superseded by a full xref", supersededHistoryPdf()],
        ["a line break before the header", latin1(`\n${classicPdf([CATALOG, PAGES, PAGE])}`)],
        [
            "text before the header",
            latin1(`Content-Type: x\n\n${classicPdf([CATALOG, PAGES, PAGE])}`),
        ],
        [
            "a second header line without a percent sign",
            latin1(classicPdf([`\xe2\xe3\xcf\xd3\n${CATALOG}`, PAGES, PAGE])),
        ],
        ["an uncompressed attached PDF", gluedEndstreamPdf(`${embedded}\n`)],
    ])("finds and verifies both timestamps on %s", async (_: string, base: Uint8Array) => {
        const once = await stamp(base, false);
        const [first, ...others] = await verifyPdfTimestamps(once);
        expect(others).toEqual([]);
        expect(first).toMatchObject({ verified: true, coversWholeDocument: true });

        const twice = await stamp(once);
        const verified = await verifyPdfTimestamps(twice);
        expect(verified.map((timestamp) => timestamp.verified)).toEqual([true, true]);

        const changed = twice.slice();
        changed.set([0x20], latin1Text(base).indexOf("MediaBox"));
        for (const timestamp of await verifyPdfTimestamps(changed)) {
            expect(timestamp.verified).toBe(false);
        }
    });

    it("ends the signed file with a line break, so any tool can append to it", async () => {
        // Without LTV data the timestamp is the last thing in the file.
        const signed = await stamp(gluedEndstreamPdf(), false);
        expect(signed.at(-1)).toBe(0x0a);
        expect((await stamp(gluedEndstreamPdf())).at(-1)).toBe(0x0a);
    });

    // Our output ends with a line break. Other tools and versions before 0.4.4 end
    // it with %%EOF, and the next tool may continue on the same line.
    it.each(["\n", ""])("keeps a timestamp that a later update follows (%j)", async (gap) => {
        const signed = latin1Text(await stamp(gluedEndstreamPdf(), false));
        const previous = /startxref\n(\d{1,10})\n%%EOF\n$/.exec(signed)?.[1] ?? "";
        const object = `${gap}900 0 obj\n<< /Marker true >>\nendobj\n`;
        const offset = (signed.length + gap.length).toString().padStart(10, "0");
        const update = `${object}xref\n900 1\n${offset} 00000 n \ntrailer\n<< /Size 901 /Root 1 0 R /Prev ${previous} >>\nstartxref\n${(signed.length + object.length).toString()}\n%%EOF\n`;
        const [kept] = await verifyPdfTimestamps(latin1(signed + update));
        expect(kept).toMatchObject({ verified: true, coversWholeDocument: false });
    });
});
