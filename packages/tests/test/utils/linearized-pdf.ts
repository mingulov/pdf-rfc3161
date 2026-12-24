// Hand-written PDF parts, so the exact bytes do not depend on any PDF library.

export const latin1 = (text: string): Uint8Array =>
    Uint8Array.from(text, (char) => char.charCodeAt(0));
export const CATALOG = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
export const PAGES = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
export const PAGE =
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n";
export const CONTENT = "0 0 m 9 9 l S";

/** Single defects that each break the linearized framing. */
export interface LinearizedFaults {
    afterEarlyXref?: string;
    afterMainXref?: string;
    previousDelta?: number;
    lengthDelta?: number;
}

/** A linearized PDF whose two cross-reference sections are XRef streams. */
export function linearizedXrefStreamPdf(faults: LinearizedFaults = {}): Uint8Array {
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
        add(5, `<< /Linearized 1 /L ${pad(length + (faults.lengthDelta ?? 0))} /N 1 /O 3 >>`);
        const previous = (offsets.get(7) ?? 0) + (faults.previousDelta ?? 0);
        add(6, xref([1, 3, 4, 5, 6], "1 1 3 4", ` /Prev ${pad(previous)}`));
        pdf += `${faults.afterEarlyXref ?? ""}startxref\n0\n%%EOF\n`;
        offsets.set(1, pdf.length);
        pdf += CATALOG;
        offsets.set(3, pdf.length);
        pdf += PAGE;
        add(4, `<< /Length ${CONTENT.length.toString()} >>\nstream\n${CONTENT}\nendstream`);
        offsets.set(2, pdf.length);
        pdf += PAGES;
        add(7, xref([0, 2, 7], "0 1 2 1 7 1", ""));
        pdf += `${faults.afterMainXref ?? ""}startxref\n${(offsets.get(6) ?? 0).toString()}\n%%EOF\n`;
        length = pdf.length;
    }
    return latin1(pdf);
}
