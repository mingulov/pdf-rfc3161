export interface FormPdfOptions {
    /** Extra entries of the catalog, for example /AcroForm. */
    catalog?: string;
    /** Extra entries of the only page, for example /Annots. */
    page?: string;
    /** Bodies of the objects from number 4 on. */
    objects?: string[];
}

/** A text field with its widget on the only page, for use as object 4. */
export const TEXT_FIELD =
    "<< /FT /Tx /T (a) /Subtype /Widget /Type /Annot /Rect [0 0 1 1] /P 3 0 R >>";

/** A small PDF written by hand, so that it can contain what libraries avoid. */
export function formPdf(options: FormPdfOptions): Uint8Array {
    const objects = [
        `<< /Type /Catalog /Pages 2 0 R ${options.catalog ?? ""} >>`,
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] ${options.page ?? ""} >>`,
        ...(options.objects ?? []),
    ];
    let text = "%PDF-1.4\n";
    let entries = "0000000000 65535 f \n";
    objects.forEach((body, index) => {
        entries += `${text.length.toString().padStart(10, "0")} 00000 n \n`;
        text += `${(index + 1).toString()} 0 obj\n${body}\nendobj\n`;
    });
    const size = (objects.length + 1).toString();
    text += `xref\n0 ${size}\n${entries}trailer\n<< /Size ${size} /Root 1 0 R >>\nstartxref\n${text.length.toString()}\n%%EOF\n`;
    return Uint8Array.from(text, (char) => char.charCodeAt(0));
}
