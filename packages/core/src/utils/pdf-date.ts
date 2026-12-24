/**
 * Parses a PDF date string (ISO 32000-1, 7.9.4) into a JS `Date`.
 *
 * The form is `D:YYYYMMDDHHmmSSOHH'mm'`. Everything after the year is optional,
 * and many tools leave out the apostrophes. A date without a time zone counts
 * as UTC. Returns `undefined` for anything else.
 */
export function parsePdfDate(raw: string): Date | undefined {
    const text = raw.replace(/^\(/, "").replace(/\)$/, "").replace(/^D:/, "");
    const [, digits, rest] = /^(\d{4,14})(.{0,7})$/.exec(text) ?? [];
    if (digits === undefined || rest === undefined || digits.length % 2 === 1) return undefined;
    const zone = rest.replace(/[':]/g, "");
    if (!/^(?:|Z|Z00|Z0000|[+-]\d{2}|[+-]\d{4})$/.test(zone)) return undefined;

    const full = digits + "00000101000000".slice(digits.length);
    const at = (start: number): string => full.slice(start, start + 2);
    const date = new Date(
        `${full.slice(0, 4)}-${at(4)}-${at(6)}T${at(8)}:${at(10)}:${at(12)}` +
            (/^[+-]/.test(zone) ? `${zone.slice(0, 3)}:${zone.slice(3).padEnd(2, "0")}` : "Z")
    );
    return Number.isNaN(date.getTime()) ? undefined : date;
}
