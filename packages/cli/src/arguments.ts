import { readFileSync } from "node:fs";
import { InvalidArgumentError } from "commander";
import {
    KNOWN_TSA_URLS,
    TimestampError,
    TimestampErrorCode,
    type KnownTSAName,
    type VerificationOptions,
} from "pdf-rfc3161";

/** An error in the use of the command, with the same code as in the library. */
export function usageError(message: string): TimestampError {
    return new TimestampError(TimestampErrorCode.INVALID_ARGUMENT, message);
}

/** parseInt() would read "10abc" as 10. */
export function wholeNumber(minimum: number): (value: string) => number {
    return (value) => {
        if (!/^\d{1,9}$/.test(value) || Number(value) < minimum) {
            throw new InvalidArgumentError(
                `It must be a whole number of at least ${minimum.toString()}.`
            );
        }
        return Number(value);
    };
}

export function policy(value: string): string {
    if (!/^[0-2](?:\.\d{1,39}){1,126}$/.test(value)) {
        throw new InvalidArgumentError(
            "It must be an object identifier, such as 1.3.6.1.4.1.4146.2.3."
        );
    }
    return value;
}

type ValidationTime = NonNullable<VerificationOptions["chainValidationTime"]>;

export function validationTime(value: string): ValidationTime {
    if (value === "current" || value === "genTime") return value;
    const [, day] =
        /^(\d{4}-\d\d-\d\d)(?:T\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:\d\d))?$/.exec(value) ?? [];
    // JavaScript would read February 31 as March 3.
    const isDay = day !== undefined && isSameDay(new Date(`${day}T00:00:00Z`), day);
    const time = new Date(value);
    if (!isDay || Number.isNaN(time.getTime())) {
        throw new InvalidArgumentError(
            'It must be "genTime" (the time of each timestamp), "current", ' +
                "or a time like 2027-01-31 or 2027-01-31T12:00:00Z."
        );
    }
    return time;
}

function isSameDay(date: Date, day: string): boolean {
    return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(day);
}

const isAddress = (value: string): boolean => /^https?:\/\//i.test(value);

function knownTsa(name: string): string | undefined {
    const key = name.toUpperCase();
    return Object.hasOwn(KNOWN_TSA_URLS, key) ? KNOWN_TSA_URLS[key as KnownTSAName] : undefined;
}

/** The address of the TSA that the first argument names. */
export function tsaAddress(tsa: string, file: string): string {
    if (isAddress(tsa)) return tsa;
    const known = knownTsa(tsa);
    if (known !== undefined) return known;
    if (isAddress(file) || knownTsa(file) !== undefined) {
        throw usageError("The TSA comes first, then the PDF");
    }
    // An incomplete address could contain a password, so only a plain word is repeated.
    const subject = /^[\w.-]{1,60}$/.test(tsa) ? `"${tsa}"` : "The first argument";
    throw usageError(
        `${subject} is neither the address of a TSA (https://...) nor one of these names: ` +
            Object.keys(KNOWN_TSA_URLS).join(", ")
    );
}

/**
 * Reads a secret from the environment or a file. Other programs can see the
 * arguments of a command, and shells keep them in their history. For the same
 * reason no error repeats what was given.
 */
function readSecret(option: string, source: string): string {
    const [, kind, name] = /^(env|file):(.+)$/s.exec(source) ?? [];
    if (kind === undefined || name === undefined) {
        throw usageError(
            `${option} takes env:NAME or file:PATH, because other programs can see the ` +
                "arguments of a command"
        );
    }
    if (kind === "file") return readFileSync(name, "utf8").replace(/^\uFEFF/, "");

    const value = process.env[name];
    if (value === undefined) throw usageError(`${option}: the variable ${name} is not set`);
    return value;
}

export function readPassword(source: string | undefined): string | undefined {
    if (source === undefined) return undefined;
    // Editors end a file with a line break.
    return readSecret("--password", source).replace(/\r?\n$/, "");
}

/** Reads lines like "Authorization: Bearer ...". */
export function readHeaders(source: string | undefined): Record<string, string> | undefined {
    if (source === undefined) return undefined;
    const headers: [string, string][] = [];
    const lines = readSecret("--tsa-headers", source).split(/\r?\n/);
    for (const [index, line] of lines.entries()) {
        if (line.trim() === "") continue;
        const [, name, value] =
            /^([!#$%&'*+.^_`|~\w-]{1,256}):([\t\x20-\x7e\x80-\xff]*)$/.exec(line) ?? [];
        if (name === undefined || value === undefined) {
            throw usageError(
                `--tsa-headers: line ${String(index + 1)} is not a header like "Name: value"`
            );
        }
        headers.push([name, value.trim()]);
    }
    return Object.fromEntries(headers);
}
