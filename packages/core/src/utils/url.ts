import { TimestampError, TimestampErrorCode, type TSAConfig } from "../types.js";

/**
 * Matches an http(s) scheme inside free text, case-insensitively: native
 * fetch echoes the configured URL verbatim, including an uppercase scheme.
 * The URL span itself is scanned by hand (never by an unbounded character
 * class), so there is no match-length cliff for a secret to hide behind.
 */
const SCHEME_PATTERN = /https?:\/\//gi;
/** First character that cannot continue a URL span. */
const URL_END_PATTERN = /[\s"'`]/g;

/**
 * Options for {@link validateUrl}.
 */
export interface ValidateUrlOptions {
    /**
     * Allow URLs that target loopback / private / link-local addresses.
     * Default: false. Set true only in development or with great care --
     * disabling this check re-enables SSRF in any deployment that processes
     * untrusted PDFs or certificates (REVIEW-2026-02-09 H4).
     */
    allowPrivateUrls?: boolean;
}

const MAX_HOSTNAME_LENGTH = 253;

/**
 * Render a URL for error messages and diagnostics: origin plus path only.
 * Credentials, query, and fragment are removed so secrets embedded in a
 * configured URL never leak into thrown messages or logs. Returns a fixed
 * placeholder for unparseable input rather than echoing raw text.
 */
export function formatDiagnosticUrl(urlString: string): string {
    try {
        const parsed = new URL(urlString);
        parsed.username = "";
        parsed.password = "";
        parsed.search = "";
        parsed.hash = "";
        return parsed.toString();
    } catch {
        return "[unparseable URL]";
    }
}

/**
 * Strip credentials, query, and fragment from every http(s) URL embedded
 * in free text, using the same stripping as {@link formatDiagnosticUrl}.
 * Native fetch failures echo the request URL into the error message, so
 * transport-attached causes are passed through here before being attached.
 */
export function sanitizeTransportMessage(message: string): string {
    let result = "";
    let cursor = 0;
    SCHEME_PATTERN.lastIndex = 0;
    for (;;) {
        const found = SCHEME_PATTERN.exec(message);
        if (found === null) break;
        const start = found.index;
        URL_END_PATTERN.lastIndex = start + found[0].length;
        const stop = URL_END_PATTERN.exec(message);
        let end = stop?.index ?? message.length;
        const quote = message[end];
        const head = message.slice(start, end);
        // A quote after a query/fragment span continues the value; drop
        // the quoted span plus any &tail. No closing quote drops the rest
        // of the message (fail closed); plain quoted URLs keep quotes.
        if ((quote === '"' || quote === "'" || quote === "`") && /[?#=]/.test(head)) {
            const closing = message.indexOf(quote, end + 1);
            end = closing < 0 ? message.length : closing + 1;
            // The tail may hold further quoted values (&token="a b"); skip
            // each quoted span so an inner space cannot end the redaction.
            // An unterminated tail quote consumes the rest (fail closed).
            while (end < message.length && !/\s/.test(message.charAt(end))) {
                const tail = message.charAt(end);
                if (tail === '"' || tail === "'" || tail === "`") {
                    const tailClosing = message.indexOf(tail, end + 1);
                    end = tailClosing < 0 ? message.length : tailClosing + 1;
                } else {
                    end++;
                }
            }
        }
        result += message.slice(cursor, start) + formatDiagnosticUrl(head);
        cursor = end;
        SCHEME_PATTERN.lastIndex = end;
    }
    return result + message.slice(cursor);
}

function sanitizeCauseInner(cause: unknown, seen: Map<object, unknown>): unknown {
    if (typeof cause === "string") {
        return sanitizeTransportMessage(cause);
    }
    if (!(cause instanceof Error)) {
        return cause;
    }
    const memoized = seen.get(cause);
    if (memoized !== undefined) {
        return memoized;
    }
    const nestedCause = cause.cause;
    const message = sanitizeTransportMessage(cause.message);
    const clean = new Error(message);
    clean.name = cause.name;
    // Reserve the copy before recursing so cyclic causes terminate; when
    // nothing changed, the reservation is overwritten with the original.
    seen.set(cause, clean);
    const cleanNested =
        nestedCause === undefined ? undefined : sanitizeCauseInner(nestedCause, seen);
    const stack =
        typeof cause.stack === "string" ? sanitizeTransportMessage(cause.stack) : undefined;
    if (message === cause.message && cleanNested === nestedCause && stack === cause.stack) {
        // No secrets: preserve the original by identity so subclass and
        // identity checks downstream keep working.
        seen.set(cause, cause);
        return cause;
    }
    if (stack !== undefined) {
        clean.stack = stack;
    }
    if (cleanNested !== undefined) {
        clean.cause = cleanNested;
    }
    return clean;
}

/**
 * Sanitize a transport-attached cause (fetch/stream rejection) so attached
 * messages and stacks cannot leak URL credentials, query, or fragment.
 * Non-Error causes pass through; causes without embedded secrets keep
 * their identity; cyclic causes resolve to their sanitized copies.
 * Validator-supplied causes are explicitly out of scope and are never
 * passed through here.
 */
export function sanitizeTransportCause(cause: unknown): unknown {
    return sanitizeCauseInner(cause, new Map());
}

// Hostnames that route to the local machine no matter the deployment.
const RESTRICTED_LITERAL_HOSTNAMES = new Set([
    "localhost",
    "ip6-localhost",
    "ip6-loopback",
]);

/**
 * True for hostnames that always route to the local machine: the restricted
 * literals plus `*.localhost` (RFC 6761 reserves the whole suffix for
 * loopback, so `foo.localhost` is as local as bare `localhost`).
 * Callers pass the lowercased `URL.hostname`.
 */
function isRestrictedHostname(hostname: string): boolean {
    return (
        RESTRICTED_LITERAL_HOSTNAMES.has(hostname) ||
        hostname === "localhost" ||
        hostname.endsWith(".localhost")
    );
}

function stripBrackets(hostname: string): string {
    if (hostname.startsWith("[") && hostname.endsWith("]")) {
        return hostname.slice(1, -1);
    }
    return hostname;
}

/**
 * Parse a 4-octet IPv4 dotted-quad. Returns null for anything else --
 * shortform (e.g. "127.1"), hex, octal, and IPv6 are intentionally not
 * accepted here; if a caller wants those they should pre-normalize. We
 * accept only the canonical dotted-quad because (a) that is what `new URL`
 * exposes via .hostname, and (b) anything else is suspicious and should
 * be rejected by the surrounding parse.
 */
function parseIPv4(hostname: string): number[] | null {
    const parts = hostname.split(".");
    if (parts.length !== 4) return null;
    const octets: number[] = [];
    for (const p of parts) {
        if (!/^\d{1,3}$/.test(p)) return null;
        const n = parseInt(p, 10);
        if (n < 0 || n > 255) return null;
        octets.push(n);
    }
    return octets;
}

function isPrivateIPv4(octets: number[]): boolean {
    const [a = 0, b = 0] = octets;
    // 10.0.0.0/8
    if (a === 10) return true;
    // 172.16.0.0/12
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.168.0.0/16
    if (a === 192 && b === 168) return true;
    // 100.64.0.0/10 (CGN per RFC 6598)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 127.0.0.0/8 (all loopback, not just .0.1)
    if (a === 127) return true;
    // 169.254.0.0/16 (link-local incl. cloud metadata 169.254.169.254)
    if (a === 169 && b === 254) return true;
    // 0.0.0.0/8
    if (a === 0) return true;
    return false;
}

function isLikelyIPv6(hostname: string): boolean {
    // hostname() from new URL() returns IPv6 with brackets stripped by some
    // runtimes, with brackets by others. Strip then look for any ':'.
    return stripBrackets(hostname).includes(":");
}

function isPrivateIPv6(stripped: string): boolean {
    const lower = stripped.toLowerCase();
    // ::1 -- loopback
    if (lower === "::1") return true;
    // :: -- unspecified
    if (lower === "::") return true;
    // IPv4-mapped IPv6 (::ffff:0:0/96): canonical dotted form ::ffff:127.0.0.1
    // OR hex form ::ffff:7f00:1 (what Node's URL parser produces).
    if (lower.startsWith("::ffff:")) {
        const rest = lower.slice(7);
        const v4Dotted = parseIPv4(rest);
        if (v4Dotted && isPrivateIPv4(v4Dotted)) return true;
        // Hex form: two groups of up to 4 hex digits joined by ':'
        const hexGroups = rest.split(":");
        if (hexGroups.length === 2) {
            const hi = parseInt(hexGroups[0] ?? "", 16);
            const lo = parseInt(hexGroups[1] ?? "", 16);
            if (Number.isFinite(hi) && Number.isFinite(lo)) {
                const v4 = [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
                if (isPrivateIPv4(v4)) return true;
            }
        }
    }
    // fc00::/7 -- Unique local
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
    // fe80::/10 -- Link-local
    if (lower.startsWith("fe8") || lower.startsWith("fe9") ||
        lower.startsWith("fea") || lower.startsWith("feb")) return true;
    return false;
}

/** Says why an address must not be requested; undefined if nothing speaks against it. */
function findUrlProblem(urlString: string, options: ValidateUrlOptions): string | undefined {
    let url: URL;
    try {
        url = new URL(urlString);
    } catch {
        // Native URL errors retain the complete input (for example in
        // Node's cause.input), so neither the input nor that cause is safe
        // to expose when parsing failed and secrets cannot be stripped.
        return "Invalid URL: [unparseable URL]";
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") {
        return `Invalid URL protocol: ${url.protocol}. Only http: and https: are allowed.`;
    }
    if (url.username !== "" || url.password !== "") {
        return "URL contains a user name or password, which fetch refuses. Send them as a header.";
    }

    const rawHost = url.hostname.toLowerCase();
    if (!rawHost) return "Invalid URL: missing hostname";
    if (rawHost.length > MAX_HOSTNAME_LENGTH) {
        return `Hostname too long (${rawHost.length.toString()} > ${MAX_HOSTNAME_LENGTH.toString()})`;
    }
    if (options.allowPrivateUrls) return undefined;

    // `localhost.` resolves to localhost.
    if (isRestrictedHostname(rawHost.replace(/\.$/, ""))) {
        return `URL targets a restricted hostname: ${rawHost}`;
    }
    const ipv4 = parseIPv4(rawHost);
    if (ipv4 && isPrivateIPv4(ipv4)) {
        return `URL targets a private or reserved IPv4 address: ${rawHost}`;
    }
    if (isLikelyIPv6(rawHost) && isPrivateIPv6(stripBrackets(rawHost))) {
        return `URL targets a private or reserved IPv6 address: ${rawHost}`;
    }
    return undefined;
}

/**
 * Validate a URL is safe to fetch from the timestamping pipeline. Throws
 * TimestampError(NETWORK_ERROR) on:
 *   - non-http(s) protocols
 *   - a user name or password, which fetch refuses
 *   - empty or excessively long hostname
 *   - hostnames that point at the local machine
 *   - IP literals in private / loopback / link-local / IPv4-mapped IPv6 ranges
 *
 * This is a defence-in-depth check against the SSRF surface from
 * certificate-supplied AIA / OCSP / CRL URLs (REVIEW-2026-02-09 H4). It is
 * NOT a substitute for network egress controls -- a determined attacker
 * with DNS control can still cause a public name to resolve to a private
 * IP at fetch time (DNS rebinding). For that, use opt-in network policies.
 */
export function validateUrl(urlString: string, options: ValidateUrlOptions = {}): void {
    const problem = findUrlProblem(urlString, options);
    if (problem !== undefined) throw new TimestampError(TimestampErrorCode.NETWORK_ERROR, problem);
}

/** Refuses a TSA address that cannot work. It comes from the caller, so it is no network error. */
export function assertTsaUrl({ url, allowPrivateUrls }: TSAConfig): void {
    const problem = findUrlProblem(url, { allowPrivateUrls });
    if (problem === undefined) return;
    const isPrivate = !allowPrivateUrls && !findUrlProblem(url, { allowPrivateUrls: true });
    throw new TimestampError(
        TimestampErrorCode.INVALID_ARGUMENT,
        `Invalid TSA address. ${problem}` +
            (isPrivate ? ". For a TSA in your own network, set allowPrivateUrls" : "")
    );
}

/**
 * Leaves out addresses that cannot be fetched, such as the `ldap://` address
 * that Microsoft CAs list before the `http://` one. Without any web address the
 * list stays as it is, so that an error can name them.
 */
export function preferWebUrls(urls: string[]): string[] {
    const webUrls = urls.filter((url) => /^https?:\/\//i.test(url));
    return webUrls.length > 0 ? webUrls : urls;
}
