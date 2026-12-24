import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { TimestampError, TimestampErrorCode } from "pdf-rfc3161";

export const messageOf = (error: unknown): string =>
    error instanceof Error ? error.message : String(error);

/** Whether a PDF needs a password, or another one. */
export const needsPassword = (error: unknown): boolean =>
    error instanceof TimestampError && error.code === TimestampErrorCode.PASSWORD_ERROR;

/**
 * The certificate that signed a token. The signature names it; the order of the
 * certificates says nothing.
 */
export function findSigner(
    token: Uint8Array,
    certificates: pkijs.Certificate[]
): pkijs.Certificate | undefined {
    const content = new pkijs.ContentInfo({ schema: asn1js.fromBER(token).result });
    const { signerInfos } = new pkijs.SignedData({ schema: content.content });
    const id: unknown = signerInfos[0]?.sid;
    if (!(id instanceof pkijs.IssuerAndSerialNumber)) return undefined;
    return certificates.find(
        ({ issuer, serialNumber }) =>
            issuer.isEqual(id.issuer) && serialNumber.isEqual(id.serialNumber)
    );
}

/** The common name (OID 2.5.4.3) of a certificate's owner or issuer. */
export function commonName(name: pkijs.RelativeDistinguishedNames): string {
    const entry = name.typesAndValues.find(({ type }) => type === "2.5.4.3");
    return entry === undefined ? "Unknown" : String(entry.value.valueBlock.value);
}

/**
 * Text for the error box. Only network errors get the CORS advice.
 */
export function describeTimestampError(error: unknown): string {
    const message = messageOf(error);
    if (error instanceof TimestampError && error.code === TimestampErrorCode.NETWORK_ERROR) {
        return `Network Error: ${message}. Most public TSAs block browser requests (CORS). Try 'Manual Mode'.`;
    }
    return message;
}

/**
 * Triggers a browser download of a Blob object.
 */
export function downloadBlob(blob: Blob, name: string) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
}

/**
 * Converts a Base64 string to a Uint8Array.
 */
export function base64ToUint8Array(base64: string) {
    const binary = window.atob(base64.trim());
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

/**
 * Quote one literal argument for a POSIX shell. In particular, certificate
 * URLs are untrusted data, not shell syntax.
 */
function quoteShellArgument(value: string): string {
    return "'" + value.replace(/'/g, "'\"'\"'") + "'";
}

/**
 * Generate a curl command for a POSIX shell (sh/bash/zsh), never PowerShell.
 * Invalid/non-HTTP URLs produce an explanatory comment, not a command.
 */
export function generateCurlCommand(
    url: string,
    outputFilename: string,
    requestFilename?: string,
    contentType: string = "application/timestamp-query"
): string {
    try {
        const parsed = new URL(url);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return "# Invalid URL: only HTTP(S) URLs are supported.";
        }
    } catch {
        return "# Invalid URL: only HTTP(S) URLs are supported.";
    }
    const args = ["curl", "--globoff"];
    if (requestFilename !== undefined) {
        args.push("-H", quoteShellArgument(`Content-Type: ${contentType}`));
        args.push("--data-binary", quoteShellArgument(`@${requestFilename}`));
    }
    args.push("--output", quoteShellArgument(outputFilename), "--", quoteShellArgument(url));
    return args.join(" ");
}

/**
 * Generates a JavaScript fetch script for TSA/OCSP/CRL requests to be run in the browser console.
 */
export function generateFetchConsoleScript(url: string, bodyBytes?: Uint8Array, label: string = "Response", contentType: string = "application/timestamp-query") {
    const method = bodyBytes ? "POST" : "GET";
    const headers = contentType ? `headers: { "Content-Type": ${JSON.stringify(contentType)} }, ` : "";
    const bodyText = bodyBytes ? `body: new Uint8Array([${Array.from(bodyBytes).join(',')}]) ` : "";

    return `fetch(${JSON.stringify(url)}, {
    method: "${method}",
    ${headers}${bodyText}
}).then(r => r.arrayBuffer()).then(b => {
    let text = "";
    for (const byte of new Uint8Array(b)) text += String.fromCharCode(byte);
    const b64 = btoa(text);
    console.log(${JSON.stringify(`${label} Base64:`)});
    console.log(b64);
    try { 
        navigator.clipboard.writeText(b64); 
        console.log("Copied to clipboard!"); 
    } catch(e) {
        console.log("Copy manually above");
    }
})`;
}

/**
 * Minimal version for one-liner copy
 */
export function generateFetchConsoleScriptOneLiner(url: string, bodyBytes?: Uint8Array, contentType: string = "application/timestamp-query") {
    const method = bodyBytes ? "POST" : "GET";
    const headers = contentType ? `headers: { "Content-Type": ${JSON.stringify(contentType)} }, ` : "";
    const bodyText = bodyBytes ? `body: new Uint8Array([${Array.from(bodyBytes).join(',')}]) ` : "";

    return `fetch(${JSON.stringify(url)}, { method: "${method}", ${headers}${bodyText} }).then(r => r.arrayBuffer()).then(b => { let text = ""; for (const byte of new Uint8Array(b)) text += String.fromCharCode(byte); const b64 = btoa(text); console.log(b64); try { navigator.clipboard.writeText(b64); } catch(e){console.log("Copy manually");} })`;
}

