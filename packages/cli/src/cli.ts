import { Command, InvalidArgumentError, Option } from "commander";
import { realpathSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import {
    timestampPdf,
    archiveTimestamp,
    inspectPdfTimestamps,
    validateTimestampTokenRFC8933Compliance,
    KNOWN_TSA_URLS,
    TimestampError,
    TimestampErrorCode,
    SimpleTrustStore,
    type HashAlgorithm,
    type TrustStore,
    setLogger,
} from "pdf-rfc3161";
import { formatDiagnosticUrl } from "pdf-rfc3161/internals";
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { writeOutput } from "./write-output.js";

// VERSION is injected by tsup at build time (via define: { VERSION: ... })
// For dev/tsx execution, we handle it via globalThis check.

interface CliOptions {
    output?: string;
    algorithm: HashAlgorithm;
    ltv: boolean;
    reason?: string;
    location?: string;
    contactInfo?: string;
    name: string;
    timeout: number;
    retry: number;
    verbose: boolean;
    optimize: boolean;
    omitM: boolean;
    allowPrivateUrls: boolean;
}

const program = new Command();

/** parseInt() would read "10abc" as 10. */
function wholeNumber(minimum: number): (value: string) => number {
    return (value) => {
        if (!/^\d{1,9}$/.test(value) || Number(value) < minimum) {
            throw new InvalidArgumentError(
                `It must be a whole number of at least ${minimum.toString()}.`
            );
        }
        return Number(value);
    };
}

/** The library takes a plain Uint8Array; Buffer methods behave differently. */
function withoutCopy({ buffer, byteOffset, length }: Buffer<ArrayBuffer>): Uint8Array {
    return new Uint8Array(buffer, byteOffset, length);
}

/**
 * Shows control and text-direction characters as escapes. Text from a PDF, a
 * certificate or a server could otherwise change the terminal or add a line
 * that looks like a verdict.
 */
function visible(text: unknown): string {
    return String(text).replace(
        /[\p{Cc}\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu,
        (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`
    );
}

/** Sends the library's log to stderr; debug and info only with --verbose. */
function useCliLogger(verbose: boolean): void {
    const format = (message: string, args: unknown[]): string =>
        [message, ...args.map((arg) => (arg instanceof Error ? arg.message : arg))]
            .map(visible)
            .join(" ");
    setLogger({
        debug: (message, ...args) => {
            if (verbose) console.debug(`[DEBUG] ${format(message, args)}`);
        },
        info: (message, ...args) => {
            if (verbose) console.info(`[INFO] ${format(message, args)}`);
        },
        warn: (message, ...args) => {
            console.warn(`[WARN] ${format(message, args)}`);
        },
        error: (message, ...args) => {
            console.error(`[ERROR] ${format(message, args)}`);
        },
    });
}

// Injected by tsup at build time
declare const VERSION: string;

// Safe check for VERSION injection (handles both build and dev/tsx scenarios)

let cliVersion = "dev";
try {
    if (typeof VERSION !== "undefined") {
        cliVersion = VERSION;
    }
} catch {
    // Ignore ReferenceError in dev mode
}

program
    .name("pdf-rfc3161")
    .description("CLI tool for adding RFC 3161 timestamps to PDFs")
    .version(cliVersion);

program
    .command("timestamp")
    .description("Add an RFC 3161 timestamp to a PDF document")
    .argument("<tsa_url>", "TSA server URL (e.g., https://freetsa.org/tsr)")
    .argument("<file>", "Input PDF file")
    .argument("[bucket_output]", "Output file path (optional)")
    .addOption(new Option("-o, --output <file>", "Output file (legacy option)").hideHelp())
    .addOption(
        new Option("-a, --algorithm <alg>", "Hash algorithm")
            .choices(["SHA-256", "SHA-384", "SHA-512"])
            .default("SHA-256")
    )
    // Library defaults enableLTV to true since 0.2.0. Use commander's --no-
    // syntax so the destructured `options.ltv` field defaults to true and
    // --no-ltv flips it to false. Passing the field verbatim keeps the CLI
    // aligned with the library default. See audit C3.
    .option(
        "--no-ltv",
        "Disable automatic DSS candidate material collection. LTV is on by default since 0.2.0 -- pass --no-ltv to opt out for a basic signature."
    )
    .option("--reason <text>", "Reason for the timestamp")
    .option("--location <text>", "Location where the timestamp occurs")
    .option("--contact-info <text>", "Contact info for the signer")
    .option("--name <text>", "Name of the signature field", "Timestamp")
    .option("--timeout <ms>", "Request timeout in milliseconds", wholeNumber(1), 30000)
    .option("--retry <n>", "Number of retry attempts", wholeNumber(0), 3)
    .option(
        "--allow-private-urls",
        "Allow loopback/private TSA URLs (on-premise TSAs; off by default)",
        false
    )
    .option("-v, --verbose", "Verbose output", false)
    .option("--optimize", "Optimize signature size (2-pass)", false)
    .option("--omit-m", "Compatibility syntax: /M is already omitted by default", false)
    // Retained so existing scripts continue to parse the flag. The core gate
    // always rejects TSA statuses 4 and 5 before embedding.
    .option(
        "--reject-on-revocation-warning",
        "Deprecated no-op: TSA statuses 4/5 are always fatal",
        false
    )
    .option("--ignore-encryption", "Process encrypted PDFs (off by default)", false)
    .action(
        async (
            tsaUrl: string,
            inputFile: string,
            bucketOutput: string | undefined,
            options: CliOptions & { ignoreEncryption: boolean }
        ) => {
            useCliLogger(options.verbose);
            try {
                // Handle output file logic: explicit argument > -o flag > auto-generated
                const outputFile =
                    bucketOutput ?? options.output ?? generateOutputFilename(inputFile);
                assertOutputNotInput(inputFile, outputFile);

                if (options.verbose) {
                    console.log(`Input:     ${inputFile}`);
                    console.log(`Output:    ${outputFile}`);
                    console.log(`TSA:       ${formatDiagnosticUrl(tsaUrl)}`);
                    console.log(`Algorithm: ${options.algorithm}`);
                    console.log(`LTV:       ${options.ltv ? "enabled" : "disabled"}`);
                    if (options.reason) console.log(`Reason:    ${options.reason}`);
                    if (options.location) console.log(`Location:  ${options.location}`);
                    if (options.contactInfo) console.log(`Contact:   ${options.contactInfo}`);
                    console.log();
                }

                // Read input PDF
                const pdfBytes = await readFile(inputFile);
                const pdfData = withoutCopy(pdfBytes);

                if (options.verbose) {
                    console.log(`Read ${String(pdfBytes.length)} bytes from ${inputFile}`);
                    console.log("Requesting timestamp from TSA...");
                }

                // Timestamp the PDF
                const timestampOptions = {
                    pdf: pdfData,
                    tsa: {
                        url: tsaUrl,
                        hashAlgorithm: options.algorithm,
                        timeout: options.timeout,
                        retry: options.retry,
                        allowPrivateUrls: options.allowPrivateUrls,
                    },
                    reason: options.reason,
                    location: options.location,
                    contactInfo: options.contactInfo,
                    signatureFieldName: options.name,
                    optimizePlaceholder: options.optimize,
                    // The core preserves a caller's explicit legacy
                    // `omitModificationTime: false`, but the CLI has no
                    // documented emit-/M mode. Leave the property absent by
                    // default; the RFC 3161 token carries the signed genTime.
                    ...(options.omitM ? { omitModificationTime: true } : {}),
                    enableLTV: options.ltv,
                    // --reject-on-revocation-warning remains parser-compatible only.
                    // Every non-granted TSA status is fatal in the core validator.
                    ignoreEncryption: options.ignoreEncryption,
                };

                const result = await timestampPdf(timestampOptions);

                // Re-verify just before writing: the TSA round-trip above
                // leaves a long check-to-write window otherwise.
                assertOutputNotInput(inputFile, outputFile);

                // Write output
                await writeOutput(outputFile, result.pdf);

                console.log(`SUCCESS: Timestamp added successfully!`);
                console.log(`  Output:      ${outputFile}`);
                console.log(`  Time:        ${result.timestamp.genTime.toISOString()}`);
                console.log(`  Policy:      ${result.timestamp.policy}`);

                if (options.verbose) {
                    console.log(`  Serial:      ${result.timestamp.serialNumber}`);
                    console.log(`  Algorithm:   ${result.timestamp.hashAlgorithm}`);
                    console.log(`  Digest:      ${result.timestamp.messageDigest.slice(0, 32)}...`);
                    console.log(
                        `  Certificate: ${
                            result.timestamp.hasCertificate ? "included" : "not included"
                        }`
                    );
                    console.log(`  Input size:  ${pdfBytes.length.toLocaleString()} bytes`);
                    console.log(`  Output size: ${result.pdf.length.toLocaleString()} bytes`);
                    const delta = result.pdf.length - pdfBytes.length;
                    const deltaPercent = ((delta / pdfBytes.length) * 100).toFixed(1);
                    console.log(
                        `  Size delta:  +${delta.toLocaleString()} bytes (+${deltaPercent}%)`
                    );
                }

                if (result.ltvData) {
                    const certCount = result.ltvData.certificates.length;
                    const crlCount = result.ltvData.crls.length;
                    const ocspCount = result.ltvData.ocspResponses.length;
                    console.log(
                        `  LTV Data:    ${String(certCount)} Certs, ${String(crlCount)} CRLs, ${String(ocspCount)} OCSPs embedded`
                    );
                }
                for (const message of result.ltvErrors ?? []) {
                    console.warn(`WARNING: ${visible(message)}`);
                }
            } catch (error: unknown) {
                handleError(error, options.verbose);
            }
        }
    );

program
    .command("archive")
    .description("RFC 3161 document-timestamp renewal with global DSS candidate material")
    .argument("<tsa_url>", "TSA server URL (e.g., https://freetsa.org/tsr)")
    .argument("<file>", "Input PDF file")
    .argument("[bucket_output]", "Output file path (optional)")
    .addOption(new Option("-o, --output <file>", "Output file").hideHelp())
    .addOption(
        new Option("-a, --algorithm <alg>", "Hash algorithm")
            .choices(["SHA-256", "SHA-384", "SHA-512"])
            .default("SHA-256")
    )
    // Commander's --no-* syntax stores the negated flag under the un-negated
    // name (`update`), defaulting to true. The previous code read
    // `cmdOptions.noUpdate` which is always undefined, so the flag was a
    // no-op.
    .option(
        "--no-update",
        "Skip embedded OCSP/CRL candidates from verified document timestamps (their certificates remain; fresh candidates may still be fetched)"
    )
    .option("--name <text>", "Name of the signature field", "ArchiveTimestamp")
    .option("--timeout <ms>", "Request timeout in milliseconds", wholeNumber(1), 30000)
    .option("--retry <n>", "Number of retry attempts", wholeNumber(0), 3)
    .option(
        "--allow-private-urls",
        "Allow loopback/private TSA URLs (on-premise TSAs; off by default)",
        false
    )
    .option("-v, --verbose", "Verbose output", false)
    .action(
        async (
            tsaUrl: string,
            inputFile: string,
            bucketOutput: string | undefined,
            cmdOptions: CliOptions & { update: boolean }
        ) => {
            useCliLogger(cmdOptions.verbose);
            try {
                const outputFile =
                    bucketOutput ?? cmdOptions.output ?? generateOutputFilename(inputFile);
                assertOutputNotInput(inputFile, outputFile);

                if (cmdOptions.verbose) {
                    console.log(`RFC 3161 document-timestamp renewal`);
                    console.log(`Input:     ${inputFile}`);
                    console.log(`Output:    ${outputFile}`);
                    console.log(`TSA:       ${formatDiagnosticUrl(tsaUrl)}`);
                    console.log(
                        `Update:    ${cmdOptions.update ? "Collect candidate revocation material" : "Skip embedded OCSP/CRL candidates; timestamp certificates remain and fresh candidates may still be fetched"}`
                    );
                    console.log();
                }

                const pdfBytes = await readFile(inputFile);
                const pdfData = withoutCopy(pdfBytes);

                if (cmdOptions.verbose) {
                    console.log("Processing document...");
                }

                const result = await archiveTimestamp({
                    pdf: pdfData,
                    tsa: {
                        url: tsaUrl,
                        hashAlgorithm: cmdOptions.algorithm,
                        timeout: cmdOptions.timeout,
                        retry: cmdOptions.retry,
                        allowPrivateUrls: cmdOptions.allowPrivateUrls,
                    },
                    signatureFieldName: cmdOptions.name,
                    includeExistingRevocationData: cmdOptions.update,
                });

                // Re-verify just before writing: the archive round-trip above
                // leaves a long check-to-write window otherwise.
                assertOutputNotInput(inputFile, outputFile);

                await writeOutput(outputFile, result.pdf);

                console.log(`SUCCESS: RFC 3161 document timestamp renewed!`);
                console.log(`  Output:      ${outputFile}`);
                console.log(`  Time:        ${result.timestamp.genTime.toISOString()}`);

                if (result.ltvData) {
                    const certCount = result.ltvData.certificates.length;
                    const crlCount = result.ltvData.crls.length;
                    const ocspCount = result.ltvData.ocspResponses.length;
                    console.log(
                        `  LTV Data:    ${String(certCount)} Certs, ${String(crlCount)} CRLs, ${String(ocspCount)} OCSPs embedded`
                    );
                }
            } catch (err: unknown) {
                handleError(err, cmdOptions.verbose);
            }
        }
    );

program
    .command("verify")
    .description("Verify RFC 3161 timestamps in a PDF document")
    .argument("<file>", "PDF file to verify")
    .option("-v, --verbose", "Show detailed timestamp information", false)
    .option("--rfc8933", "Validate RFC 8933 CMS Algorithm Identifier Protection compliance", false)
    // The library defaults `requireTimestampingEKU` and
    // `requireCertValidAtGenTime` to `true` since 0.2.0. Use commander's
    // --no- syntax: each option's destructured field defaults to `true`;
    // --no-* flips to `false`. Passing the field verbatim keeps the CLI
    // aligned with the library default. See audit C2.
    .option(
        "--no-require-eku",
        "Skip the id-kp-timeStamping EKU check on the TSA cert (default: enforce since 0.2.0)"
    )
    .option(
        "--no-require-validity",
        "Skip the cert-valid-at-genTime check on the TSA cert (default: enforce since 0.2.0)"
    )
    // strictESSValidation library default is `false` (not flipped in 0.2.0).
    // Keep this flag as a positive opt-in so the CLI matches the library
    // default. Audit F6 reverted the earlier over-correction to --no-strict-ess.
    .option("--strict-ess", "Enforce strict PAdES ESS-cert-id matching (off by default)", false)
    .option("--trust-store <path>", "Path to PEM file with trusted CA certificates")
    .option("--ignore-encryption", "Process encrypted PDFs (off by default)", false)
    .action(
        async (
            inputFile: string,
            options: Pick<CliOptions, "verbose"> & {
                rfc8933: boolean;
                requireEku: boolean;
                requireValidity: boolean;
                strictEss: boolean;
                trustStore?: string;
                ignoreEncryption: boolean;
            }
        ) => {
            useCliLogger(options.verbose);
            try {
                if (options.verbose) {
                    console.log(`Verifying: ${inputFile}\n`);
                }

                let trustStore: TrustStore | undefined;
                if (options.trustStore) {
                    trustStore = await loadTrustStoreFromPem(options.trustStore);
                    if (options.verbose) {
                        console.log(`Trust store loaded from ${options.trustStore}`);
                    }
                }

                // Read input PDF
                const pdfBytes = await readFile(inputFile);
                const pdfData = withoutCopy(pdfBytes);

                // One pass finds and verifies all timestamps and counts the LTV data.
                const {
                    timestamps,
                    unreadable,
                    dss: dssInfo,
                } = await inspectPdfTimestamps(pdfData, {
                    trustStore,
                    requireTimestampingEKU: options.requireEku,
                    requireCertValidAtGenTime: options.requireValidity,
                    strictESSValidation: options.strictEss,
                    ignoreEncryption: options.ignoreEncryption,
                });

                if (dssInfo && (dssInfo.certs > 0 || dssInfo.crls > 0 || dssInfo.ocsps > 0)) {
                    console.log(`Document Security Store (LTV):`);
                    console.log(`  Certificates:   ${String(dssInfo.certs)}`);
                    console.log(`  CRLs:           ${String(dssInfo.crls)}`);
                    console.log(`  OCSP Responses: ${String(dssInfo.ocsps)}`);
                    console.log();
                }

                if (unreadable.length > 0) {
                    const names = unreadable
                        .map(({ fieldName, reason }) => visible(`'${fieldName}' (${reason})`))
                        .join(", ");
                    console.log(
                        `WARN: ${unreadable.length.toString()} timestamp(s) could not be read: ${names}`
                    );
                }

                if (timestamps.length === 0) {
                    if (unreadable.length === 0) {
                        console.log("No RFC 3161 timestamps found in this PDF.");
                    }
                    process.exit(1);
                }

                console.log(`Found ${timestamps.length.toString()} timestamp(s):\n`);

                for (let i = 0; i < timestamps.length; i++) {
                    const verified = timestamps[i];
                    if (!verified) continue;
                    const ts = verified;

                    console.log(`Timestamp ${(i + 1).toString()}:`);
                    console.log(`  Field:         ${visible(ts.fieldName)}`);
                    console.log(`  Time:          ${ts.info.genTime.toISOString()}`);
                    console.log(`  Policy:        ${ts.info.policy}`);

                    if (ts.reason) console.log(`  Reason:        ${visible(ts.reason)}`);
                    if (ts.location) console.log(`  Location:      ${visible(ts.location)}`);
                    if (ts.contactInfo) console.log(`  Contact:       ${visible(ts.contactInfo)}`);
                    if (ts.m) console.log(`  Signed At:     ${ts.m.toISOString()}`);

                    if (verified.verified) {
                        if (trustStore) {
                            console.log(
                                "  Status:        [OK] Cryptographically consistent and trusted under supplied policy"
                            );
                        } else {
                            console.log(
                                "  Status:        [OK] Cryptographically consistent; TSA trust NOT EVALUATED (no --trust-store supplied)"
                            );
                        }
                    } else {
                        console.log(`  Status:        [FAIL] Verification failed`);
                        if (verified.verificationError !== undefined) {
                            console.log(`  Error:         ${visible(verified.verificationError)}`);
                        }
                    }

                    // Do not infer a TSA name from certificate order: the
                    // selected signer is determined by the CMS SID.
                    if (verified.certificates && verified.certificates.length > 0) {
                        const count = verified.certificates.length;
                        console.log(`  Certificates:  ${String(count)} embedded`);

                        if (options.verbose) {
                            console.log(`  Chain:         ${String(count)} certificates`);
                            verified.certificates.forEach(
                                (cert: pkijs.Certificate, idx: number) => {
                                    const subject = getCommonName(cert.subject);
                                    const issuer = getCommonName(cert.issuer);
                                    const serial = cert.serialNumber.valueBlock.toString();
                                    console.log(`    [${String(idx)}] Subject: ${visible(subject)}`);
                                    console.log(`        Issuer:  ${visible(issuer)}`);
                                    console.log(`        Serial:  ${serial}`);
                                }
                            );
                        }
                    }

                    // RFC 8933 compliance validation
                    if (options.rfc8933 && verified.verified) {
                        const rfc8933Result = validateTimestampTokenRFC8933Compliance(ts.token);
                        if (rfc8933Result.compliant) {
                            console.log(`  RFC 8933:      [OK] Compliant`);
                        } else {
                            console.log(
                                `  RFC 8933:      [WARN] ${visible(rfc8933Result.issues.join(", "))}`
                            );
                        }

                        if (options.verbose) {
                            console.log(
                                `  Digest consistency: ${rfc8933Result.digestAlgorithmConsistency ? "OK" : "FAIL"}`
                            );
                            console.log(
                                `  Algorithm protection: ${rfc8933Result.hasAlgorithmProtection ? "present" : "missing"}`
                            );
                        }
                    }

                    if (options.verbose) {
                        console.log(`  Serial:        ${ts.info.serialNumber}`);
                        console.log(`  Algorithm:     ${ts.info.hashAlgorithm}`);
                        console.log(`  Digest:        ${ts.info.messageDigest.slice(0, 32)}...`);
                        console.log(
                            `  Certificate:   ${ts.info.hasCertificate ? "included" : "not included"}`
                        );
                        console.log(`  Covers whole:  ${ts.coversWholeDocument ? "yes" : "no"}`);
                    }

                    console.log();
                }

                if (!timestamps.some((ts) => ts.coversWholeDocument)) {
                    console.log(
                        "WARN: This PDF was extended after its newest timestamp, which does not cover that part. " +
                            "It can be LTV data, which versions before 0.4.3 added there, or a change to the document."
                    );
                }

                // Summary
                const verifiedCount = timestamps.filter(
                    (ts: { verified: boolean }) => ts.verified
                ).length;
                const total = timestamps.length + unreadable.length;
                if (verifiedCount === total) {
                    if (trustStore) {
                        console.log(
                            `SUCCESS: All ${String(timestamps.length)} timestamp(s) are cryptographically consistent and trusted under supplied policy.`
                        );
                    } else {
                        console.log(
                            `SUCCESS: All ${String(timestamps.length)} timestamp(s) are cryptographically consistent; TSA trust was NOT EVALUATED (no --trust-store supplied).`
                        );
                        // Exit 2 (not 0): automation must not mistake
                        // untrusted-but-consistent output for trusted output.
                        process.exit(2);
                    }
                } else {
                    console.log(
                        `WARN: ${String(verifiedCount)}/${String(total)} timestamp(s) verified.`
                    );
                    process.exit(1);
                }
            } catch (err) {
                handleError(err, options.verbose);
            }
        }
    );

// Add examples section to help text
program.addHelpText(
    "after",
    `
KNOWN TSA SERVERS:
    ${Object.entries(KNOWN_TSA_URLS)
        .map(([name, url]) => `${name.padEnd(12)} ${url}`)
        .join("\n    ")}
`
);

async function loadTrustStoreFromPem(path: string): Promise<TrustStore> {
    const pem = await readFile(path, "utf-8");
    const certs: pkijs.Certificate[] = [];
    const blocks =
        pem.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g) ?? [];
    for (const block of blocks) {
        const base64 = block
            .replace(/-----BEGIN CERTIFICATE-----/, "")
            .replace(/-----END CERTIFICATE-----/, "")
            .replace(/\s/g, "");
        const der = Buffer.from(base64, "base64");
        const asn1 = asn1js.fromBER(
            der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength)
        );
        if (asn1.offset === -1) {
            throw new Error(`Failed to parse certificate in ${path}`);
        }
        certs.push(new pkijs.Certificate({ schema: asn1.result }));
    }
    if (certs.length === 0) {
        throw new Error(`No PEM certificates found in ${path}`);
    }
    const store = new SimpleTrustStore();
    for (const c of certs) store.addCertificate(c);
    return store;
}

function handleError(err: unknown, verbose: boolean): void {
    if (err instanceof TimestampError) {
        console.error(`Error [${err.code.toString()}]: ${visible(err.message)}`);
        if (verbose && "cause" in err && err.cause instanceof Error) {
            console.error("Cause:", visible(err.cause.message));
        }
    } else if (err instanceof Error) {
        console.error(`Error: ${visible(err.message)}`);
    } else {
        console.error("An unknown error occurred");
    }
    process.exit(1);
}

/**
 * Resolve a path for same-file comparison: canonicalize through the
 * filesystem when the path exists (follows symlinks, normalizes case on
 * macOS/Windows tmpdirs), otherwise fall back to absolute resolution so a
 * not-yet-created output still compares correctly against the input.
 */
function resolveSameFileCandidate(candidate: string): string {
    try {
        return realpathSync(candidate);
    } catch {
        return resolve(candidate);
    }
}

/**
 * Filesystem identity of an existing path. statSync follows symlinks, so
 * this catches same-path, symlink, hardlink, and case-variant aliases of
 * one file. Returns null when the path cannot be stated (missing file).
 */
function fileIdentity(candidate: string): string | null {
    try {
        const stats = statSync(candidate);
        return `${stats.dev.toString()}:${stats.ino.toString()}`;
    } catch {
        return null;
    }
}

/**
 * Refuse to write the output over the input file. Called before any read
 * or network attempt so a same-path invocation fails fast and offline,
 * and again immediately before writing to narrow the check-to-write
 * window. (A local hardlink swap in between remains theoretically
 * possible; this guard targets operator error, not a hostile filesystem.)
 */
function assertOutputNotInput(inputFile: string, outputFile: string): void {
    const inputId = fileIdentity(inputFile);
    const outputId = fileIdentity(outputFile);
    const sameFile =
        (inputId !== null && inputId === outputId) ||
        resolveSameFileCandidate(outputFile) === resolveSameFileCandidate(inputFile);
    if (sameFile) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            `Refusing to overwrite the input file (output "${outputFile}" is the same file as the input). Choose a different output path.`
        );
    }
}

function generateOutputFilename(inputFile: string): string {
    const dir = dirname(inputFile);
    const base = basename(inputFile);
    const dotIndex = base.lastIndexOf(".");

    if (dotIndex > 0) {
        const name = base.slice(0, dotIndex);
        const ext = base.slice(dotIndex);
        return join(dir, `${name}-timestamped${ext}`);
    }

    return join(dir, `${base}-timestamped`);
}

function getCommonName(dn: pkijs.RelativeDistinguishedNames): string {
    for (const set of dn.typesAndValues) {
        if (set.type === "2.5.4.3") {
            return set.value.valueBlock.value as string;
        }
    }
    const first = dn.typesAndValues[0];
    if (first) {
        return first.value.valueBlock.value as string;
    }
    return "Unknown";
}

// Export functions and the program for testing
export { handleError, generateOutputFilename, program };

// Only parse command line arguments if not in test mode
// This allows unit tests to import the CLI module without triggering argument parsing
if (process.env.CLI_TEST_MODE !== "true") {
    // Await async actions without CJS top-level await. The last-resort
    // catch reports an escaping rejection through the standard error path
    // (exit 1, clean stderr) instead of crashing unhandled; it never throws
    // itself, so error reporting cannot produce a second rejection.
    void program.parseAsync().catch((error: unknown) => {
        try {
            handleError(error, process.argv.includes("--verbose") || process.argv.includes("-v"));
        } catch {
            process.exitCode = 1;
        }
    });
}
