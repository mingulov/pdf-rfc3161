import { Command, Option } from "commander";
import { readFile } from "node:fs/promises";
import {
    timestampPdf,
    archiveTimestamp,
    inspectPdfTimestamps,
    KNOWN_TSA_URLS,
    TimestampError,
    TimestampErrorCode,
    SimpleTrustStore,
    setLogger,
    type HashAlgorithm,
    type TimestampOptions,
    type TimestampResult,
    type TrustStore,
    type VerificationOptions,
} from "pdf-rfc3161";
import { formatDiagnosticUrl } from "pdf-rfc3161/internals";
import {
    policy,
    readHeaders,
    readPassword,
    tsaAddress,
    usageError,
    validationTime,
    wholeNumber,
} from "./arguments.js";
import { assertInputSize, assertUsableOutput, generateOutputFilename } from "./files.js";
import {
    describeInspection,
    describeResult,
    EXIT_CODES,
    printInspection,
    printJson,
    verdictOf,
    visible,
} from "./report.js";
import { writeOutput } from "./write-output.js";

/** The options of every command. */
interface CommonOptions {
    verbose: boolean;
    json: boolean;
    password?: string;
}

/** The options of the commands that write a PDF. */
interface SigningOptions extends CommonOptions {
    output?: string;
    algorithm: HashAlgorithm;
    reason?: string;
    location?: string;
    contactInfo?: string;
    name: string;
    policy?: string;
    tsaHeaders?: string;
    timeout: number;
    retry: number;
    allowPrivateUrls: boolean;
    requireLtv: boolean;
    force: boolean;
}

const program = new Command();

/** The library takes a plain Uint8Array; Buffer methods behave differently. */
async function readPdf(path: string): Promise<Uint8Array> {
    const { buffer, byteOffset, length } = await readFile(path);
    return new Uint8Array(buffer, byteOffset, length);
}

/** Sends the library's log to stderr; debug and info only with --verbose. */
function useCliLogger(verbose: boolean): void {
    const print =
        (level: string) =>
        (message: string, ...args: unknown[]): void => {
            const texts = args.map((arg) => (arg instanceof Error ? arg.message : arg));
            const line = [message, ...texts].map(visible).join(" ");
            if (level === "WARN") console.warn(`[${level}] ${line}`);
            else console.error(`[${level}] ${line}`);
        };
    const ignore = (): void => undefined;
    setLogger({
        debug: verbose ? print("DEBUG") : ignore,
        info: verbose ? print("INFO") : ignore,
        warn: print("WARN"),
        error: print("ERROR"),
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

const PASSWORD_HELP =
    "User or owner password of an encrypted PDF: env:NAME (a variable) or file:PATH";

/** A command that asks a TSA and writes a PDF, with the options that all of them have. */
function signingCommand(name: string, description: string, fieldName: string): Command {
    return program
        .command(name)
        .description(description)
        .argument(
            "<tsa>",
            "Address of the TSA (https://...), or a name like FREETSA (see pdf-rfc3161 --help)"
        )
        .argument("<file>", "Input PDF file")
        .argument("[output]", "Output file (default: <file>-timestamped.pdf)")
        .addOption(new Option("-o, --output <file>", "Output file (legacy option)").hideHelp())
        .addOption(
            new Option("-a, --algorithm <alg>", "Hash algorithm")
                .choices(["SHA-256", "SHA-384", "SHA-512"])
                .default("SHA-256")
        )
        .option("--policy <oid>", "Ask the TSA for this policy", policy)
        .option(
            "--tsa-headers <source>",
            'HTTP headers for the TSA, such as credentials: env:NAME or file:PATH, with lines like "Name: value"'
        )
        .option("--password <source>", PASSWORD_HELP)
        .option("--reason <text>", "Reason for the timestamp")
        .option("--location <text>", "Location where the timestamp occurs")
        .option("--contact-info <text>", "Contact info for the signer")
        .option("--name <text>", "Name of the signature field", fieldName)
        .option(
            "--require-ltv",
            "Fail and write nothing if any LTV data is missing, or a certificate is revoked",
            false
        )
        .option(
            "-f, --force",
            "Replace an output file that is not an earlier result for the same PDF",
            false
        )
        .option("--timeout <ms>", "Request timeout in milliseconds", wholeNumber(1), 30000)
        .option("--retry <n>", "Number of retry attempts", wholeNumber(0), 3)
        .option(
            "--allow-private-urls",
            "Allow loopback/private TSA URLs (on-premise TSAs; off by default)",
            false
        )
        .option("--json", "Print the result as JSON", false)
        .option("-v, --verbose", "Verbose output", false);
}

/** Prints a line for people, so it prints nothing with --json. */
type Print = (line?: string) => void;

interface SigningSteps<Result> {
    /** Prints what is special about this command, with --verbose. */
    announce: (print: Print) => void;
    sign: (options: TimestampOptions) => Promise<Result>;
    /** The first line about the result. */
    summary: (result: Result) => string;
    warnings: (result: Result) => string[];
    /** What this command adds to the JSON. */
    describe?: (result: Result) => object;
}

/** Everything that `timestamp` and `archive` have in common. */
async function signFile<Result extends TimestampResult>(
    [tsa, inputFile, output]: [string, string, string | undefined],
    options: SigningOptions,
    steps: SigningSteps<Result>
): Promise<void> {
    useCliLogger(options.verbose);
    const print: Print = options.json
        ? () => undefined
        : (line = "") => {
              console.log(line);
          };
    try {
        const url = tsaAddress(tsa, inputFile);
        const outputFile = output ?? options.output ?? generateOutputFilename(inputFile);
        assertInputSize(inputFile);
        assertUsableOutput(inputFile, outputFile, options.force);
        const password = readPassword(options.password);
        const headers = readHeaders(options.tsaHeaders);

        if (options.verbose) {
            print(`Input:     ${inputFile}`);
            print(`Output:    ${outputFile}`);
            print(`TSA:       ${formatDiagnosticUrl(url)}`);
            print(`Algorithm: ${options.algorithm}`);
            if (options.reason) print(`Reason:    ${options.reason}`);
            if (options.location) print(`Location:  ${options.location}`);
            if (options.contactInfo) print(`Contact:   ${options.contactInfo}`);
            steps.announce(print);
            print();
        }

        const pdf = await readPdf(inputFile);
        if (options.verbose) {
            print(`Read ${String(pdf.length)} bytes from ${inputFile}`);
            print("Requesting timestamp from TSA...");
        }

        const result = await steps.sign({
            pdf,
            tsa: {
                url,
                hashAlgorithm: options.algorithm,
                timeout: options.timeout,
                retry: options.retry,
                allowPrivateUrls: options.allowPrivateUrls,
                ...(options.policy !== undefined && { policy: options.policy }),
                ...(headers !== undefined && { headers }),
            },
            password,
            reason: options.reason,
            location: options.location,
            contactInfo: options.contactInfo,
            signatureFieldName: options.name,
        });
        if (options.requireLtv && result.ltvErrors !== undefined) {
            throw new IncompleteLtvError(result.ltvErrors);
        }

        // Checked again just before writing, because the requests take their time.
        assertUsableOutput(inputFile, outputFile, options.force);
        await writeOutput(outputFile, result.pdf);

        if (options.json) {
            printJson({ ...describeResult(outputFile, result), ...steps.describe?.(result) });
            return;
        }
        for (const warning of steps.warnings(result)) console.warn(`WARNING: ${visible(warning)}`);
        print(steps.summary(result));
        printResult(outputFile, pdf.length, result, options.verbose);
    } catch (error: unknown) {
        handleError(error, options.verbose, options.json);
    }
}

function printResult(
    outputFile: string,
    inputSize: number,
    { pdf, timestamp, ltvData }: TimestampResult,
    verbose: boolean
): void {
    console.log(`  Output:      ${outputFile}`);
    console.log(`  Time:        ${timestamp.genTime.toISOString()}`);
    console.log(`  Policy:      ${timestamp.policy}`);

    if (verbose) {
        console.log(`  Serial:      ${timestamp.serialNumber}`);
        console.log(`  Algorithm:   ${timestamp.hashAlgorithm}`);
        console.log(`  Digest:      ${timestamp.messageDigest.slice(0, 32)}...`);
        console.log(`  Certificate: ${timestamp.hasCertificate ? "included" : "not included"}`);
        console.log(`  Input size:  ${inputSize.toLocaleString()} bytes`);
        console.log(`  Output size: ${pdf.length.toLocaleString()} bytes`);
        const delta = pdf.length - inputSize;
        const deltaPercent = ((delta / inputSize) * 100).toFixed(1);
        console.log(`  Size delta:  +${delta.toLocaleString()} bytes (+${deltaPercent}%)`);
    }

    if (ltvData) {
        const { certificates, crls, ocspResponses } = ltvData;
        console.log(
            `  LTV Data:    ${String(certificates.length)} Certs, ${String(crls.length)} CRLs, ${String(ocspResponses.length)} OCSPs embedded`
        );
    }
}

signingCommand("timestamp", "Add an RFC 3161 timestamp to a PDF document", "Timestamp")
    // Library defaults enableLTV to true since 0.2.0. Use commander's --no-
    // syntax so the destructured `options.ltv` field defaults to true and
    // --no-ltv flips it to false. Passing the field verbatim keeps the CLI
    // aligned with the library default. See audit C3.
    .option(
        "--no-ltv",
        "Disable automatic DSS candidate material collection. LTV is on by default since 0.2.0 -- pass --no-ltv to opt out for a basic signature."
    )
    .option("--optimize", "Optimize signature size (2-pass)", false)
    .option("--omit-m", "Compatibility syntax: /M is already omitted by default", false)
    // Retained so existing scripts continue to parse these flags. The core gate
    // always rejects TSA statuses 4 and 5 before embedding.
    .option(
        "--reject-on-revocation-warning",
        "Deprecated no-op: TSA statuses 4/5 are always fatal",
        false
    )
    .option("--ignore-encryption", "Deprecated no-op: use --password", false)
    .action(
        async (
            tsa: string,
            file: string,
            output: string | undefined,
            options: SigningOptions & { ltv: boolean; optimize: boolean; omitM: boolean }
        ) => {
            await signFile([tsa, file, output], options, {
                announce: (print) => {
                    print(`LTV:       ${options.ltv ? "enabled" : "disabled"}`);
                },
                sign: (common) => {
                    if (options.requireLtv && !options.ltv) {
                        throw usageError("--require-ltv cannot be used together with --no-ltv");
                    }
                    return timestampPdf({
                        ...common,
                        optimizePlaceholder: options.optimize,
                        // The core preserves a caller's explicit legacy
                        // `omitModificationTime: false`, but the CLI has no
                        // documented emit-/M mode. Leave the property absent by
                        // default; the RFC 3161 token carries the signed genTime.
                        ...(options.omitM ? { omitModificationTime: true } : {}),
                        enableLTV: options.ltv,
                    });
                },
                summary: () => "SUCCESS: Timestamp added successfully!",
                warnings: ({ ltvErrors = [] }) => ltvErrors,
            });
        }
    );

const NOTHING_RENEWED =
    "The PDF had no valid earlier timestamp, so there was nothing to renew. " +
    "The new timestamp has no LTV data; the command `timestamp` adds it.";

signingCommand(
    "archive",
    "RFC 3161 document-timestamp renewal with global DSS candidate material",
    "ArchiveTimestamp"
)
    // Commander's --no-* syntax stores the negated flag under the un-negated
    // name (`update`), defaulting to true. The previous code read
    // `cmdOptions.noUpdate` which is always undefined, so the flag was a
    // no-op.
    .option(
        "--no-update",
        "Skip embedded OCSP/CRL candidates from verified document timestamps (their certificates remain; fresh candidates may still be fetched)"
    )
    .option(
        "--trust-store <path>",
        "Renew only if every earlier timestamp is valid and trusted by these certificates (PEM, DER or PKCS #7)"
    )
    .action(
        async (
            tsa: string,
            file: string,
            output: string | undefined,
            options: SigningOptions & { update: boolean; trustStore?: string }
        ) => {
            await signFile([tsa, file, output], options, {
                announce: (print) => {
                    print(`RFC 3161 document-timestamp renewal`);
                    print(
                        `Update:    ${options.update ? "Collect candidate revocation material" : "Skip embedded OCSP/CRL candidates; timestamp certificates remain and fresh candidates may still be fetched"}`
                    );
                },
                sign: async (common) => {
                    const trustStore = await loadTrustStore(options.trustStore);
                    const result = await archiveTimestamp({
                        ...common,
                        includeExistingRevocationData: options.update,
                        ...(trustStore && {
                            strictExistingVerification: true,
                            existingTimestampVerifyOptions: { trustStore },
                        }),
                    });
                    if (options.requireLtv && result.renewedTimestamps === 0) {
                        throw new IncompleteLtvError([NOTHING_RENEWED]);
                    }
                    return result;
                },
                summary: ({ renewedTimestamps }) =>
                    renewedTimestamps === 0
                        ? "SUCCESS: Timestamp added."
                        : `SUCCESS: RFC 3161 document timestamp renewed! Earlier timestamps: ${String(renewedTimestamps)}`,
                // The library's log already names the gaps in the LTV data.
                warnings: ({ renewedTimestamps }) =>
                    renewedTimestamps === 0 ? [NOTHING_RENEWED] : [],
                describe: ({ renewedTimestamps }) => ({ renewedTimestamps }),
            });
        }
    );

interface VerifyOptions extends CommonOptions {
    rfc8933: boolean;
    requireEku: boolean;
    requireValidity: boolean;
    strictEss: boolean;
    trustStore?: string;
    validationTime?: VerificationOptions["chainValidationTime"];
    ignoreEncryption: boolean;
}

program
    .command("verify")
    .description("Verify RFC 3161 timestamps in a PDF document")
    .argument("<file>", "PDF file to verify")
    .option("--trust-store <path>", "File with the trusted certificates (PEM, DER or PKCS #7)")
    .option(
        "--validation-time <time>",
        'When the certificates must have been valid: "genTime" (when each timestamp was made), ' +
            '"current", or a time like 2027-01-31. Without it, the newest timestamp is checked now, ' +
            "and every older one at the time of the next newer valid one.",
        validationTime
    )
    .option("--password <source>", PASSWORD_HELP)
    .option("--json", "Print the result as JSON", false)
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
    .option(
        "--ignore-encryption",
        "Read an encrypted PDF without its password; its texts stay unreadable",
        false
    )
    .action(async (inputFile: string, options: VerifyOptions) => {
        useCliLogger(options.verbose);
        try {
            if (options.validationTime !== undefined && options.trustStore === undefined) {
                throw usageError("--validation-time needs --trust-store");
            }
            const verbose = options.verbose && !options.json;
            if (verbose) console.log(`Verifying: ${inputFile}\n`);

            const trustStore = await loadTrustStore(options.trustStore);
            if (verbose && trustStore) {
                console.log(`Trust store loaded from ${String(options.trustStore)}`);
            }

            // One pass finds and verifies all timestamps and counts the LTV data.
            const inspection = await inspectPdfTimestamps(await readPdf(inputFile), {
                trustStore,
                requireTimestampingEKU: options.requireEku,
                requireCertValidAtGenTime: options.requireValidity,
                strictESSValidation: options.strictEss,
                password: readPassword(options.password),
                ignoreEncryption: options.ignoreEncryption,
                chainValidationTime: options.validationTime,
            });

            if (options.json) {
                printJson(describeInspection(inputFile, inspection, options.rfc8933));
            } else {
                printInspection(inspection, {
                    verbose: options.verbose,
                    rfc8933: options.rfc8933,
                    hasValidationTime: options.validationTime !== undefined,
                });
            }
            process.exitCode = EXIT_CODES[verdictOf(inspection)];
        } catch (error) {
            handleError(error, options.verbose, options.json);
        }
    });

// Add examples section to help text
program.addHelpText(
    "after",
    `
KNOWN TSA SERVERS (the name can be used instead of the address):
    ${Object.entries(KNOWN_TSA_URLS)
        .map(([name, url]) => `${name.padEnd(12)} ${url}`)
        .join("\n    ")}
`
);

async function loadTrustStore(path: string | undefined): Promise<TrustStore | undefined> {
    if (path === undefined) return undefined;
    const store = new SimpleTrustStore();
    try {
        store.addCertificate(await readFile(path));
    } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new Error(`Cannot use ${path} as trust store: ${reason}`, { cause: error });
    }
    return store;
}

class IncompleteLtvError extends Error {
    readonly code = "LTV_INCOMPLETE";

    constructor(problems: string[]) {
        super(`No file was written, because the LTV data is not complete: ${problems.join("; ")}`);
    }
}

function handleError(error: unknown, verbose: boolean, json = false): void {
    const message = error instanceof Error ? error.message : "An unknown error occurred";
    const code = (error as { code?: unknown } | undefined)?.code;
    if (json) printJson({ error: { code: code ?? null, message } });

    if (error instanceof TimestampError) {
        console.error(`Error [${error.code}]: ${visible(message)}`);
        if (error.code === TimestampErrorCode.PASSWORD_ERROR) {
            console.error("Give it with --password env:NAME or --password file:PATH.");
        }
        if (verbose && error.cause instanceof Error) {
            console.error("Cause:", visible(error.cause.message));
        }
    } else {
        console.error(error instanceof Error ? `Error: ${visible(message)}` : message);
    }
    process.exit(1);
}

export { handleError, generateOutputFilename, program };
