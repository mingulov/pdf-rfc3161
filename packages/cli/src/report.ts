import {
    validateTimestampTokenRFC8933Compliance,
    type ExtractedTimestamp,
    type PdfTimestampInspection,
    type TimestampInfo,
    type TimestampResult,
} from "pdf-rfc3161";
import type * as pkijs from "pkijs";

/**
 * Shows control and text-direction characters as escapes. Text from a PDF, a
 * certificate or a server could otherwise change the terminal or add a line
 * that looks like a verdict.
 */
export function visible(text: unknown): string {
    return String(text).replace(
        /[\p{Cc}\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu,
        (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`
    );
}

/** The same escapes are valid in JSON, where line breaks are only between the values. */
export function printJson(value: unknown): void {
    console.log(JSON.stringify(value, undefined, 2).split("\n").map(visible).join("\n"));
}

function describeInfo(info: TimestampInfo) {
    return {
        genTime: info.genTime.toISOString(),
        policy: info.policy,
        serialNumber: info.serialNumber,
        hashAlgorithm: info.hashAlgorithm,
        messageDigest: info.messageDigest,
    };
}

/** What `timestamp --json` and `archive --json` print. */
export function describeResult(output: string, result: TimestampResult) {
    const { timestamp, ltvData, ltvErrors = [] } = result;
    return {
        output,
        timestamp: describeInfo(timestamp),
        ltv: ltvData
            ? {
                  certificates: ltvData.certificates.length,
                  crls: ltvData.crls.length,
                  ocspResponses: ltvData.ocspResponses.length,
              }
            : null,
        ltvErrors,
    };
}

/** One word for a whole file. The exit code follows from it. */
export type Verdict = "trusted" | "valid" | "failed" | "none";

export const EXIT_CODES: Record<Verdict, number> = {
    trusted: 0,
    // Not 0: a script must not take "consistent" for "trusted".
    valid: 2,
    failed: 1,
    none: 1,
};

export function verdictOf({ timestamps, unreadable }: PdfTimestampInspection): Verdict {
    if (timestamps.length + unreadable.length === 0) return "none";
    if (unreadable.length > 0 || timestamps.some(({ verified }) => !verified)) return "failed";
    return timestamps.every(({ status }) => status === "trusted") ? "trusted" : "valid";
}

function commonName(dn: pkijs.RelativeDistinguishedNames): string {
    const value = dn.typesAndValues.find(({ type }) => type === "2.5.4.3") ?? dn.typesAndValues[0];
    return value?.value.valueBlock.value ?? "Unknown";
}

/** What `verify --json` prints. */
export function describeInspection(
    file: string,
    inspection: PdfTimestampInspection,
    checkRfc8933: boolean
) {
    return {
        file,
        result: verdictOf(inspection),
        timestamps: inspection.timestamps.map((timestamp) => ({
            fieldName: timestamp.fieldName,
            status: timestamp.status,
            verificationErrorCode: timestamp.verificationErrorCode,
            verificationError: timestamp.verificationError,
            ...describeInfo(timestamp.info),
            coversWholeDocument: timestamp.coversWholeDocument,
            reason: timestamp.reason,
            location: timestamp.location,
            contactInfo: timestamp.contactInfo,
            certificates: (timestamp.certificates ?? []).map((certificate) => ({
                subject: commonName(certificate.subject),
                issuer: commonName(certificate.issuer),
                serialNumber: Buffer.from(
                    certificate.serialNumber.valueBlock.valueHexView
                ).toString("hex"),
                notBefore: certificate.notBefore.value.toISOString(),
                notAfter: certificate.notAfter.value.toISOString(),
            })),
            rfc8933: checkRfc8933 ? describeRfc8933(timestamp) : undefined,
        })),
        unreadable: inspection.unreadable,
        ltv: inspection.dss && {
            certificates: inspection.dss.certs,
            crls: inspection.dss.crls,
            ocspResponses: inspection.dss.ocsps,
        },
    };
}

function describeRfc8933({ token }: ExtractedTimestamp) {
    const { compliant, issues } = validateTimestampTokenRFC8933Compliance(token);
    return { compliant, issues };
}

const STATUS_TEXTS: Record<ExtractedTimestamp["status"], string> = {
    trusted: "[OK] Cryptographically consistent and trusted under supplied policy",
    valid: "[OK] Cryptographically consistent; TSA trust NOT EVALUATED (no --trust-store supplied)",
    untrusted: "[FAIL] Consistent, but the TSA is not trusted",
    invalid: "[FAIL] Verification failed",
    unchecked: "[FAIL] Could not be checked",
};

/** What `verify` prints without --json. */
export function printInspection(
    inspection: PdfTimestampInspection,
    options: { verbose: boolean; rfc8933: boolean; hasValidationTime: boolean }
): void {
    const { timestamps, unreadable, dss } = inspection;

    if (dss && (dss.certs > 0 || dss.crls > 0 || dss.ocsps > 0)) {
        console.log(`Document Security Store (LTV):`);
        console.log(`  Certificates:   ${String(dss.certs)}`);
        console.log(`  CRLs:           ${String(dss.crls)}`);
        console.log(`  OCSP Responses: ${String(dss.ocsps)}`);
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
        if (unreadable.length === 0) console.log("No RFC 3161 timestamps found in this PDF.");
        return;
    }

    console.log(`Found ${timestamps.length.toString()} timestamp(s):\n`);
    timestamps.forEach((timestamp, index) => {
        console.log(`Timestamp ${(index + 1).toString()}:`);
        printTimestamp(timestamp, options);
        console.log();
    });

    if (!timestamps.some((timestamp) => timestamp.coversWholeDocument)) {
        console.log(
            "WARN: This PDF was extended after its newest timestamp, which does not cover that part. " +
                "It can be LTV data, which versions before 0.4.3 added there, or a change to the document."
        );
    }

    const count = String(timestamps.length);
    const verdict = verdictOf(inspection);
    if (verdict === "trusted") {
        console.log(
            `SUCCESS: All ${count} timestamp(s) are cryptographically consistent and trusted under supplied policy.`
        );
    } else if (verdict === "valid") {
        console.log(
            `SUCCESS: All ${count} timestamp(s) are cryptographically consistent; TSA trust was NOT EVALUATED (no --trust-store supplied).`
        );
    } else {
        const verified = timestamps.filter((timestamp) => timestamp.verified).length;
        const total = timestamps.length + unreadable.length;
        console.log(`WARN: ${String(verified)}/${String(total)} timestamp(s) verified.`);
    }
}

function printTimestamp(
    timestamp: ExtractedTimestamp,
    options: { verbose: boolean; rfc8933: boolean; hasValidationTime: boolean }
): void {
    const { info } = timestamp;
    console.log(`  Field:         ${visible(timestamp.fieldName)}`);
    console.log(`  Time:          ${info.genTime.toISOString()}`);
    console.log(`  Policy:        ${info.policy}`);

    if (timestamp.reason) console.log(`  Reason:        ${visible(timestamp.reason)}`);
    if (timestamp.location) console.log(`  Location:      ${visible(timestamp.location)}`);
    if (timestamp.contactInfo) console.log(`  Contact:       ${visible(timestamp.contactInfo)}`);
    if (timestamp.m) console.log(`  Signed At:     ${timestamp.m.toISOString()}`);

    console.log(`  Status:        ${STATUS_TEXTS[timestamp.status]}`);
    if (!timestamp.verified && timestamp.verificationError !== undefined) {
        console.log(`  Error:         ${visible(timestamp.verificationError)}`);
    }
    if (timestamp.status === "untrusted" && !options.hasValidationTime) {
        printExpiry(timestamp);
    }

    // Do not infer a TSA name from certificate order: the
    // selected signer is determined by the CMS SID.
    const certificates = timestamp.certificates ?? [];
    if (certificates.length > 0) {
        const count = String(certificates.length);
        console.log(`  Certificates:  ${count} embedded`);
        if (options.verbose) {
            console.log(`  Chain:         ${count} certificates`);
            certificates.forEach((certificate, index) => {
                console.log(
                    `    [${String(index)}] Subject: ${visible(commonName(certificate.subject))}`
                );
                console.log(`        Issuer:  ${visible(commonName(certificate.issuer))}`);
                console.log(`        Serial:  ${certificate.serialNumber.valueBlock.toString()}`);
            });
        }
    }

    if (options.rfc8933 && timestamp.verified) printRfc8933(timestamp, options.verbose);

    if (options.verbose) {
        console.log(`  Serial:        ${info.serialNumber}`);
        console.log(`  Algorithm:     ${info.hashAlgorithm}`);
        console.log(`  Digest:        ${info.messageDigest.slice(0, 32)}...`);
        console.log(`  Certificate:   ${info.hasCertificate ? "included" : "not included"}`);
        console.log(`  Covers whole:  ${timestamp.coversWholeDocument ? "yes" : "no"}`);
    }
}

/** An expired certificate is a common reason, and one that the reader can judge. */
function printExpiry({ certificates = [] }: ExtractedTimestamp): void {
    const now = Date.now();
    const expired = certificates.find(({ notAfter }) => notAfter.value.getTime() < now);
    if (expired === undefined) return;
    const day = expired.notAfter.value.toISOString().slice(0, 10);
    console.log(
        `  Note:          A certificate expired on ${day}. ` +
            "--validation-time genTime checks it at the time of the timestamp."
    );
}

function printRfc8933({ token }: ExtractedTimestamp, verbose: boolean): void {
    const result = validateTimestampTokenRFC8933Compliance(token);
    if (result.compliant) {
        console.log(`  RFC 8933:      [OK] Compliant`);
    } else {
        console.log(`  RFC 8933:      [WARN] ${visible(result.issues.join(", "))}`);
    }
    if (verbose) {
        console.log(`  Digest consistency: ${result.digestAlgorithmConsistency ? "OK" : "FAIL"}`);
        console.log(
            `  Algorithm protection: ${result.hasAlgorithmProtection ? "present" : "missing"}`
        );
    }
}
