import type * as pkijs from "pkijs";
import { DEFAULT_CERT_CONFIG, DEFAULT_CRL_CONFIG, DEFAULT_OCSP_CONFIG } from "../constants.js";
import { fetchCertificate } from "../pki/cert-client.js";
import { getCaIssuers, resolveVerifiedIssuer, verifyIssuance } from "../pki/cert-utils.js";
import {
    readCertificate,
    readCertificateFile,
    type EncodedCertificate,
} from "../pki/certificate-file.js";
import { fetchCRL } from "../pki/crl-client.js";
import { readCrlStructure } from "../pki/crl-structure.js";
import { getCRLDistributionPoints } from "../pki/crl-utils.js";
import { fetchOCSPResponse } from "../pki/ocsp-client.js";
import {
    CertificateStatus,
    createOCSPRequest,
    getOCSPURI,
    parseOCSPResponse,
} from "../pki/ocsp-utils.js";
import { bytesToHex } from "../utils.js";
import { getLogger } from "../utils/logger.js";
import { OperationBudget } from "../utils/operation-budget.js";
import { formatDiagnosticUrl } from "../utils/url.js";
import type { CompletedLTVData, LTVData, LTVSettings } from "./ltv.js";

/** What the steps of one completion share. */
interface Completion {
    fetchers: NonNullable<LTVSettings["fetchers"]>;
    fetch: LTVSettings["fetch"];
    budget: OperationBudget;
    /** Everything that leaves a gap in the result. */
    errors: string[];
}

interface ChainCertificate extends EncodedCertificate {
    issuer?: EncodedCertificate;
}

const messageOf = (error: unknown): string =>
    error instanceof Error ? error.message : String(error);

const COMMON_NAME = "2.5.4.3";

/** Names a certificate in a message. */
function describe(cert: pkijs.Certificate): string {
    const name: unknown = cert.subject.typesAndValues.find(({ type }) => type === COMMON_NAME)
        ?.value.valueBlock.value;
    const serial = `serial ${bytesToHex(cert.serialNumber.valueBlock.valueHexView)}`;
    return typeof name === "string"
        ? `certificate "${name}" (${serial})`
        : `certificate (${serial})`;
}

/**
 * Attempts to fetch structurally valid revocation candidate material for the certificates in LTV data.
 * This is "best effort". It does not authenticate OCSP/CRL bytes, validate their
 * responder/issuer paths, check freshness, or establish a revocation decision.
 *
 * It also looks for missing issuer certificates, at the addresses that the
 * certificates name.
 *
 * @param ltvData - The extracted LTV data (certs, CRLs)
 * @returns CompletedLTVData with enhanced data. `errors` is empty if every
 *   certificate has its issuer and revocation data, and none is reported as revoked.
 */
export async function completeLTVData(
    ltvData: LTVData,
    settings?: LTVSettings
): Promise<CompletedLTVData> {
    settings?.signal?.throwIfAborted();
    // One budget per completion, carrying the single check-time capture.
    // Invalid limits or checkDate fail fast here, never as a diagnostic.
    const budget = new OperationBudget(settings?.budget ?? {}, {
        checkTime: settings?.checkDate,
        signal: settings?.signal,
    });
    const data: LTVData = {
        certificates: [...ltvData.certificates],
        crls: [...ltvData.crls],
        ocspResponses: [...ltvData.ocspResponses],
    };
    const errors: string[] = [];
    const completion: Completion = {
        fetchers: settings?.fetchers ?? {},
        fetch: settings?.fetch,
        budget,
        errors,
    };

    try {
        const chain = await completeChain(readCertificates(ltvData, completion), completion);
        const known = new Set(data.certificates.map(bytesToHex));
        addNew(
            data.certificates,
            chain.map(({ bytes }) => bytes).filter((bytes) => !known.has(bytesToHex(bytes)))
        );

        const results = await Promise.all(
            chain.map((entry) =>
                // An unreadable certificate must not hide what the others say.
                collectRevocationData(entry, completion).catch(
                    (error: unknown): RevocationData => ({
                        ocspResponse: [],
                        crl: [],
                        errors: [
                            `No revocation data for ${describe(entry.cert)}: ${messageOf(error)}`,
                        ],
                    })
                )
            )
        );
        for (const result of results) {
            errors.push(...result.errors);
            addNew(data.ocspResponses, result.ocspResponse);
            addNew(data.crls, result.crl);
        }
    } catch (error) {
        // Unexpected: return what has been collected.
        errors.push(`Unexpected error completing LTV data: ${messageOf(error)}`);
    } finally {
        budget.dispose();
    }
    settings?.signal?.throwIfAborted();
    return { data, errors };
}

/**
 * LTV data is collected with a first response, before the final timestamp. Behind
 * one address can be several TSAs, and then the data is about the wrong one.
 * @param certificates The certificates in the final timestamp
 * @param collected The certificates in the LTV data
 * @returns A message for each gap, as in `CompletedLTVData.errors`
 */
export function findOtherCertificates(
    certificates: Uint8Array[],
    collected: Uint8Array[]
): string[] {
    const known = new Set(collected.map(bytesToHex));
    if (certificates.every((certificate) => known.has(bytesToHex(certificate)))) return [];
    return [
        "The TSA sent other certificates with the final timestamp than those the LTV data was collected for",
    ];
}

/** Adds the values that the list does not contain yet, to keep the PDF small. */
function addNew(list: Uint8Array[], values: Uint8Array[]): void {
    const known = new Set(list.map(bytesToHex));
    for (const value of values) {
        const key = bytesToHex(value);
        if (known.has(key)) continue;
        known.add(key);
        list.push(value);
    }
}

function readCertificates(ltvData: LTVData, { budget, errors }: Completion): EncodedCertificate[] {
    const certificates: EncodedCertificate[] = [];
    for (const [index, bytes] of ltvData.certificates.entries()) {
        const certificate = readCertificate(bytes);
        if (certificate === undefined) {
            errors.push(`Certificate ${String(index + 1)} of the LTV data cannot be read`);
        } else if (budget.admitCertificate()) {
            certificates.push(certificate);
        } else {
            errors.push(budget.certificateRefusal());
        }
    }
    return certificates;
}

/** Finds the issuer of every certificate, and downloads the ones that are missing. */
async function completeChain(
    certificates: EncodedCertificate[],
    completion: Completion
): Promise<ChainCertificate[]> {
    const { budget, errors } = completion;
    const chain: ChainCertificate[] = [...certificates];
    // The other certificates of the last downloaded file.
    let spare: EncodedCertificate[] = [];

    const findIssuer = async (cert: pkijs.Certificate) => {
        const candidates = [...chain, ...spare];
        const issuer = await resolveVerifiedIssuer(
            cert,
            candidates.map((candidate) => candidate.cert)
        );
        return candidates.find((candidate) => candidate.cert === issuer);
    };

    // The list grows while it is read: a downloaded issuer needs its own issuer.
    for (const entry of chain) {
        const { cert } = entry;
        if (isSelfIssued(cert) && (await verifyIssuance(cert, cert))) continue;

        let issuer = await findIssuer(cert);
        if (issuer === undefined) {
            if (!budget.canAdmitCertificate()) {
                errors.push(budget.certificateRefusal());
                continue;
            }
            const file = await downloadIssuer(entry, completion);
            if (file.length > 0) spare = file;
            issuer = await findIssuer(cert);
        }
        if (issuer === undefined) continue;
        if (!chain.includes(issuer)) {
            if (!budget.admitCertificate()) {
                errors.push(budget.certificateRefusal());
                continue;
            }
            getLogger().info(`Found new intermediate certificate: ${describe(issuer.cert)}`);
            chain.push(issuer);
        }
        entry.issuer = issuer;
    }
    return chain;
}

const isSelfIssued = (cert: pkijs.Certificate): boolean => cert.subject.isEqual(cert.issuer);

/**
 * Downloads the issuer of a certificate. Returns all certificates of the first
 * file that contains it. If there is none, the reasons are added to the errors.
 */
async function downloadIssuer(
    { cert, bytes }: EncodedCertificate,
    { fetchers, fetch, budget, errors }: Completion
): Promise<EncodedCertificate[]> {
    const { certFetcher } = fetchers;
    const urls = getCaIssuers(cert);
    if (urls.length === 0) {
        errors.push(
            `The issuer of ${describe(cert)} is missing, and the certificate does not say ` +
                "where to find it"
        );
        return [];
    }

    const problems: string[] = [];
    const key = bytesToHex(bytes);
    for (const url of urls) {
        // Repeats of an attempted URL are free; new URLs consume
        // the per-certificate allowance, then stop with a diagnostic.
        if (budget.seenUrl(key, url)) continue;
        if (!budget.claimUrl(key, url)) {
            problems.push(budget.urlRefusal());
            break;
        }
        const source = `The issuer of ${describe(cert)} from ${formatDiagnosticUrl(url)}`;
        try {
            getLogger().debug(
                `Fetching missing issuer of ${describe(cert)} from ${formatDiagnosticUrl(url)}`
            );
            const file = certFetcher
                ? await budget.countCustomFetch(
                      "certificate",
                      DEFAULT_CERT_CONFIG.maxResponseBytes,
                      ({ signal }) => certFetcher(url, { signal })
                  )
                : await fetchCertificate(url, { signal: budget.signal, budget, fetch });

            const certificates = readCertificateFile(file).slice(0, budget.maxCertificates);
            // Only a certificate that really issued this one joins the chain.
            for (const candidate of certificates) {
                if (await verifyIssuance(cert, candidate.cert)) {
                    logProblems(problems);
                    return certificates;
                }
            }
            problems.push(
                certificates.length === 0
                    ? `${source} is not a certificate`
                    : `${source} did not issue this certificate`
            );
        } catch (error) {
            problems.push(`${source} could not be downloaded: ${messageOf(error)}`);
            if (budget.signal.aborted) break;
        }
    }
    errors.push(...problems);
    return [];
}

/** Failed attempts are worth a note, but they are no gap when another one worked. */
function logProblems(problems: string[]): void {
    for (const problem of problems) getLogger().warn(problem);
}

interface RevocationData {
    ocspResponse: Uint8Array[];
    crl: Uint8Array[];
    errors: string[];
}

/** Asks for the status of one certificate: first with OCSP, then for a CRL. */
async function collectRevocationData(
    { cert, issuer }: ChainCertificate,
    { fetchers, fetch, budget }: Completion
): Promise<RevocationData> {
    const result: RevocationData = { ocspResponse: [], crl: [], errors: [] };
    // Nobody can revoke a root certificate.
    if (issuer === undefined && isSelfIssued(cert)) return result;

    const { ocspFetcher, crlFetcher } = fetchers;
    const name = describe(cert);
    const problems: string[] = [];
    const ocspUrl = getOCSPURI(cert);

    if (ocspUrl && issuer !== undefined) {
        const source = `OCSP response for ${name} from ${formatDiagnosticUrl(ocspUrl)}`;
        try {
            // The request contains the key of the issuer, so the issuer must be the
            // verified one: another CA could answer "good" for the same serial number.
            const request = await createOCSPRequest(cert, issuer.cert);
            const response = ocspFetcher
                ? await budget.countCustomFetch(
                      "OCSP",
                      DEFAULT_OCSP_CONFIG.maxResponseBytes,
                      ({ signal }) => ocspFetcher(ocspUrl, request, { signal })
                  )
                : await fetchOCSPResponse(ocspUrl, request, {
                      signal: budget.signal,
                      budget,
                      fetch,
                  });
            // This checks the structure and the stated status only, not the
            // signature or the time.
            const { certStatus } = parseOCSPResponse(response);
            if (certStatus === CertificateStatus.GOOD) {
                result.ocspResponse.push(response);
                return result;
            }
            const message = `${source}: the status is not good (${CertificateStatus[certStatus]})`;
            if (certStatus === CertificateStatus.REVOKED) result.errors.push(message);
            else problems.push(message);
        } catch (error) {
            problems.push(`${source}: ${messageOf(error)}`);
        }
    }

    for (const url of getCRLDistributionPoints(cert)) {
        // Once the budget has refused a request, it refuses all others too.
        if (budget.signal.aborted && problems.length > 0) break;
        try {
            const crl = crlFetcher
                ? await budget.countCustomFetch(
                      "CRL",
                      DEFAULT_CRL_CONFIG.maxResponseBytes,
                      ({ signal }) => crlFetcher(url, { signal })
                  )
                : await fetchCRL(url, { signal: budget.signal, budget, fetch });
            readCrlStructure(crl, "CRL candidate");
            result.crl.push(crl);
            logProblems(problems);
            return result;
        } catch (error) {
            problems.push(`CRL for ${name} from ${formatDiagnosticUrl(url)}: ${messageOf(error)}`);
        }
    }

    if (problems.length === 0 && result.errors.length === 0) {
        problems.push(
            `No revocation data for ${name}: ` +
                (ocspUrl
                    ? "the OCSP request needs the missing issuer"
                    : "it has no OCSP or CRL address")
        );
    }
    result.errors.push(...problems);
    return result;
}
