import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { TimestampError, TimestampErrorCode } from "../types.js";
import { toArrayBuffer } from "../utils.js";
import { countPemCertificates, readCertificateFile } from "./certificate-file.js";
import { isCertValidAtTime, validityOk } from "./pki-utils.js";
import { snapshotDateMs } from "../utils/date.js";
import { invalidArgument, toBytes } from "../utils/input.js";
import { subtleCrypto } from "../utils/web-crypto.js";

/**
 * Parses DER-encoded certificate bytes, returning undefined when they do
 * not decode: truncated framing, undecodable content such as corrupted
 * GeneralizedTime (asn1js throws a plain Error), or schema mismatch
 * (pkijs throws a plain Error). Callers map undefined to the coded
 * error for their input kind; BER acceptance of the framing itself is
 * unchanged (see the boundary pins in trust-store.test.ts).
 */
function parseTrustStoreCertificate(bytes: Uint8Array): pkijs.Certificate | undefined {
    try {
        const asn1 = asn1js.fromBER(toArrayBuffer(bytes));
        if (asn1.offset !== bytes.length) return undefined;
        return new pkijs.Certificate({ schema: asn1.result });
    } catch {
        return undefined;
    }
}

/**
 * Trust Store for Certificate Chain Validation
 *
 * This module provides TrustStore and SimpleTrustStore for certificate chain validation.
 *
 * NOTE: chain validation is caller-owned trust policy, not a default. RFC 3161
 * timestamp verification without a trust store checks cryptographic integrity of the
 * timestamp token itself, not the TSA's certificate chain. (The TLS connection
 * to a TSA authenticates only the endpoint's TLS certificate; it says nothing
 * about the token signer's chain.)
 * 1. Trust validation requirements vary significantly between jurisdictions (e.g., eIDAS, FIPS)
 * 2. Users may have custom trust requirements (private PKI, specific CAs, etc.)
 *
 * If you need chain validation, you can:
 * 1. Use the TrustStore API directly: `trustStore.verifyChain(chain)`
 * 2. Pass a TrustStore to verifyTimestamp()/verifyPdfTimestamps() options
 * 3. Implement custom validation logic using pkijs
 *
 * `verifyChain` verifies `chain[0]`; every other entry is an untrusted
 * path-building candidate. Callers must place the selected signer first.
 *
 * Example usage:
 * ```typescript
 * import { SimpleTrustStore } from "./pki/trust-store.js";
 *
 * const trustStore = new SimpleTrustStore();
 * trustStore.addCertificate( rootCaCert );
 *
 * // Use for custom validation: verifies certChain[0], others are candidates
 * const isTrusted = await trustStore.verifyChain(certChain);
 * ```
 */

/**
 * interface for a store of trusted certificates
 */
export interface TrustStore {
    /**
     * Adds trusted certificates to the store. The library never calls it.
     * @param cert DER-encoded certificate or pkijs.Certificate object
     */
    addCertificate?(cert: Uint8Array | pkijs.Certificate): void;

    /**
     * Verifies that the first certificate chains back to a trusted root.
     *
     * First-certificate target semantics: `chain[0]` is the verified trust
     * target and every other entry is an untrusted path-building candidate,
     * never an additional trusted root. Candidate order and duplicates
     * cannot change the verdict for a fixed target. An empty store verifies
     * nothing.
     *
     * @param chain List of certificates (DER-encoded or pkijs.Certificate objects)
     * @returns True if `chain[0]` chains back to a trusted root
     */
    verifyChain(chain: (Uint8Array | pkijs.Certificate)[]): Promise<boolean>;

    /**
     * Verifies `chain[0]` as of `checkDate` (same target semantics as
     * `verifyChain`). Optional capability: stores without it stay valid
     * for current-time calls, while explicit historical requests against
     * them fail instead of silently validating at the wrong date.
     * Historical path trust alone establishes neither historical
     * revocation nor archival qualification. `checkDate` must be finite.
     *
     * @param chain List of certificates (DER-encoded or pkijs.Certificate objects)
     * @param checkDate Moment the path must have been valid at
     * @returns True if `chain[0]` chained back to a trusted root then
     */
    verifyChainAtTime?(
        chain: (Uint8Array | pkijs.Certificate)[],
        checkDate: Date
    ): Promise<boolean>;
}

/**
 * Compares two byte strings for exact equality.
 */
function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
    if (left.length !== right.length) return false;
    for (let index = 0; index < left.length; index++) {
        if (left[index] !== right[index]) return false;
    }
    return true;
}

/**
 * A certificate with the encodings this adapter compares, computed once.
 *
 * Target identity is bound by exact DER bytes, while pkijs conflates engine
 * inputs by TBS bytes when it deduplicates. Both views are precomputed per
 * call so comparisons never re-encode.
 */
interface PreparedCertificate {
    cert: pkijs.Certificate;
    der: Uint8Array;
    tbs: Uint8Array;
}

function prepareCertificate(cert: pkijs.Certificate): PreparedCertificate {
    return {
        cert,
        der: new Uint8Array(cert.toSchema().toBER(false)),
        tbs: cert.tbsView.length > 0 ? cert.tbsView : new Uint8Array(cert.encodeTBS().toBER()),
    };
}

/** Longest certificate path that is tried, target and anchor included. */
const MAX_PATH_LENGTH = 10;

/** Most possible issuers checked in one path search; they come from an untrusted token. */
const MAX_ISSUANCE_CHECKS = 200;

/** True for two certificates with the same name and key, such as a root and its cross-signed copy. */
function isSameAuthority(left: pkijs.Certificate, right: pkijs.Certificate): boolean {
    if (!left.subject.isEqual(right.subject)) return false;
    const [leftKey, rightKey] = [left, right].map(
        (cert) => new Uint8Array(cert.subjectPublicKeyInfo.toSchema().toBER(false))
    );
    return leftKey !== undefined && rightKey !== undefined && bytesEqual(leftKey, rightKey);
}

/**
 * Yields the paths from the target to an anchor, shortest first. No path
 * contains the same authority twice, so the search always ends.
 *
 * pkijs has its own search, but it never ends when two certificates sign each
 * other, and it gives up as soon as one branch has no issuer, for example at a
 * cross-signed copy of the pinned root.
 */
async function* findPathsToAnchor(
    target: pkijs.Certificate,
    candidates: pkijs.Certificate[],
    anchors: pkijs.Certificate[]
): AsyncGenerator<pkijs.Certificate[]> {
    const issuers = [...anchors, ...candidates];
    const paths = [[target]];
    let checks = 0;
    for (const path of paths) {
        const last = path[path.length - 1];
        if (last === undefined || path.length >= MAX_PATH_LENGTH) continue;
        for (const [index, issuer] of issuers.entries()) {
            if (!last.issuer.isEqual(issuer.subject)) continue;
            checks += 1;
            if (checks > MAX_ISSUANCE_CHECKS) return;
            if (path.some((used) => isSameAuthority(used, issuer))) continue;
            if (!(await last.verify(issuer).catch(() => false))) continue;
            if (index < anchors.length) yield [...path, issuer];
            else paths.push([...path, issuer]);
        }
    }
}

/**
 * Validates one path (dates, CA flags, name constraints, policies) with pkijs.
 * The path starts with the target and ends with the anchor.
 */
async function isValidPath(path: pkijs.Certificate[], checkMs: number): Promise<boolean> {
    const engine = new pkijs.CertificateChainValidationEngine({
        trustedCerts: path.slice(-1),
        // pkijs starts from the last certificate.
        certs: path.slice(0, -1).reverse(),
        crls: [], // CRLs not supported in simple verify yet
        checkDate: new Date(checkMs),
        // Only the next certificate counts as issuer, so pkijs cannot leave the path.
        findIssuer: async (cert, self, crypto) => {
            const next = path[path.indexOf(cert) + 1];
            const found = await self.defaultFindIssuer(cert, self, crypto);
            return found.filter((issuer) => issuer === next);
        },
    });
    return (await engine.verify()).result;
}

/**
 * A simple in-memory implementation of a Trust Store
 */
export class SimpleTrustStore implements TrustStore {
    private trustedCerts: pkijs.Certificate[] = [];

    /**
     * Trusts a root CA, or one self-signed TSA certificate. A file may be DER,
     * PEM or PKCS #7. If it holds several certificates, all of them are trusted.
     * @param cert The contents of the file, or a parsed certificate
     * @throws `INVALID_ARGUMENT` if one of the certificates cannot be read
     */
    addCertificate(cert: Uint8Array | ArrayBuffer | string | pkijs.Certificate): void {
        if (cert instanceof pkijs.Certificate) {
            this.trustedCerts.push(cert);
            return;
        }
        const file =
            typeof cert === "string"
                ? new TextEncoder().encode(cert)
                : toBytes(cert, "cert");
        const found = readCertificateFile(file);
        const parsed = found.flatMap(({ bytes }) => parseTrustStoreCertificate(bytes) ?? []);
        const expected = Math.max(1, found.length, countPemCertificates(file));
        if (parsed.length < expected) {
            throw invalidArgument(
                "Failed to parse trusted certificate. Pass the contents of a DER or PEM file"
            );
        }
        this.trustedCerts.push(...parsed);
    }

    /**
     * Verifies that `chain[0]` chains back to a trusted root.
     *
     * Tries the paths to the pinned certificates one after another, shortest
     * first, and lets pkijs validate each of them. The search is limited, so
     * certificates that sign each other cannot keep it running. The time of
     * the verdict is captured once per call.
     */
    async verifyChain(chain: (Uint8Array | pkijs.Certificate)[]): Promise<boolean> {
        return this.verifyChainAtTime(chain, new Date());
    }

    /**
     * Verifies that `chain[0]` chained back to a trusted root as of
     * `checkDate`. Same target binding as `verifyChain`; the verdict
     * follows only `checkDate` (the engine takes one discarded reading).
     */
    async verifyChainAtTime(
        chain: (Uint8Array | pkijs.Certificate)[],
        checkDate: Date
    ): Promise<boolean> {
        // Snapshot before any await: the caller keeps the reference.
        const checkMs = snapshotDateMs(checkDate);
        if (!Number.isFinite(checkMs)) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_ARGUMENT,
                "verifyChainAtTime checkDate must be a finite date"
            );
        }
        // Throws: otherwise every certificate would seem untrusted.
        subtleCrypto();
        if (chain.length === 0) return false;
        if (this.trustedCerts.length === 0) return false;

        // Convert input chain to pkijs.Certificate objects
        const certChain = chain.map((c) => {
            if (c instanceof pkijs.Certificate) return c;
            const parsed = parseTrustStoreCertificate(c);
            if (!parsed) {
                throw new TimestampError(
                    TimestampErrorCode.INVALID_RESPONSE,
                    "Failed to parse chain certificate"
                );
            }
            return parsed;
        });

        // Encode each input once; every step below reuses these views.
        const preparedChain = certChain.map((cert) => prepareCertificate(cert));
        const preparedAnchors = this.trustedCerts.map((cert) => prepareCertificate(cert));

        // Deduplicate by exact DER bytes, keeping the caller's first
        // occurrence: chain[0] is the verified target and must survive.
        const uniqueChain = preparedChain.filter(
            (candidate, index) =>
                preparedChain.findIndex((other) => bytesEqual(candidate.der, other.der)) === index
        );
        const target = uniqueChain[0];
        if (target === undefined) return false;

        // Exclude candidate aliases the engine would conflate with the
        // target: pkijs deduplicates by TBS bytes and could otherwise drop
        // the caller's exact target in favor of a different signature over
        // the same TBS. The target object itself is always retained.
        const candidates = uniqueChain
            .slice(1)
            .filter((candidate) => !bytesEqual(candidate.tbs, target.tbs));

        // A self-signed target that is itself a pinned anchor needs no issuer,
        // and no CA flag either, because it issues nothing. Any other pinned
        // target still has to chain to another anchor.
        const pinned = preparedAnchors.some((anchor) => bytesEqual(anchor.der, target.der));
        if (pinned && target.cert.subject.isEqual(target.cert.issuer)) {
            return validityOk(target.cert) && isCertValidAtTime(target.cert, new Date(checkMs));
        }

        // Every path starts with the target, so an unrelated trusted
        // certificate from the token cannot verify in the signer's place.
        const paths = findPathsToAnchor(
            target.cert,
            candidates.map((candidate) => candidate.cert),
            preparedAnchors
                .filter((anchor) => !bytesEqual(anchor.tbs, target.tbs))
                .map((anchor) => anchor.cert)
        );
        for await (const path of paths) {
            if (await isValidPath(path, checkMs)) return true;
        }
        return false;
    }
}
