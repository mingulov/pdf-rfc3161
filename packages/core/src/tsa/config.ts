import { HASH_ALGORITHM_TO_OID } from "../constants.js";
import { TimestampError, TimestampErrorCode, type TSAConfig } from "../types.js";
import { invalidArgument } from "../utils/input.js";
import { assertTsaUrl } from "../utils/url.js";

/** Refuses a hash algorithm that Web Crypto or RFC 3161 requests would not accept. */
export function assertHashAlgorithm(hashAlgorithm: string): void {
    if (Object.hasOwn(HASH_ALGORITHM_TO_OID, hashAlgorithm)) return;
    throw new TimestampError(
        TimestampErrorCode.UNSUPPORTED_ALGORITHM,
        `Unsupported hash algorithm: ${hashAlgorithm}. Use "SHA-256", "SHA-384" or "SHA-512"`
    );
}

/** Refuses settings that cannot work, before anything is prepared or sent. */
export function assertUsableTsa(tsa: TSAConfig): void {
    // Plain JavaScript callers can pass anything.
    const { url, hashAlgorithm } = (tsa as Partial<TSAConfig> | undefined) ?? {};
    if (typeof url !== "string") {
        throw invalidArgument("tsa must be an object with the url of a TSA");
    }
    assertTsaUrl(tsa);
    if (hashAlgorithm !== undefined) assertHashAlgorithm(hashAlgorithm);
}
