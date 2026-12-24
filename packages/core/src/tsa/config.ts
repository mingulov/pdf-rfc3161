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

function isObjectIdentifier(text: string): boolean {
    const [first = "", second = "", ...rest] = text.split(".");
    // Below 0 and 1 there is only room for 40 numbers; below 2 there is no limit.
    if (first !== "2" && !(/^[01]$/.test(first) && Number(second) < 40)) return false;
    return rest.length < 126 && [second, ...rest].every((arc) => /^(?:0|[1-9]\d{0,38})$/.test(arc));
}

export function assertPolicy(policy: unknown, name = "policy"): void {
    if (typeof policy === "string" && isObjectIdentifier(policy)) return;
    throw invalidArgument(`${name} must be an object identifier, such as "1.3.6.1.4.1.4146.2.3"`);
}

/** The value is not in the message, because it is often a credential. */
function assertHeaders(headers: Record<string, unknown>): void {
    for (const [name, value] of Object.entries(headers)) {
        if (!/^[!#$%&'*+.^_`|~\w-]{1,256}$/.test(name)) {
            throw invalidArgument("tsa.headers has a name that HTTP does not allow");
        }
        if (typeof value !== "string" || /[^\t\x20-\x7e\x80-\xff]/.test(value.trim())) {
            throw invalidArgument(
                `tsa.headers has a value for "${name}" that is no text, or that HTTP does not allow`
            );
        }
    }
}

/** Refuses settings that cannot work, before anything is prepared or sent. */
export function assertUsableTsa(tsa: TSAConfig): void {
    // Plain JavaScript callers can pass anything.
    const { url, hashAlgorithm, policy, headers } = (tsa as Partial<TSAConfig> | undefined) ?? {};
    if (typeof url !== "string") {
        throw invalidArgument("tsa must be an object with the url of a TSA");
    }
    assertTsaUrl(tsa);
    if (hashAlgorithm !== undefined) assertHashAlgorithm(hashAlgorithm);
    if (policy !== undefined) assertPolicy(policy, "tsa.policy");
    if (headers !== undefined) assertHeaders(headers);
}
