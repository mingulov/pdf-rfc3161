import { TimestampError, TimestampErrorCode } from "../types.js";

/**
 * Returns `crypto.subtle`, which every hash and signature check needs. Browsers
 * offer it only to pages from HTTPS or localhost. Without this check, a good
 * document would be reported as failing there.
 */
export function subtleCrypto(): SubtleCrypto {
    const { subtle } = (globalThis.crypto as Crypto | undefined) ?? {};
    // Browsers leave it out, whatever the type says.
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
    if (subtle === undefined || subtle === null) {
        throw new TimestampError(
            TimestampErrorCode.STATE_ERROR,
            "crypto.subtle is not available. Browsers offer it only to pages that are loaded over HTTPS or from localhost"
        );
    }
    return subtle;
}
