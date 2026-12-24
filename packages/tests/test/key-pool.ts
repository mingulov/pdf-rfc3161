import { webcrypto } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const KEY_COUNT = 16;

/**
 * Creates the RSA keys of all tests once per run. Creating one takes about
 * 55 ms of CPU time, and the suite asks for several hundred.
 */
export default async function setup(): Promise<() => void> {
    const pairs = await Promise.all(
        Array.from({ length: KEY_COUNT }, async () => {
            const pair = await webcrypto.subtle.generateKey(
                {
                    name: "RSASSA-PKCS1-v1_5",
                    modulusLength: 2048,
                    publicExponent: new Uint8Array([1, 0, 1]),
                    hash: "SHA-256",
                },
                true,
                ["sign", "verify"]
            );
            const [pkcs8, spki] = await Promise.all([
                webcrypto.subtle.exportKey("pkcs8", pair.privateKey),
                webcrypto.subtle.exportKey("spki", pair.publicKey),
            ]);
            return {
                pkcs8: Buffer.from(pkcs8).toString("base64"),
                spki: Buffer.from(spki).toString("base64"),
            };
        })
    );
    const directory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-keys-"));
    const file = join(directory, "keys.json");
    writeFileSync(file, JSON.stringify(pairs), { mode: 0o600 });
    process.env.PDF_RFC3161_TEST_KEYS = file;
    return () => {
        rmSync(directory, { recursive: true, force: true });
    };
}
