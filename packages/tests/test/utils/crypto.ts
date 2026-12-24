import { readFileSync } from "node:fs";
import * as pkijs from "pkijs";

const _webcrypto = await import("crypto").then((m) => m.webcrypto);

export const cryptoEngine = new (pkijs.CryptoEngine as pkijs.CryptoEngineConstructor)({
    name: "test",
    crypto: _webcrypto as unknown as Crypto,
});

pkijs.setEngine("test", cryptoEngine);

// Written once per run by test/key-pool.ts. Scripts outside vitest have no
// pool and create their own keys.
const keyFile = process.env.PDF_RFC3161_TEST_KEYS;
const keyPool = (
    keyFile === undefined ? [] : JSON.parse(readFileSync(keyFile, "utf8"))
) as { pkcs8: string; spki: string }[];
let nextKey = 0;

/** Up to 16 calls in one test file return different keys. */
export async function generateRSAKeyPair(): Promise<{
    publicKey: CryptoKey;
    privateKey: CryptoKey;
}> {
    const pooled = keyPool[nextKey++ % keyPool.length];
    if (pooled !== undefined) {
        const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
        const [privateKey, publicKey] = await Promise.all([
            _webcrypto.subtle.importKey(
                "pkcs8",
                Buffer.from(pooled.pkcs8, "base64"),
                algorithm,
                true,
                ["sign"]
            ),
            _webcrypto.subtle.importKey(
                "spki",
                Buffer.from(pooled.spki, "base64"),
                algorithm,
                true,
                ["verify"]
            ),
        ]);
        return { privateKey, publicKey } as unknown as {
            publicKey: CryptoKey;
            privateKey: CryptoKey;
        };
    }
    return _webcrypto.subtle.generateKey(
        {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
            hash: { name: "SHA-256" },
        },
        true,
        ["sign", "verify"]
    ) as unknown as { publicKey: CryptoKey; privateKey: CryptoKey };
}

export async function importKeyForCertificate(key: CryptoKey): Promise<pkijs.PublicKeyInfo> {
    const pkijsKey = new pkijs.PublicKeyInfo();
    await pkijsKey.importKey(key);
    return pkijsKey;
}
