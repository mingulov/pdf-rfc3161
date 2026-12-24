import { describe, expect, it, vi } from "vitest";
import { verifyTimestamp, type VerifiableTimestamp } from "../../../core/src/pdf/extract.js";
import { TimestampError, TimestampErrorCode, type TimestampInfo } from "../../../core/src/types.js";
import type { TrustStore } from "../../../core/src/pki/trust-store.js";
import type { ParsedTimestampToken } from "../../../core/src/tsa/token-validation.js";
import { createRFC3161TokenFixture } from "../fixtures/rfc3161-token.js";

// Partial mock: every strict-parser call delegates to the real
// implementation unless a test overrides it once. Existing tests in this
// file keep exercising the production parser.
const parseStrictHolder = vi.hoisted(() => ({
    real: undefined as unknown as (bytes: Uint8Array) => unknown,
}));
const parseStrictSpy = vi.hoisted(() =>
    vi.fn((bytes: Uint8Array) => parseStrictHolder.real(bytes))
);

vi.mock(
    "../../../core/src/tsa/token-validation.js",
    async (importOriginal: <T = unknown>() => Promise<T>) => {
        const original =
            await importOriginal<typeof import("../../../core/src/tsa/token-validation.js")>();
        parseStrictHolder.real = original.parseTimestampToken as (bytes: Uint8Array) => unknown;
        return { ...original, parseTimestampToken: parseStrictSpy };
    }
);

function extracted(token: Uint8Array): VerifiableTimestamp {
    return {
        token,
        contentsValueBytes: token.slice(),
        info: {} as TimestampInfo,
        fieldName: "Timestamp",
        coversWholeDocument: true,
        verified: false,
        byteRange: [0, 0, 0, 0],
    };
}

function expectCurrentSuccess(result: VerifiableTimestamp): void {
    expect(result.verified).toBe(true);
    expect(Object.hasOwn(result, "verificationError")).toBe(false);
    expect(Object.hasOwn(result, "verificationErrorCode")).toBe(false);
    expect(result.certificates).toHaveLength(1);
    expect(result.crlCount).toBe(0);
    expect(result.ocspCount).toBe(0);
}

describe("verifyTimestamp legacy opt-outs", () => {
    it("accepts a self-consistent strict-profile token without assuming TSA trust", async () => {
        const fixture = await createRFC3161TokenFixture();
        const result = await verifyTimestamp(extracted(fixture.rawToken));

        expect(result.verified).toBe(true);
    });

    it("defaults to a critical, exclusive timestamping EKU", async () => {
        const fixture = await createRFC3161TokenFixture({ eku: "noncritical" });

        const strict = await verifyTimestamp(extracted(fixture.rawToken));
        expect(strict.verified).toBe(false);
        expect(strict.verificationError).toMatch(/critical exclusive/i);
        expect(strict.verificationErrorCode).toBe(TimestampErrorCode.VERIFICATION_FAILED);

        Object.freeze(strict);
        const legacy = await verifyTimestamp(strict, {
            requireTimestampingEKU: false,
        });
        expectCurrentSuccess(legacy);
        expect(legacy).not.toBe(strict);
        expect(strict.verified).toBe(false);
        expect(strict.verificationError).toMatch(/critical exclusive/i);
    });

    it("defaults to checking the SID-selected certificate at the token generation time", async () => {
        const fixture = await createRFC3161TokenFixture({ certificateValidity: "expired" });

        const strict = await verifyTimestamp(extracted(fixture.rawToken));
        expect(strict.verified).toBe(false);
        expect(strict.verificationError).toMatch(/not valid at genTime/i);
        expect(strict.verificationErrorCode).toBe(TimestampErrorCode.VERIFICATION_FAILED);

        Object.freeze(strict);
        const legacy = await verifyTimestamp(strict, {
            requireCertValidAtGenTime: false,
        });
        expectCurrentSuccess(legacy);
        expect(legacy).not.toBe(strict);
        expect(strict.verified).toBe(false);
        expect(strict.verificationError).toMatch(/not valid at genTime/i);
    });

    it("allows both post-embed historical opt-outs together without weakening the embed gate", async () => {
        const fixture = await createRFC3161TokenFixture({
            eku: "noncritical",
            certificateValidity: "expired",
        });
        const result = await verifyTimestamp(extracted(fixture.rawToken), {
            requireTimestampingEKU: false,
            requireCertValidAtGenTime: false,
        });

        expect(result.verified).toBe(true);
    });

    it("codes a token with no genTime as VERIFICATION_FAILED", async () => {
        const fixture = await createRFC3161TokenFixture();
        parseStrictSpy.mockImplementationOnce((bytes: Uint8Array) => {
            const parsed = parseStrictHolder.real(bytes) as ParsedTimestampToken;
            return {
                ...parsed,
                info: { ...parsed.info, genTime: "not-a-date" as unknown as Date },
            };
        });

        const result = await verifyTimestamp(extracted(fixture.rawToken));

        expect(result.verified).toBe(false);
        expect(result.verificationError).toMatch(/no genTime/);
        expect(result.verificationErrorCode).toBe(TimestampErrorCode.VERIFICATION_FAILED);
    });

    it("maps a TimestampError thrown inside verification to its own code", async () => {
        const fixture = await createRFC3161TokenFixture();
        const store = {
            addCertificate: () => undefined,
            verifyChain: async () => {
                throw new TimestampError(TimestampErrorCode.TSA_ERROR, "boom-tsa");
            },
        } as TrustStore;

        const result = await verifyTimestamp(extracted(fixture.rawToken), {
            trustStore: store,
        });

        expect(result.verified).toBe(false);
        expect(result.verificationError).toBe("boom-tsa");
        expect(result.verificationErrorCode).toBe(TimestampErrorCode.TSA_ERROR);
    });

    it("replaces trust verdicts on frozen returned results as trust policy changes", async () => {
        const fixture = await createRFC3161TokenFixture();
        const deniedStore: TrustStore = {
            addCertificate: () => undefined,
            verifyChain: () => Promise.resolve(false),
        };
        const allowedStore: TrustStore = {
            addCertificate: () => undefined,
            verifyChain: () => Promise.resolve(true),
        };
        const denied = Object.freeze(
            await verifyTimestamp(extracted(fixture.rawToken), { trustStore: deniedStore })
        );
        expect(denied.verified).toBe(false);
        expect(denied.verificationError).toBe("Certificate chain not trusted");

        const allowed = Object.freeze(await verifyTimestamp(denied, { trustStore: allowedStore }));
        expectCurrentSuccess(allowed);
        const deniedAgain = await verifyTimestamp(allowed, { trustStore: deniedStore });
        expect(deniedAgain.verified).toBe(false);
        expect(deniedAgain.verificationError).toBe("Certificate chain not trusted");
        expect(deniedAgain.verificationErrorCode).toBe(TimestampErrorCode.VERIFICATION_FAILED);
        expect(deniedAgain.certificates).toHaveLength(1);
        expect(Object.hasOwn(deniedAgain, "crlCount")).toBe(false);
        expect(Object.hasOwn(deniedAgain, "ocspCount")).toBe(false);
        expectCurrentSuccess(allowed);
        expect(denied.verificationError).toBe("Certificate chain not trusted");
    });

    it("replaces ESS verdicts and removes prior evidence when strict policy rejects", async () => {
        const fixture = await createRFC3161TokenFixture({ ess: "missing" });
        const relaxed = Object.freeze(await verifyTimestamp(extracted(fixture.rawToken)));
        expectCurrentSuccess(relaxed);

        const strict = Object.freeze(await verifyTimestamp(relaxed, { strictESSValidation: true }));
        expect(strict.verified).toBe(false);
        expect(strict.verificationError).toMatch(/ESS|signing.certificate/i);
        expect(strict.verificationErrorCode).toBe(TimestampErrorCode.VERIFICATION_FAILED);
        for (const key of ["certificates", "crlCount", "ocspCount"]) {
            expect(Object.hasOwn(strict, key)).toBe(false);
        }
        expectCurrentSuccess(relaxed);
        expectCurrentSuccess(await verifyTimestamp(strict, { strictESSValidation: false }));
    });

    it("reports the current parsed token info on a later failure after token replacement", async () => {
        const firstFixture = await createRFC3161TokenFixture();
        const currentFixture = await createRFC3161TokenFixture({
            policy: "1.2.3.4.9",
            hashAlgorithm: "SHA-512",
            certificates: "decoyFirst",
            eku: "noncritical",
        });
        const input = await verifyTimestamp(extracted(firstFixture.rawToken));
        input.token = currentFixture.rawToken.slice();
        Object.freeze(input.info);
        Object.freeze(input);

        const failed = await verifyTimestamp(input);
        expect(failed.verified).toBe(false);
        expect(failed.verificationError).toMatch(/critical exclusive/i);
        expect(failed.info.policy).toBe("1.2.3.4.9");
        expect(failed.info.hashAlgorithm).toBe("SHA-512");
        expect(failed.certificates).toHaveLength(2);
        expect(failed.certificates).not.toBe(input.certificates);
        expect(Object.hasOwn(failed, "crlCount")).toBe(false);
        expect(Object.hasOwn(failed, "ocspCount")).toBe(false);
        expect(input.info.policy).not.toBe("1.2.3.4.9");
        expect(input.certificates).toHaveLength(1);
        expect(input.verified).toBe(true);
    });

    it("keeps current parsed info when a replacement token fails the CMS/ESS stage", async () => {
        const firstFixture = await createRFC3161TokenFixture();
        const currentFixture = await createRFC3161TokenFixture({
            policy: "1.2.3.4.10",
            ess: "missing",
        });
        const input = await verifyTimestamp(extracted(firstFixture.rawToken));
        input.token = currentFixture.rawToken.slice();
        Object.freeze(input);

        const failed = await verifyTimestamp(input, { strictESSValidation: true });
        expect(failed.verified).toBe(false);
        expect(failed.info.policy).toBe("1.2.3.4.10");
        expect(failed.info).not.toBe(input.info);
        for (const key of ["certificates", "crlCount", "ocspCount"]) {
            expect(Object.hasOwn(failed, key)).toBe(false);
        }
    });

    it("drops old certificate/count evidence when parsing a reused result fails", async () => {
        const fixture = await createRFC3161TokenFixture();
        const input = await verifyTimestamp(extracted(fixture.rawToken));
        input.token = new Uint8Array([0x30, 0x01]);
        Object.freeze(input);

        const failed = await verifyTimestamp(input);
        expect(failed.verified).toBe(false);
        expect(failed.verificationErrorCode).toBe(TimestampErrorCode.INVALID_RESPONSE);
        expect(failed.verificationError).toBeTruthy();
        expect(failed.info).toBe(input.info);
        for (const key of ["certificates", "crlCount", "ocspCount"]) {
            expect(Object.hasOwn(failed, key)).toBe(false);
        }
        expectCurrentSuccess(input);
    });
});
