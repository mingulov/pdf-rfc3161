import { afterEach, describe, expect, it, vi } from "vitest";
import { PDFDocument } from "pdf-lib-incremental-save";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { TimestampSession } from "../../../core/src/session.js";
import * as prepareModule from "../../../core/src/pdf/prepare.js";
import * as validationModule from "../../../core/src/tsa/token-validation.js";
import * as ltvModule from "../../../core/src/pdf/ltv.js";
import { PlaceholderTooSmallError } from "../../../core/src/pdf/embed.js";
import { extractTimestamps, verifyTimestamp } from "../../../core/src/pdf/extract.js";
import { TimestampError, TimestampErrorCode } from "../../../core/src/types.js";
import type { TimestampRequestOptions } from "../../../core/src/types.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { pauseAfter } from "../utils/deferred.js";

async function createSession(enableLTV = false): Promise<TimestampSession> {
    const document = await PDFDocument.create();
    document.addPage([100, 100]);
    return new TimestampSession(await document.save(), { enableLTV });
}

async function expectValidPdf(pdf: Uint8Array): Promise<void> {
    const timestamps = await extractTimestamps(pdf);
    expect(timestamps).toHaveLength(1);
    const [timestamp] = timestamps;
    if (!timestamp) throw new Error("Missing timestamp");
    // Verify the artifact's own ByteRange, message imprint and real CMS signature.
    const verified = await verifyTimestamp(timestamp, { pdf });
    expect(verified.verificationError).toBeUndefined();
    expect(verified.verified).toBe(true);
}

async function tokenFor(session: TimestampSession): Promise<Uint8Array> {
    const request = (await session.createTimestampRequest()).request;
    return (await createRFC3161TokenFixtureFromRequest(request)).input;
}

const stateError = { code: TimestampErrorCode.STATE_ERROR };

describe("TimestampSession same-instance lifecycle ownership", () => {
    afterEach(() => vi.restoreAllMocks());

    it("rejects resize/reprepare during embed and returns a PDF bound to its own bytes", async () => {
        const session = await createSession();
        const token = await tokenFor(session);
        const boundary = pauseAfter(validationModule.validateTimestampToken);
        vi.spyOn(validationModule, "validateTimestampToken").mockImplementationOnce(boundary.run);
        const pending = session.embedTimestampToken(token);
        await boundary.entered;

        let mutationError: unknown;
        try {
            session.setSignatureSize(32768);
            await session.createTimestampRequest();
        } catch (error) {
            mutationError = error;
        }
        boundary.resume.resolve(undefined);
        const pdf = await pending;

        await expectValidPdf(pdf);
        expect(mutationError).toBeInstanceOf(TimestampError);
        expect(mutationError).toMatchObject(stateError);
    });

    it("rejects request/request, request/embed and setters while preparation is pending", async () => {
        const session = await createSession();
        const boundary = pauseAfter(prepareModule.preparePdfForTimestamp);
        vi.spyOn(prepareModule, "preparePdfForTimestamp").mockImplementationOnce(boundary.run);
        const pending = session.createTimestampRequest();
        await boundary.entered;

        const errors = await Promise.all([
            session.createTimestampRequest().catch((error: unknown) => error),
            session.embedTimestampToken(new Uint8Array()).catch((error: unknown) => error),
        ]);
        let setterError: unknown;
        try {
            session.setSignatureSize(16384);
        } catch (error) {
            setterError = error;
        }
        boundary.resume.resolve(undefined);
        await pending;

        for (const error of [...errors, setterError]) {
            expect(error).toBeInstanceOf(TimestampError);
            expect(error).toMatchObject(stateError);
        }
        // Completion releases ownership for legitimate sequential request retries.
        const token = await tokenFor(session);
        await expectValidPdf(await session.embedTimestampToken(token));
    });

    it("rejects embed/embed and embed/request while CMS validation is pending", async () => {
        const session = await createSession();
        const token = await tokenFor(session);
        const boundary = pauseAfter(validationModule.validateTimestampToken);
        vi.spyOn(validationModule, "validateTimestampToken").mockImplementationOnce(boundary.run);
        const pending = session.embedTimestampToken(token);
        await boundary.entered;
        const errors = await Promise.all([
            session.embedTimestampToken(token).catch((error: unknown) => error),
            session.createTimestampRequest().catch((error: unknown) => error),
        ]);
        boundary.resume.resolve(undefined);
        await expectValidPdf(await pending);
        for (const error of errors) {
            expect(error).toBeInstanceOf(TimestampError);
            expect(error).toMatchObject(stateError);
        }
        session.setSignatureSize(16384);
        await expectValidPdf(await session.embedTimestampToken(await tokenFor(session)));
    });

    for (const phase of ["preparation", "hashing", "CMS", "LTV", "DSS"] as const) {
        for (const dependencyRejects of [false, true]) {
            it(`disposal invalidates pending ${phase} when the dependency ${dependencyRejects ? "rejects" : "resolves"}`, async () => {
                const session = await createSession(phase === "LTV" || phase === "DSS");
                const token =
                    phase === "preparation" || phase === "hashing"
                        ? undefined
                        : await tokenFor(session);
                let boundary;
                if (phase === "preparation") {
                    boundary = pauseAfter(prepareModule.preparePdfForTimestamp);
                    vi.spyOn(prepareModule, "preparePdfForTimestamp").mockImplementationOnce(
                        boundary.run
                    );
                } else if (phase === "hashing") {
                    boundary = pauseAfter(crypto.subtle.digest.bind(crypto.subtle));
                    vi.spyOn(crypto.subtle, "digest").mockImplementationOnce(boundary.run);
                } else if (phase === "CMS") {
                    boundary = pauseAfter(validationModule.validateTimestampToken);
                    vi.spyOn(validationModule, "validateTimestampToken").mockImplementationOnce(
                        boundary.run
                    );
                } else if (phase === "LTV") {
                    boundary = pauseAfter(ltvModule.completeLTVData);
                    vi.spyOn(ltvModule, "completeLTVData").mockImplementationOnce(boundary.run);
                } else {
                    boundary = pauseAfter(ltvModule.addDSS);
                    vi.spyOn(ltvModule, "addDSS").mockImplementationOnce(boundary.run);
                }
                const pending = (
                    token ? session.embedTimestampToken(token) : session.createTimestampRequest()
                ).catch((error: unknown) => error);
                await boundary.entered;
                session.dispose();
                session.dispose();
                if (dependencyRejects) boundary.resume.reject(new Error("late dependency failure"));
                else boundary.resume.resolve(undefined);

                const error = await pending;
                expect(error).toBeInstanceOf(TimestampError);
                expect(error).toMatchObject(stateError);
                expect(session.getLTVErrors()).toEqual([]);
                await expect(session.createTimestampRequest()).rejects.toMatchObject(stateError);
                await expect(session.embedTimestampToken(new Uint8Array())).rejects.toMatchObject(
                    stateError
                );
                expect(() => session.setSignatureSize(8192)).toThrow(TimestampError);
                expect(() => session.signatureSize).not.toThrow();
            });
        }
    }

    it("captures request policy and options before preparation and hashing yield", async () => {
        const session = await createSession();
        const options: TimestampRequestOptions = {
            policy: "1.2.3.4.5",
            hashAlgorithm: "SHA-256",
            requestCertificate: true,
        };
        const preparation = pauseAfter(prepareModule.preparePdfForTimestamp);
        vi.spyOn(prepareModule, "preparePdfForTimestamp").mockImplementationOnce(preparation.run);
        const hashing = pauseAfter(crypto.subtle.digest.bind(crypto.subtle));
        vi.spyOn(crypto.subtle, "digest").mockImplementationOnce(hashing.run);
        const pending = session.createTimestampRequest(options);
        await preparation.entered;
        options.hashAlgorithm = "SHA-512";
        options.requestCertificate = false;
        preparation.resume.resolve(undefined);
        await hashing.entered;
        options.policy = "1.2.3.4.6";
        hashing.resume.resolve(undefined);
        const { request } = await pending;
        const parsed = new pkijs.TimeStampReq({
            schema: asn1js.fromBER(request.slice().buffer).result,
        });
        expect(parsed.reqPolicy).toBe("1.2.3.4.5");
        expect(parsed.certReq).toBe(true);
        expect(parsed.messageImprint.hashAlgorithm.algorithmId).toBe("2.16.840.1.101.3.4.2.1");
        const fixture = await createRFC3161TokenFixtureFromRequest(request);
        // The original policy is used in the TSQ and its saved response binding.
        await expectValidPdf(await session.embedTimestampToken(fixture.input));
    });

    it("preserves admitted embed diagnostics when an overlapping embed is rejected", async () => {
        const session = await createSession(true);
        const token = await tokenFor(session);
        const complete = ltvModule.completeLTVData;
        vi.spyOn(ltvModule, "completeLTVData").mockImplementationOnce(async (...args) => ({
            ...(await complete(...args)),
            errors: ["collection diagnostic"],
        }));
        const saving = pauseAfter(ltvModule.addDSS);
        vi.spyOn(ltvModule, "addDSS").mockImplementationOnce(saving.run);
        const pending = session.embedTimestampToken(token);
        await saving.entered;
        const overlapError = await session
            .embedTimestampToken(new Uint8Array())
            .catch((error: unknown) => error);
        const diagnostics = session.getLTVErrors();
        saving.resume.resolve(undefined);
        await expectValidPdf(await pending);
        expect(overlapError).toMatchObject(stateError);
        expect(diagnostics).toEqual(["collection diagnostic"]);
        expect(session.getLTVErrors()).toEqual(["collection diagnostic"]);
    });

    it("releases ownership on failed request preparation and token validation", async () => {
        const session = await createSession();
        session.setSignatureSize(-1);
        await expect(session.createTimestampRequest()).rejects.toMatchObject({
            code: TimestampErrorCode.INVALID_ARGUMENT,
        });
        session.setSignatureSize(8192);
        const token = await tokenFor(session);
        await expect(session.embedTimestampToken(new Uint8Array([0]))).rejects.toBeInstanceOf(
            TimestampError
        );
        await expectValidPdf(await session.embedTimestampToken(token));
    });

    it("releases ownership after an awaited preparation failure", async () => {
        const session = await createSession();
        const boundary = pauseAfter(prepareModule.preparePdfForTimestamp);
        vi.spyOn(prepareModule, "preparePdfForTimestamp").mockImplementationOnce(boundary.run);
        const pending = session.createTimestampRequest().catch((error: unknown) => error);
        await boundary.entered;
        const failure = new Error("preparation failed");
        boundary.resume.reject(failure);
        expect(await pending).toBe(failure);
        await expectValidPdf(await session.embedTimestampToken(await tokenFor(session)));
    });

    it("allows a larger reservation and fresh request after a token does not fit", async () => {
        const session = await createSession();
        session.setSignatureSize(256);
        const oldToken = await tokenFor(session);
        await expect(session.embedTimestampToken(oldToken)).rejects.toBeInstanceOf(
            PlaceholderTooSmallError
        );
        session.setSignatureSize(8192);
        await expect(session.embedTimestampToken(oldToken)).rejects.toMatchObject(stateError);
        const newToken = await tokenFor(session);
        await expect(session.embedTimestampToken(oldToken)).rejects.toMatchObject({
            code: TimestampErrorCode.VERIFICATION_FAILED,
        });
        await expectValidPdf(await session.embedTimestampToken(newToken));
    });

    it("allows independent sessions to prepare and embed concurrently", async () => {
        const sessions = await Promise.all([createSession(), createSession()]);
        const tokens = await Promise.all(sessions.map(tokenFor));
        const pdfs = await Promise.all(
            sessions.map((session, index) => {
                const token = tokens[index];
                if (!token) throw new Error("Missing token");
                return session.embedTimestampToken(token);
            })
        );
        await Promise.all(pdfs.map(expectValidPdf));
    });
});
