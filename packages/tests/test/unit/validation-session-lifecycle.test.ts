import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ValidationSession } from "../../../core/src/pki/validation-session.js";
import { InMemoryValidationCache } from "../../../core/src/pki/fetchers/memory-cache.js";
import type { RevocationDataFetcher } from "../../../core/src/pki/validation-types.js";
import * as certUtils from "../../../core/src/pki/cert-utils.js";
import * as ocspUtils from "../../../core/src/pki/ocsp-utils.js";
import * as ocspValidation from "../../../core/src/pki/ocsp-validation.js";
import * as crlValidation from "../../../core/src/pki/crl-validation.js";
import { TimestampError, TimestampErrorCode } from "../../../core/src/types.js";
import { createTestCA, createTestLeaf } from "../fixtures/signed-revocation-material.js";
import { createCrlFixture, createOcspResponseCandidate } from "../fixtures/revocation-material.js";
import { deferred, pauseAfter } from "../utils/deferred.js";

const CRL_URL = "http://crl.example.com/lifecycle.crl";
const OCSP_URL = "http://ocsp.example.com/lifecycle";
const stateError = { code: TimestampErrorCode.STATE_ERROR };

describe("ValidationSession generation ownership", () => {
    let issuer: Awaited<ReturnType<typeof createTestCA>>;
    let oldLeaf: Awaited<ReturnType<typeof createTestLeaf>>;
    let newLeaf: Awaited<ReturnType<typeof createTestLeaf>>;
    let ocspLeaf: Awaited<ReturnType<typeof createTestLeaf>>;

    beforeAll(async () => {
        issuer = await createTestCA("Lifecycle CA");
        oldLeaf = await createTestLeaf(issuer, { serial: 101, crlUrls: [CRL_URL] });
        newLeaf = await createTestLeaf(issuer, {
            serial: 102,
            keys: oldLeaf.keys,
            crlUrls: [CRL_URL],
        });
        ocspLeaf = await createTestLeaf(issuer, {
            serial: 103,
            keys: oldLeaf.keys,
            ocspUrl: OCSP_URL,
        });
    });

    afterEach(() => vi.restoreAllMocks());

    for (const oldFinishesFirst of [true, false]) {
        for (const dependencyRejects of [false, true]) {
            it(`reset isolates old ${dependencyRejects ? "rejection" : "evidence"} completing ${oldFinishesFirst ? "before" : "after"} a fresh run`, async () => {
                const oldResponse = deferred<Uint8Array>();
                const newResponse = deferred<Uint8Array>();
                const oldEntered = deferred<undefined>();
                const newEntered = deferred<undefined>();
                let calls = 0;
                const fetcher: RevocationDataFetcher = {
                    fetchOCSP: () => Promise.reject(new Error("Unexpected OCSP")),
                    fetchCRL: () => {
                        if (++calls === 1) {
                            oldEntered.resolve(undefined);
                            return oldResponse.promise;
                        }
                        newEntered.resolve(undefined);
                        return newResponse.promise;
                    },
                };
                const cache = new InMemoryValidationCache();
                const session = new ValidationSession({ fetcher, cache });
                session.queueCertificate(oldLeaf.cert, { issuer: issuer.cert });
                const oldRun = session.validateAll().catch((error: unknown) => error);
                await oldEntered.promise;
                session.dispose();
                expect(session.exportLTVData()).toEqual({
                    certificates: [],
                    crls: [],
                    ocspResponses: [],
                });
                session.queueCertificate(newLeaf.cert, { issuer: issuer.cert });
                const newRun = session.validateAll();
                await newEntered.promise;

                const oldBytes = createCrlFixture({ crlNumber: 10 });
                const newBytes = createCrlFixture({ crlNumber: 20 });
                const resumeOld = async () => {
                    if (dependencyRejects) oldResponse.reject(new Error("late fetch failure"));
                    else oldResponse.resolve(oldBytes);
                    const error = await oldRun;
                    expect(error).toBeInstanceOf(TimestampError);
                    expect(error).toMatchObject(stateError);
                };
                if (oldFinishesFirst) {
                    await resumeOld();
                    expect(session.getState()).toBe("validating");
                    expect(() => session.getResults()).toThrow(TimestampError);
                    expect(session.exportLTVData().certificates).toEqual([]);
                    expect(cache.getCRL(CRL_URL)).toBeNull();
                }
                newResponse.resolve(newBytes);
                const results = await newRun;
                if (!oldFinishesFirst) await resumeOld();

                expect(session.getState()).toBe("completed");
                expect(results).toHaveLength(1);
                expect(results[0]?.cert).toBe(newLeaf.cert);
                expect(session.getResults()).toEqual(results);
                expect(session.getResultForCert(oldLeaf.cert)).toBeUndefined();
                expect(session.exportLTVData().crls).toEqual([newBytes]);
                expect(cache.getCRL(CRL_URL)).toEqual(newBytes);
            });
        }
    }

    for (const phase of [
        "issuer verification",
        "OCSP request",
        "OCSP verdict",
        "CRL verdict",
    ] as const) {
        it(`reset prevents stale publication and later work after ${phase}`, async () => {
            const ocsp = createOcspResponseCandidate("good");
            const crl = createCrlFixture();
            const fetched: string[] = [];
            const fetcher: RevocationDataFetcher = {
                fetchOCSP: (url) => {
                    fetched.push(url);
                    return Promise.resolve(ocsp);
                },
                fetchCRL: (url) => {
                    fetched.push(url);
                    return Promise.resolve(crl);
                },
            };
            const session = new ValidationSession({ fetcher });
            session.queueCertificate(phase === "CRL verdict" ? oldLeaf.cert : ocspLeaf.cert, {
                issuer: issuer.cert,
            });
            let boundary;
            if (phase === "issuer verification") {
                boundary = pauseAfter(certUtils.verifyIssuance);
                vi.spyOn(certUtils, "verifyIssuance").mockImplementationOnce(boundary.run);
            } else if (phase === "OCSP request") {
                boundary = pauseAfter(ocspUtils.createOCSPRequest);
                vi.spyOn(ocspUtils, "createOCSPRequest").mockImplementationOnce(boundary.run);
            } else if (phase === "OCSP verdict") {
                boundary = pauseAfter(ocspValidation.validateOCSPEvidence);
                vi.spyOn(ocspValidation, "validateOCSPEvidence").mockImplementationOnce(
                    boundary.run
                );
            } else {
                boundary = pauseAfter(crlValidation.validateCRLEvidence);
                vi.spyOn(crlValidation, "validateCRLEvidence").mockImplementationOnce(boundary.run);
            }
            const oldRun = session.validateAll().catch((error: unknown) => error);
            await boundary.entered;
            const fetchedAtReset = [...fetched];
            session.dispose();
            session.queueCertificate(issuer.cert);
            const freshResults = await session.validateAll();
            boundary.resume.resolve(undefined);

            expect(await oldRun).toMatchObject(stateError);
            expect(fetched).toEqual(fetchedAtReset);
            expect(session.getResults()).toEqual(freshResults);
            expect(freshResults).toHaveLength(1);
            expect(freshResults[0]?.cert).toBe(issuer.cert);
            expect(session.exportLTVData().crls).toEqual([]);
            expect(session.exportLTVData().ocspResponses).toEqual([]);
        });
    }

    it("preserves incremental export of completed certificates while a later one waits", async () => {
        const next = deferred<Uint8Array>();
        const entered = deferred<undefined>();
        const session = new ValidationSession({
            fetcher: {
                fetchOCSP: () => Promise.reject(new Error("Unexpected OCSP")),
                fetchCRL: () => {
                    entered.resolve(undefined);
                    return next.promise;
                },
            },
        });
        session.queueCertificate(issuer.cert);
        session.queueCertificate(oldLeaf.cert, { issuer: issuer.cert });
        const pending = session.validateAll();
        await entered.promise;
        const issuerBytes = new Uint8Array(issuer.cert.toSchema().toBER(false));
        expect(session.getState()).toBe("validating");
        expect(() => session.getResults()).toThrow(TimestampError);
        expect(session.exportLTVData()).toEqual({
            certificates: [issuerBytes],
            crls: [],
            ocspResponses: [],
        });
        next.resolve(createCrlFixture());
        expect(await pending).toHaveLength(2);
    });
});
