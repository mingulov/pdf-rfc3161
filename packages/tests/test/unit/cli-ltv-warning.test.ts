import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

describe("CLI timestamp without the requested LTV data", () => {
    let directory: string;
    let failSecondRequest: boolean;
    let changeCertificate: boolean;

    async function run(...flags: string[]): Promise<string> {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
        vi.spyOn(console, "log").mockImplementation(() => undefined);
        const input = join(directory, "in.pdf");
        writeFileSync(input, await makeInput(true));
        const { program } = await import("../../../cli/src/cli");
        await program.parseAsync([
            "node",
            "pdf-rfc3161",
            "timestamp",
            "https://timestamp.mock.test",
            input,
            join(directory, "out.pdf"),
            "--retry",
            "0",
            ...flags,
        ]);
        return warn.mock.calls.flat().join("\n");
    }

    beforeEach(() => {
        vi.resetModules();
        directory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-cli-ltv-"));
        failSecondRequest = false;
        changeCertificate = false;
        let requests = 0;
        vi.stubGlobal(
            "fetch",
            vi.fn(async (_url: string, init: { body: ArrayBuffer }) => {
                requests++;
                if (failSecondRequest && requests > 1) {
                    return new Response("busy", { status: 500 });
                }
                const { response } = await createRFC3161TokenFixtureFromRequest(
                    new Uint8Array(init.body),
                    {
                        form: "response",
                        ...(changeCertificate &&
                            requests > 1 && {
                                signerValidityDates: {
                                    notBefore: "2020-01-01T00:00:00Z",
                                    notAfter: "2035-01-01T00:00:00Z",
                                },
                            }),
                    }
                );
                return new Response(new Uint8Array(response).buffer, {
                    headers: { "content-type": "application/timestamp-reply" },
                });
            })
        );
    });
    afterEach(() => {
        rmSync(directory, { recursive: true, force: true });
        vi.unstubAllEnvs();
        vi.unstubAllGlobals();
        vi.restoreAllMocks();
    });

    it("warns when the second TSA request failed", async () => {
        failSecondRequest = true;
        expect(await run("--ltv")).toContain("WARNING: LTV data was not embedded: ");
    });

    it("warns about a certificate change although LTV data was embedded", async () => {
        changeCertificate = true;
        expect(await run("--ltv")).toContain("WARNING: The TSA sent other certificates");
    });

    it("stays quiet when the LTV data was embedded", async () => {
        expect(await run("--ltv")).toBe("");
        expect(fetch).toHaveBeenCalledTimes(2);
    });

    // Scripts for 0.2.0 to 0.4.4 may still name --no-ltv.
    it.each([[[]], [["--no-ltv"]]])("asks the TSA once with %j", async (flags) => {
        expect(await run(...flags)).toBe("");
        expect(fetch).toHaveBeenCalledTimes(1);
    });
});
