import { test, expect, type Route } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { inspectPdfTimestamps } from "pdf-rfc3161";
import {
    createLocalTsa,
    createTimestampResponse,
    type LocalTsaConfiguration,
} from "../../../tests/scripts/local-tsa-fixture";

// The manual LTV tab ships AI Moda as its default TSA and shows the
// automatic-fetch button for it. Intercepting that URL keeps this journey
// offline and deterministic while driving the real UI path.
const AIMODA_TSA_URL = "https://rfc3161.ai.moda/tsa";
const CORS_HEADERS = {
    "access-control-allow-headers": "content-type",
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-origin": "http://127.0.0.1:5173",
};
const SHA256_OID = "2.16.840.1.101.3.4.2.1";

/** The TSA receives a message imprint, never the PDF. */
function assertTsqShape(body: Buffer): void {
    expect(body.length).toBeLessThan(1024);
    expect(body.includes(Buffer.from("%PDF"))).toBe(false);
    const parsed = asn1js.fromBER(new Uint8Array(body).buffer as ArrayBuffer);
    expect(parsed.offset).toBe(body.length);
    const tsq = new pkijs.TimeStampReq({ schema: parsed.result });
    expect(tsq.messageImprint.hashAlgorithm.algorithmId).toBe(SHA256_OID);
    expect(tsq.messageImprint.hashedMessage.valueBlock.valueHexView.byteLength).toBe(32);
    expect(tsq.nonce).toBeDefined();
}

/**
 * The signed PDF extends the original bytes. Its LTV data comes before the
 * timestamp: Acrobat shows a timestamp as invalid if anything follows it.
 */
async function assertSignedPdf(
    originalPath: string,
    signedPath: string,
    dss: { certs: number; crls: number; ocsps: number }
): Promise<void> {
    const original = readFileSync(originalPath);
    const signed = readFileSync(signedPath);
    expect(signed.subarray(0, original.length).equals(original)).toBe(true);
    const inspection = await inspectPdfTimestamps(new Uint8Array(signed));
    expect(inspection.unreadable).toEqual([]);
    expect(inspection.timestamps).toHaveLength(1);
    expect(inspection.timestamps[0]).toMatchObject({ verified: true, coversWholeDocument: true });
    expect(inspection.dss).toMatchObject(dss);
}

/** An empty CRL of the test CA in DER. */
function createCrl(directory: string, { rootCert, rootKey }: LocalTsaConfiguration): string {
    const ca = join(directory, "crl-ca");
    mkdirSync(ca);
    writeFileSync(join(ca, "index.txt"), "");
    writeFileSync(join(ca, "crlnumber"), "1000\n");
    writeFileSync(
        join(ca, "ca.cnf"),
        `[ca]\ndefault_ca = test\n[test]\ndatabase = ${ca}/index.txt\n` +
            `crlnumber = ${ca}/crlnumber\ncertificate = ${rootCert}\nprivate_key = ${rootKey}\n` +
            "default_md = sha256\ndefault_crl_days = 7\n"
    );
    const run = (args: string[]) => {
        const { status, stderr } = spawnSync("openssl", args, { encoding: "utf8" });
        expect(status, stderr).toBe(0);
    };
    run(["ca", "-gencrl", "-config", join(ca, "ca.cnf"), "-out", join(ca, "crl.pem")]);
    run(["crl", "-in", join(ca, "crl.pem"), "-outform", "DER", "-out", join(ca, "crl.der")]);
    return join(ca, "crl.der");
}

test.describe("Manual LTV Flow", () => {
    test("should go through the manual LTV timestamping process", async ({ page }) => {
        // Fully offline: the downloaded TSQ is signed by the local TSA
        // fixture instead of a public server, so this journey is
        // deterministic and uses per-test temporary paths only.
        const workDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-demo-manual-"));
        const tsaDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-demo-manual-tsa-"));
        try {
            const crlUrl = "http://crl.test.invalid/ca.crl";
            const localTsa = createLocalTsa(tsaDirectory, { crlUrl });

            await page.goto("/");
            await page.getByTestId("tab-manual-ltv").click();

            const filePath = resolve("test.pdf");
            await page.setInputFiles('input[type="file"]', filePath);
            await page.getByTestId("btn-generate-tsq").click();

            // Replaces the curl command: download the request, upload the response.
            const requests: Buffer[] = [];
            const answerRequest = async (step: string) => {
                const panel = page.getByTestId(step);
                await expect(panel).toBeVisible({ timeout: 15000 });
                expect(await panel.locator(".code").textContent()).toContain("curl");
                const [download] = await Promise.all([
                    page.waitForEvent("download"),
                    panel.getByTestId("btn-download-tsq").click(),
                ]);
                const requestPath = join(workDirectory, `${step}.tsq`);
                await download.saveAs(requestPath);
                const request = readFileSync(requestPath);
                assertTsqShape(request);
                requests.push(request);
                const responsePath = join(workDirectory, `${step}.tsr`);
                writeFileSync(
                    responsePath,
                    createTimestampResponse(tsaDirectory, localTsa.config, request)
                );
                await panel.locator('input[type="file"]').setInputFiles(responsePath);
            };

            // The first response only tells the certificates of the TSA.
            await answerRequest("ltv-step-2");

            // Its certificate names one CRL.
            const needed = page.getByTestId("needed-file");
            await expect(needed).toHaveCount(1, { timeout: 15000 });
            await expect(needed).toContainText(crlUrl);
            await needed
                .locator('input[type="file"]')
                .setInputFiles(createCrl(tsaDirectory, localTsa));
            await expect(needed).toContainText("Uploaded");
            await page.getByTestId("btn-add-ltv").click();

            // The second response is the timestamp of the PDF with the LTV data.
            await answerRequest("ltv-step-4");
            await expect(page.getByTestId("ltv-success-message")).toBeVisible();
            await expect(page.getByTestId("ltv-gaps")).toHaveCount(0);
            expect(requests[0]?.equals(requests[1] ?? Buffer.alloc(0))).toBe(false);

            const [finalDownload] = await Promise.all([
                page.waitForEvent("download"),
                page.getByTestId("btn-download-final-ltv").click(),
            ]);
            const finalPdfPath = join(workDirectory, "final.pdf");
            await finalDownload.saveAs(finalPdfPath);
            await assertSignedPdf(filePath, finalPdfPath, { crls: 1, ocsps: 0, certs: 2 });

            // The validator names the certificate that signed, not the first one.
            await page.getByTestId("tab-verify").click();
            await page.setInputFiles('input[type="file"]', finalPdfPath);
            await expect(page.getByTestId("signer")).toHaveText("Offline PAdES Test TSA");
            await expect(page.getByTestId("dss-section")).toBeVisible();
            await expect(page.getByTestId("later-changes")).toHaveCount(0);
        } finally {
            rmSync(workDirectory, { force: true, recursive: true });
            rmSync(tsaDirectory, { force: true, recursive: true });
        }
    });

    test("should complete the manual LTV flow against the offline TSA fixture", async ({
        page,
    }) => {
        const tsaDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-demo-manual-tsa-"));
        const workDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-demo-manual-"));
        let handleTsaRequest: ((route: Route) => Promise<void>) | undefined;
        const capturedTsq: Buffer[] = [];

        try {
            const localTsa = createLocalTsa(tsaDirectory);
            const routeHandler = async (route: Route) => {
                const request = route.request();
                if (request.method() === "OPTIONS") {
                    await route.fulfill({ status: 204, headers: CORS_HEADERS });
                    return;
                }
                if (request.method() !== "POST") {
                    await route.abort();
                    throw new Error(`Unexpected TSA method: ${request.method()}`);
                }
                const requestBody = request.postDataBuffer();
                if (requestBody === null) {
                    await route.abort();
                    throw new Error("TSA request body is missing");
                }
                capturedTsq.push(requestBody);
                try {
                    const response = createTimestampResponse(
                        tsaDirectory,
                        localTsa.config,
                        requestBody
                    );
                    await route.fulfill({
                        status: 200,
                        headers: {
                            ...CORS_HEADERS,
                            "content-type": "application/timestamp-reply",
                        },
                        body: Buffer.from(response),
                    });
                } catch (error: unknown) {
                    await route.abort();
                    throw error;
                }
            };
            handleTsaRequest = routeHandler;
            await page.route(AIMODA_TSA_URL, routeHandler);
            await page.goto("/");

            await page.getByTestId("tab-manual-ltv").click();

            const filePath = resolve("test.pdf");
            await page.setInputFiles('input[type="file"]', filePath);

            await expect(page.locator("select")).toHaveValue(AIMODA_TSA_URL);
            await page.getByTestId("btn-generate-tsq").click();

            await expect(page.getByTestId("btn-automatic-fetch")).toBeVisible();
            await page.getByTestId("btn-automatic-fetch").click();

            // The fixture TSA chain carries no AIA/OCSP/CRL endpoints.
            await expect(page.getByTestId("ltv-step-3")).toBeVisible({ timeout: 15000 });
            await expect(page.getByTestId("needed-file")).toHaveCount(0);
            await page.getByTestId("btn-add-ltv").click();

            await expect(page.getByTestId("ltv-step-4")).toBeVisible();
            await page.getByTestId("btn-automatic-fetch").click();
            await expect(page.getByTestId("ltv-success-message")).toBeVisible();
            // It says what the LTV data lacks.
            await expect(page.getByTestId("ltv-gaps")).toContainText("no OCSP or CRL address");

            const [finalDownload] = await Promise.all([
                page.waitForEvent("download"),
                page.getByTestId("btn-download-final-ltv").click(),
            ]);
            const finalPdfPath = join(workDirectory, "final.pdf");
            await finalDownload.saveAs(finalPdfPath);

            expect(capturedTsq).toHaveLength(2);
            for (const body of capturedTsq) {
                assertTsqShape(body);
            }
            await assertSignedPdf(filePath, finalPdfPath, { crls: 0, ocsps: 0, certs: 2 });
        } finally {
            if (handleTsaRequest !== undefined) {
                await page.unroute(AIMODA_TSA_URL, handleTsaRequest);
            }
            rmSync(workDirectory, { force: true, recursive: true });
            rmSync(tsaDirectory, { force: true, recursive: true });
        }
    });
});
