import { test, expect, request } from '@playwright/test';
import path from 'path';
import fs from 'fs';

// Helper to perform the "curl" action in Node.js for TSR
async function fetchTsr(tsaUrl: string, tsqPath: string): Promise<Buffer> {
    const tsq = fs.readFileSync(tsqPath);
    const context = await request.newContext();
    const response = await context.post(tsaUrl, {
        headers: {
            'Content-Type': 'application/timestamp-query',
        },
        data: tsq,
    });
    expect(response.status()).toBe(200);
    return await response.body();
}

/** Performs the "curl" action of one row: an OCSP request, or a plain download. */
async function fetchNeededFile(url: string, requestPath?: string): Promise<Buffer> {
    const context = await request.newContext();
    const response =
        requestPath === undefined
            ? await context.get(url)
            : await context.post(url, {
                  headers: { 'Content-Type': 'application/ocsp-request' },
                  data: fs.readFileSync(requestPath),
              });
    expect(response.status()).toBe(200);
    return response.body();
}

test.describe('Add Timestamp with LTV - Manual Flow', () => {
    test('should perform full manual LTV workflow with DigiCert', async ({ page }, testInfo) => {
        // Increase timeout for this long test
        test.setTimeout(60000);

        await page.goto('/');
        await page.getByTestId('tab-manual-ltv').click();

        // Upload PDF
        const filePath = path.resolve('test.pdf');
        await page.setInputFiles('input[type="file"]', filePath);

        // Step 1: Generate TSQ
        // Select DigiCert.
        const digicertUrl = 'http://timestamp.digicert.com';
        await page.locator('select').selectOption(digicertUrl);
        await page.getByTestId('btn-generate-tsq').click();

        /** Downloads a request, sends it to the TSA and uploads the response. */
        const answerRequest = async (step: string) => {
            const panel = page.getByTestId(step);
            await expect(panel).toBeVisible({ timeout: 15000 });
            const downloadPromise = page.waitForEvent('download');
            await panel.getByTestId('btn-download-tsq').click();
            const tsqPath = testInfo.outputPath(`${step}.tsq`);
            await (await downloadPromise).saveAs(tsqPath);
            const tsrPath = testInfo.outputPath(`${step}.tsr`);
            fs.writeFileSync(tsrPath, await fetchTsr(digicertUrl, tsqPath));
            await panel.locator('input[type="file"]').setInputFiles(tsrPath);
        };
        await answerRequest('ltv-step-2');

        // Upload files until none is missing. An OCSP response makes the CRL of the
        // same certificate needless, and an issuer can need files of its own.
        await expect(page.getByTestId('ltv-step-3')).toBeVisible({ timeout: 15000 });
        const missing = page.getByTestId('needed-file').filter({ hasNotText: 'Uploaded' });
        for (let count = 0; (await missing.count()) > 0; count += 1) {
            expect(count).toBeLessThan(10);
            const row = missing.first();
            const url = await row.locator('.gray').innerText();
            const button = row.getByRole('button', { name: /Download/ });
            let requestPath: string | undefined;
            if ((await button.count()) > 0) {
                const downloadPromise = page.waitForEvent('download');
                await button.click();
                requestPath = testInfo.outputPath(`request-${count}.der`);
                await (await downloadPromise).saveAs(requestPath);
            }
            const filePath = testInfo.outputPath(`file-${count}.der`);
            fs.writeFileSync(filePath, await fetchNeededFile(url, requestPath));
            await row.locator('input[type="file"]').setInputFiles(filePath);
            await expect(page.getByTestId('btn-add-ltv')).toBeVisible();
        }
        await page.getByTestId('btn-add-ltv').click();
        await answerRequest('ltv-step-4');

        // Verify success
        await expect(page.getByTestId('ltv-success-message')).toBeVisible({ timeout: 30000 });

        await expect(page.getByTestId('ltv-gaps')).toHaveCount(0);

        // Download result
        const finalDlPromise = page.waitForEvent('download');
        await page.getByTestId('btn-download-final-ltv').click();
        const finalDl = await finalDlPromise;
        const finalPath = testInfo.outputPath('timestamped-ltv-manual.pdf');
        await finalDl.saveAs(finalPath);
        expect(fs.existsSync(finalPath)).toBeTruthy();
    });
});
