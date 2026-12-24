import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test, expect } from '@playwright/test';
import path from 'path';
import { TimestampSession } from 'pdf-rfc3161';
import { addDSS } from 'pdf-rfc3161/internals';
import { createLocalTsa, createTimestampResponse } from '../../../tests/scripts/local-tsa-fixture';
import { encryptedPdf, userPasswordOf } from '../../../tests/test/fixtures/encrypted-pdfs';

test.describe('Validator UI Logic', () => {
    test('should show "No Timestamps Found" for a clean PDF', async ({ page }) => {
        await page.goto('/');

        // Switch to Validator tab
        await page.getByTestId('tab-verify').click();

        // Upload the clean test.pdf
        const filePath = path.resolve('test.pdf');
        await page.setInputFiles('input[type="file"]', filePath);

        // Check for "No Timestamps Found" message
        await expect(page.getByTestId('no-timestamps-message')).toBeVisible();
        await expect(page.locator('text=This PDF does not appear to have any RFC 3161 timestamp signatures')).toBeVisible();

        // Ensure DSS section is NOT visible
        await expect(page.getByTestId('dss-section')).not.toBeVisible();
    });

    test('should ask for the password of an encrypted PDF', async ({ page }) => {
        await page.goto('/');
        await page.getByTestId('tab-verify').click();
        await page.setInputFiles('input[type="file"]', {
            name: 'encrypted.pdf',
            mimeType: 'application/pdf',
            buffer: Buffer.from(encryptedPdf('aes-256')),
        });

        await page.getByTestId('input-password').fill('wrong');
        await page.getByTestId('btn-password').click();
        await expect(page.getByTestId('validation-error')).toContainText('password');

        await page.getByTestId('input-password').fill(userPasswordOf('aes-256'));
        await page.getByTestId('btn-password').click();
        await expect(page.getByTestId('no-timestamps-message')).toBeVisible();
        await expect(page.getByTestId('password-prompt')).toHaveCount(0);
    });

    test('should say why a PDF could not be read', async ({ page }) => {
        await page.goto('/');
        await page.getByTestId('tab-verify').click();
        await page.setInputFiles('input[type="file"]', {
            name: 'text.pdf',
            mimeType: 'application/pdf',
            buffer: Buffer.from('This is not a PDF'),
        });

        await expect(page.getByTestId('validation-error')).toContainText('PDF');
        await expect(page.getByTestId('no-timestamps-message')).toHaveCount(0);
    });

    test('should show valid and invalid timestamps, and later changes', async ({ page }) => {
        test.setTimeout(60000);
        const tsaDirectory = mkdtempSync(path.join(tmpdir(), 'pdf-rfc3161-demo-validator-'));
        try {
            const { config } = createLocalTsa(tsaDirectory);
            const timestamp = async (pdf: Uint8Array) => {
                const session = new TimestampSession(pdf);
                const { request } = await session.createTimestampRequest();
                return session.embedTimestampToken(
                    createTimestampResponse(tsaDirectory, config, request)
                );
            };
            const pdf = await timestamp(await timestamp(readFileSync(path.resolve('test.pdf'))));
            const show = async (bytes: Uint8Array) => {
                await page.setInputFiles('input[type="file"]', {
                    name: 'timestamped.pdf',
                    mimeType: 'application/pdf',
                    buffer: Buffer.from(bytes),
                });
            };
            const valid = page.locator('[data-validation-status="valid"]');
            const invalid = page.locator('[data-validation-status="invalid"]');
            await page.goto('/');
            await page.getByTestId('tab-verify').click();

            await show(pdf);
            await expect(valid).toHaveCount(2);
            // The demo has no trusted roots, so no result may look like trust.
            await expect(valid.filter({ hasText: 'TSA trust NOT EVALUATED' })).toHaveCount(2);
            await expect(valid.filter({ hasText: 'Covers: the whole file' })).toHaveCount(1);
            await expect(page.getByTestId('later-changes')).toHaveCount(0);

            await show(await addDSS(pdf, { certificates: [Uint8Array.of(0x30, 0)], crls: [], ocspResponses: [] }));
            await expect(page.getByTestId('later-changes')).toBeVisible();
            await expect(valid).toHaveCount(2);

            const changed = Buffer.from(pdf);
            changed.write('X', changed.indexOf('E2E Test PDF'), 'latin1');
            await show(changed);
            await expect(invalid).toHaveCount(2);
            await expect(invalid.filter({ hasText: 'TSA trust NOT EVALUATED' })).toHaveCount(2);
            await expect(invalid.first()).toContainText('hash');
        } finally {
            rmSync(tsaDirectory, { recursive: true, force: true });
        }
    });
});
