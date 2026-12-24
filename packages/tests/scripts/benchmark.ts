/**
 * Measures CPU time and peak memory of the built library. Run it by hand,
 * before and after a change, on an idle machine:
 *
 *     pnpm build && pnpm --filter pdf-rfc3161-tests benchmark [megabytes]
 *
 * It is not a CI gate: shared runners are too noisy. `document-copies.test.ts`
 * checks the number of document copies and hashes instead.
 */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { PDFDocument, PDFRawStream } from "pdf-lib-incremental-save";
import { timestampPdf, verifyPdfTimestamps } from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../test/fixtures/rfc3161-token.js";

const TSA = { url: "https://tsa.example.com/tsr", retry: 0 };

/** One stream of the given size, or many small objects of about that size. */
async function makePdf(kind: string, megabytes: number): Promise<Uint8Array> {
    const document = await PDFDocument.create();
    document.addPage();
    const { context } = document;
    if (kind === "image") {
        const contents = new Uint8Array(megabytes * 1024 * 1024).fill(0x41);
        context.register(PDFRawStream.of(context.obj({}), contents));
    } else {
        for (let index = 0; index < megabytes * 10_000; index += 1) {
            context.register(context.obj({ Index: index, Text: "about one hundred bytes each" }));
        }
    }
    return document.save({ useObjectStreams: false });
}

async function answer(_url: unknown, init?: RequestInit): Promise<Response> {
    const request = new Uint8Array(init?.body as ArrayBuffer);
    const { response } = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    return new Response(response.slice());
}

/** Runs in its own process, because peak memory never goes down again. */
async function measure(operation: string, kind: string, megabytes: number): Promise<void> {
    globalThis.fetch = answer;
    console.warn = () => undefined;
    let pdf = await makePdf(kind, megabytes);
    if (operation === "verify") {
        pdf = (await timestampPdf({ pdf, tsa: TSA, enableLTV: false })).pdf;
    }
    const start = process.cpuUsage();
    if (operation === "verify") await verifyPdfTimestamps(pdf);
    else await timestampPdf({ pdf, tsa: TSA, enableLTV: operation === "sign+ltv" });
    const { user, system } = process.cpuUsage(start);
    process.stdout.write(
        `${[
            operation.padEnd(9),
            kind.padEnd(8),
            `${(pdf.length / 1024 / 1024).toFixed(0)} MB`.padStart(7),
            `cpu ${((user + system) / 1e6).toFixed(2)} s`.padStart(12),
            `peak ${(process.resourceUsage().maxRSS / 1024).toFixed(0)} MB`.padStart(14),
        ].join(" ")}\n`
    );
}

const [first, kind, size] = process.argv.slice(2);
if (kind !== undefined && first !== undefined) {
    await measure(first, kind, Number(size));
} else {
    const megabytes = first ?? "10";
    for (const input of ["image", "objects"]) {
        for (const operation of ["sign", "sign+ltv", "verify"]) {
            spawnSync(
                process.execPath,
                [...process.execArgv, fileURLToPath(import.meta.url), operation, input, megabytes],
                { stdio: "inherit" }
            );
        }
    }
}
