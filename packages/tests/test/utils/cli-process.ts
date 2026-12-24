import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { createServer, type IncomingHttpHeaders } from "node:http";
import { dirname, join } from "node:path";
import {
    createRFC3161TokenFixtureFromRequest,
    type RFC3161TokenFixtureOptions,
} from "../fixtures/rfc3161-token.js";
import { CLI_DIST_PATH } from "./cli-dist.js";

export interface CliResult {
    code: number;
    stdout: string;
    stderr: string;
}

/** Runs the built command. It finds no other program than Node itself. */
export function runCli(args: string[], env: Record<string, string> = {}): Promise<CliResult> {
    return new Promise((resolveResult) => {
        const child = spawn(process.execPath, [CLI_DIST_PATH, ...args], {
            env: {
                ...process.env,
                ...env,
                PATH: dirname(process.execPath),
                OPENSSL: "/nonexistent/pdf-rfc3161-openssl",
            },
            stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (data: Buffer) => {
            stdout += data.toString();
        });
        child.stderr.on("data", (data: Buffer) => {
            stderr += data.toString();
        });
        child.on("close", (code) => {
            resolveResult({ code: code ?? 1, stdout, stderr });
        });
        child.on("error", (error) => {
            resolveResult({ code: 1, stdout, stderr: error.message });
        });
    });
}

export interface LocalTsa {
    /** Address for one test; the path decides nothing, but keeps its requests apart. */
    url: (path: string) => string;
    /** The headers of the requests that came to this path. */
    requests: (path: string) => IncomingHttpHeaders[];
    /** PEM file with the root of the TSA; it exists after the first answer. */
    rootCertificatePath: string;
    close: () => Promise<void>;
}

function toPem(certificate: Uint8Array): string {
    const base64 = Buffer.from(certificate).toString("base64");
    return `-----BEGIN CERTIFICATE-----\n${base64}\n-----END CERTIFICATE-----\n`;
}

/**
 * A TSA on the loopback interface, which signs any request, so that the tests do not depend on
 * exact PDF bytes. The command reaches it only with --allow-private-urls, like an on-premise TSA.
 */
export async function startLocalTsa(
    directory: string,
    optionsFor: (path: string, count: number) => RFC3161TokenFixtureOptions | "busy" = () => ({})
): Promise<LocalTsa> {
    const rootCertificatePath = join(directory, "root.pem");
    const seen = new Map<string, IncomingHttpHeaders[]>();

    async function answer(request: Uint8Array, options: RFC3161TokenFixtureOptions) {
        const { response, rootCertificate } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
            issuedByRoot: true,
            signerValidityDates: {
                notBefore: "2025-01-01T00:00:00Z",
                notAfter: "2049-01-01T00:00:00Z",
            },
            ...options,
        });
        if (rootCertificate) writeFileSync(rootCertificatePath, toPem(rootCertificate));
        return response;
    }

    const server = createServer((request, response) => {
        const chunks: Buffer[] = [];
        request.on("data", (chunk: Buffer) => chunks.push(chunk));
        request.on("end", () => {
            const path = request.url ?? "";
            const earlier = seen.get(path) ?? [];
            seen.set(path, [...earlier, request.headers]);
            const options = optionsFor(path, earlier.length + 1);
            if (options === "busy") {
                response.writeHead(503).end();
                return;
            }
            void answer(new Uint8Array(Buffer.concat(chunks)), options).then(
                (body) => {
                    response.writeHead(200, { "content-type": "application/timestamp-reply" });
                    response.end(body);
                },
                (error: unknown) => response.writeHead(500).end(String(error))
            );
        });
    });
    await new Promise<void>((resolveServer, rejectServer) => {
        server.once("error", rejectServer);
        server.listen(0, "::1", resolveServer);
    });
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Local TSA has no TCP address");

    return {
        url: (path) => `http://tsa.localhost:${String(address.port)}${path}`,
        requests: (path) => seen.get(path) ?? [],
        rootCertificatePath,
        close: () =>
            new Promise((resolveServer) => {
                server.close(() => {
                    resolveServer();
                });
            }),
    };
}
