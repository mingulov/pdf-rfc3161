import { useState, useRef } from "react";
import {
    timestampPdf,
    KNOWN_TSA_URLS,
    extractTimestamps,
    TimestampSession,
    type ExtractedTimestamp,
} from "pdf-rfc3161";
import FileDrop from "./FileDrop";
import PasswordPrompt from "./PasswordPrompt";
import TsaSelect from "./TsaSelect";
import { Download, AlertCircle, Check, Loader2, FileCheck, Code, Copy } from "lucide-react";
import {
    describeTimestampError,
    downloadBlob,
    base64ToUint8Array,
    generateCurlCommand,
    generateFetchConsoleScript,
    generateFetchConsoleScriptOneLiner,
    needsPassword,
} from "../utils";

export default function TimestampPanel() {
    const [file, setFile] = useState<File | null>(null);
    const [mode, setMode] = useState<"direct" | "manual">("direct");
    const [tsaUrl, setTsaUrl] = useState<string>(KNOWN_TSA_URLS.AIMODA);
    const [showConsole, setShowConsole] = useState(false);
    const [tsrBase64Input, setTsrBase64Input] = useState("");

    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [asksPassword, setAsksPassword] = useState(false);
    const passwordRef = useRef<string | undefined>(undefined);

    // Manual state
    const sessionRef = useRef<TimestampSession | null>(null);
    const [tsq, setTsq] = useState<Uint8Array | null>(null);
    const [step, setStep] = useState(1); // 1: Generate TSQ, 2: Upload TSR

    // Result state
    const [resultPdf, setResultPdf] = useState<{ blob: Blob; name: string } | null>(null);
    const [resultTimestamps, setResultTimestamps] = useState<ExtractedTimestamp[]>([]);
    const [ltvErrors, setLtvErrors] = useState<string[]>([]);

    const reset = () => {
        setFile(null);
        setError(null);
        setResultPdf(null);
        setResultTimestamps([]);
        setLtvErrors([]);
        setTsq(null);
        setStep(1);
        setLoading(false);
        setAsksPassword(false);
        passwordRef.current = undefined;
        sessionRef.current = null;
    };

    const fail = (caught: unknown) => {
        setError(describeTimestampError(caught));
        setAsksPassword(needsPassword(caught));
    };

    const handleSuccess = async (pdfBytes: Uint8Array, filename: string) => {
        try {
            const blob = new Blob([pdfBytes as unknown as BlobPart], { type: "application/pdf" });
            const timestamps = await extractTimestamps(pdfBytes, { password: passwordRef.current });
            setResultPdf({ blob, name: filename });
            setResultTimestamps(timestamps);
        } catch (e) {
            console.error("Error in handleSuccess:", e);
        }
    };

    // DIRECT MODE
    const handleDirectTimestamp = async () => {
        if (!file) return;
        setLoading(true);
        setError(null);
        try {
            const result = await timestampPdf({
                pdf: await file.arrayBuffer(),
                tsa: { url: tsaUrl },
                enableLTV: true,
                password: passwordRef.current,
            });
            setLtvErrors(result.ltvErrors ?? []);
            await handleSuccess(result.pdf, `timestamped-${file.name}`);
        } catch (err) {
            fail(err);
        } finally {
            setLoading(false);
        }
    };

    // MANUAL MODE - Step 1: Generate TSQ
    const generateTsq = async () => {
        if (!file) return;
        setLoading(true);
        setError(null);
        try {
            // The session contacts nobody: the user carries the request to the TSA.
            const session = new TimestampSession(await file.arrayBuffer(), {
                password: passwordRef.current,
            });
            const { request } = await session.createTimestampRequest();
            sessionRef.current = session;
            setTsq(request);
            setStep(2);
        } catch (err) {
            fail(err);
        } finally {
            setLoading(false);
        }
    };

    const embedTsr = async (tsrBytes: Uint8Array) => {
        if (!sessionRef.current || !file) return;
        setLoading(true);
        setError(null);
        try {
            const finalPdf = await sessionRef.current.embedTimestampToken(tsrBytes);
            await handleSuccess(finalPdf, `timestamped-${file.name}`);
        } catch (err) {
            fail(err);
        } finally {
            setLoading(false);
        }
    };

    if (resultPdf) {
        return (
            <div className="done" role="status" aria-live="polite" data-testid="timestamp-success-message">
                <Check size={48} color="var(--green)" className="mb4" aria-hidden="true" />
                <h3>Timestamp Added Successfully!</h3>
                <div className="mt4 flex gap2 vcenter hcenter">
                    <button
                        className="btn"
                        data-testid="btn-download-final-pdf"
                        onClick={() => downloadBlob(resultPdf.blob, resultPdf.name)}
                    >
                        <Download size={20} /> Download Signed PDF
                    </button>
                    <button className="btn sec" onClick={reset}>Sign Another</button>
                </div>


                <div className="card alt mt4">
                    <div className="flex gap2 mb4 bold">
                        <FileCheck size={20} className="gray" aria-hidden="true" />
                        <span>Signed Document Info</span>
                    </div>
                    <div className="grid" role="list">
                        <div className="tag">Filename:</div>
                        <div role="listitem">{resultPdf.name}</div>

                        <div className="tag">Size:</div>
                        <div role="listitem">{(resultPdf.blob.size / 1024).toFixed(2)} KB</div>

                        <div className="tag">Timestamps:</div>
                        <div role="listitem">{resultTimestamps.length} found</div>

                        {resultTimestamps.length > 0 && resultTimestamps[0].info.genTime && (
                            <>
                                <div className="tag">Latest Time:</div>
                                <div role="listitem">
                                    {resultTimestamps[
                                        resultTimestamps.length - 1
                                    ].info.genTime.toLocaleString()}
                                </div>
                            </>
                        )}
                    </div>
                </div>

                {ltvErrors.length > 0 && (
                    <div className="card alt mt4 text-sm text-left" data-testid="ltv-gaps">
                        <strong className="bold">
                            Missing LTV data (servers often refuse requests from browsers):
                        </strong>
                        <ul>
                            {ltvErrors.map((message) => (
                                <li key={message}>{message}</li>
                            ))}
                        </ul>
                    </div>
                )}

                <div className="flex gap2 hcenter mt4">
                    <button
                        onClick={() => downloadBlob(resultPdf.blob, resultPdf.name)}
                        className="btn"
                        aria-label={`Download signed PDF: ${resultPdf.name}`}
                    >
                        <Download size={18} aria-hidden="true" /> Download Signed PDF
                    </button>
                    <button onClick={reset} className="sec">
                        Start Over
                    </button>
                </div>
            </div>
        );
    }

    if (!file) return <FileDrop onFileSelect={setFile} data-testid="timestamp-pdf-drop" />;

    return (
        <div className="timestamp-panel">
            <div className="subhead">
                <div className="flex vcenter between mb2 w-full">
                    <span>
                        <strong className="bold">Selected File:</strong> {file.name}
                    </span>
                    <button onClick={reset} className="link">
                        Change File
                    </button>
                </div>

                <fieldset className="modes">
                    <legend className="sr-only">Timestamp Mode Selection</legend>
                    <label className="opts">
                        <input
                            type="radio"
                            name="timestamp-mode"
                            value="direct"
                            checked={mode === "direct"}
                            onChange={() => setMode("direct")}
                            data-testid="mode-direct"
                        />
                        Direct (Network)
                    </label>
                    <label className="opts">
                        <input
                            type="radio"
                            name="timestamp-mode"
                            value="manual"
                            checked={mode === "manual"}
                            onChange={() => setMode("manual")}
                            data-testid="mode-manual"
                        />
                        Manual (No CORS)
                    </label>
                </fieldset>
                <div className="mt2">
                    <label className="opts text-xs gray">
                        <input
                            type="checkbox"
                            checked={showConsole}
                            onChange={(e) => setShowConsole(e.target.checked)}
                            data-testid="checkbox-advanced-console"
                        />
                        Enable Browser Console Scripts (Advanced)
                    </label>
                </div>

            </div>

            {loading && (
                <div className="loading" role="status" aria-live="polite">
                    <Loader2 className="spin" aria-hidden="true" />
                    <span>Processing...</span>
                </div>
            )}

            {error && (
                <div className="error" role="alert" aria-live="assertive">
                    <AlertCircle size={20} aria-hidden="true" />
                    <span>{error}</span>
                </div>
            )}

            {!loading && asksPassword && (
                <PasswordPrompt
                    onSubmit={(password) => {
                        passwordRef.current = password;
                        setAsksPassword(false);
                        void (mode === "direct" ? handleDirectTimestamp() : generateTsq());
                    }}
                />
            )}

            {!loading && mode === "direct" && (
                <div>
                    <p className="text-sm gray mb4">
                        Attempt to fetch timestamp directly from browser.{" "}
                        <strong className="bold">
                            Note: This often fails due to CORS on public TSAs.
                        </strong>
                    </p>
                    <TsaSelect url={tsaUrl} onChange={setTsaUrl} />
                    <button onClick={handleDirectTimestamp} className="btn wide" data-testid="btn-direct-sign">
                        Sign PDF
                    </button>
                </div>
            )}

            {!loading && mode === "manual" && step === 1 && (
                <div>
                    <p className="mb4 text-sm">
                        Step 1: Parse PDF and generate Timestamp Request (.tsq)
                    </p>
                    <div className="flex gap2 mb2">
                        <label htmlFor="tsa-url-manual" className="sr-only">
                            TSA Server URL
                        </label>
                        <input
                            id="tsa-url-manual"
                            type="text"
                            value={tsaUrl}
                            onChange={(e) => setTsaUrl(e.target.value)}
                            className="input"
                            placeholder="https://freetsa.org/tsr"
                            data-testid="tsa-url-manual"
                        />
                    </div>
                    <button onClick={generateTsq} className="btn wide" data-testid="btn-generate-tsq">
                        Generate Request
                    </button>
                </div>
            )}

            {!loading && mode === "manual" && step === 2 && tsq && (
                <div>
                    <h4 className="mt0">Step 2: Send Request & Upload Response</h4>

                    <div className="mb4">
                        <div className="mb1 bold text-sm">1. Download the request file (.tsq):</div>
                        <button
                            onClick={() =>
                                downloadBlob(new Blob([tsq as unknown as BlobPart]), "request.tsq")
                            }
                            className="sec"
                            aria-label="Download request.tsq file"
                        >
                            <Download size={16} aria-hidden="true" /> Download request.tsq
                        </button>
                    </div>

                    <div className="mb4">
                        <div className="mb1 bold text-sm">
                            2. Send to TSA (using curl in sh/bash/zsh, not PowerShell):
                        </div>
                        <div className="code" role="presentation">
                            {generateCurlCommand(tsaUrl, "response.tsr", "request.tsq")}
                        </div>
                        {showConsole && (
                            <div className="console-opt mt2 pt2 border-t">
                                <div className="bold mb1 flex gap2 vcenter"><Code size={14} /> Option B2: Run in Browser Console (Console Tab)</div>
                                <p className="text-xs gray mb2">Open {tsaUrl} (or any page on same origin) in a new tab, open DevTools Console, and paste this:</p>
                                <div className="code text-xs mb2 overflow-x-auto">
                                    {generateFetchConsoleScript(tsaUrl, tsq, "TSA Response")}
                                </div>
                                <button className="btn sec text-xs" onClick={() => {
                                    navigator.clipboard.writeText(generateFetchConsoleScriptOneLiner(tsaUrl, tsq));
                                }}><Copy size={12} /> Copy Script</button>
                            </div>
                        )}
                        <p className="text-sm gray mt2">
                            Uses {tsaUrl} - replace with your server URL if needed.
                        </p>
                    </div>

                    <div className="section mb4">
                        <div className="mb1 bold text-sm">
                            3. Upload response (.tsr) OR Paste Base64:
                        </div>
                        <FileDrop
                            onFileSelect={async (f) => {
                                const buf = await f.arrayBuffer();
                                embedTsr(new Uint8Array(buf));
                            }}
                            accept=".tsr,.der,.bin"
                            description="Supports .tsr, .der, .bin files"
                            data-testid="tsr-dropzone"
                        />
                    </div>
                    {showConsole && (
                        <div className="mt2">
                            <div className="text-sm bold mb1">OR Paste Base64 from Console:</div>
                            <div className="flex gap2">
                                <input
                                    type="text"
                                    className="input grow"
                                    placeholder="Paste Base64 string here..."
                                    value={tsrBase64Input}
                                    onChange={e => setTsrBase64Input(e.target.value)}
                                    data-testid="input-tsr-base64"
                                />
                                <button className="btn sec" data-testid="btn-load-base64" onClick={async () => {
                                    try {
                                        const bytes = base64ToUint8Array(tsrBase64Input);
                                        await embedTsr(bytes);
                                        setTsrBase64Input("");
                                    } catch (e) {
                                        setError("Invalid Base64 string: " + e);
                                    }
                                }}>Load</button>
                            </div>
                        </div>
                    )}
                </div>
            )
            }
        </div >
    );
}
