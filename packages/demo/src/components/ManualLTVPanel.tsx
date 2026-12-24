import { useState } from "react";
import {
    KNOWN_TSA_URLS,
    parseTimestampResponse,
    sendTimestampRequest,
    TimestampSession,
    type LTVSettings,
} from "pdf-rfc3161";
import { completeLTVData, extractLTVData } from "pdf-rfc3161/internals";
import * as pkijs from "pkijs";
import FileDrop from "./FileDrop";
import PasswordPrompt from "./PasswordPrompt";
import TsaSelect from "./TsaSelect";
import { Download, AlertCircle, CheckCircle, Loader2, ArrowRight, PenTool } from "lucide-react";
import { downloadBlob, generateCurlCommand, messageOf, needsPassword } from "../utils";

/** A file that belongs into the LTV data, and where a server has it. */
interface NeededFile {
    /** Stays the same when the data is looked through again. */
    key: string;
    kind: "Issuer certificate" | "OCSP response" | "CRL";
    url: string;
    /** For OCSP only. */
    request?: Uint8Array;
}

type Files = ReadonlyMap<string, Uint8Array>;

/**
 * Stands in for the downloads of the library: it takes the uploaded files, and
 * notes every file that the library asks for.
 */
function uploadedFiles(files: Files, needed: NeededFile[] = []): LTVSettings {
    const take = async (file: NeededFile): Promise<Uint8Array> => {
        needed.push(file);
        const bytes = files.get(file.key);
        if (bytes === undefined) throw new Error("not uploaded");
        return bytes;
    };
    return {
        fetchers: {
            certFetcher: (url) => take({ key: `certificate ${url}`, kind: "Issuer certificate", url }),
            crlFetcher: (url) => take({ key: `crl ${url}`, kind: "CRL", url }),
            ocspFetcher: (url, request) => {
                // One server answers for many certificates, and each request has a new nonce.
                const [asked] = pkijs.OCSPRequest.fromBER(request.slice()).tbsRequest.requestList;
                const serial = asked.reqCert.serialNumber.valueBlock.toString();
                return take({ key: `ocsp ${url} ${serial}`, kind: "OCSP response", url, request });
            },
        },
    };
}

/** What the certificates in a response need. An uploaded issuer can add more. */
async function findNeededFiles(response: Uint8Array, files: Files): Promise<NeededFile[]> {
    const { token } = parseTimestampResponse(response);
    if (!token) throw new Error("The TSA did not send a timestamp");
    const needed: NeededFile[] = [];
    await completeLTVData(extractLTVData(token), uploadedFiles(files, needed));
    return needed;
}

const STEPS = ["Request", "Certificates", "LTV Data", "Timestamp"];

/**
 * A timestamp with LTV data without any request from the browser. The data has
 * to be in the PDF before the timestamp: Adobe Acrobat shows a timestamp as
 * invalid if anything follows it. Only a response tells the certificates, so this
 * takes two requests to the TSA.
 */
export function ManualLTVPanel() {
    const [step, setStep] = useState(1);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<unknown>(null);

    const [file, setFile] = useState<File | null>(null);
    const [tsaUrl, setTsaUrl] = useState<string>(KNOWN_TSA_URLS.AIMODA);
    const [session, setSession] = useState<TimestampSession | null>(null);
    const [request, setRequest] = useState<Uint8Array>(new Uint8Array());
    const [firstResponse, setFirstResponse] = useState<Uint8Array>(new Uint8Array());
    const [files, setFiles] = useState<Files>(new Map());
    const [neededFiles, setNeededFiles] = useState<NeededFile[]>([]);
    const [gaps, setGaps] = useState<readonly string[]>([]);
    const [resultPdf, setResultPdf] = useState<{ blob: Blob; name: string } | null>(null);

    const reset = () => {
        setStep(1);
        setFile(null);
        setError(null);
        setFiles(new Map());
        setNeededFiles([]);
        setGaps([]);
        setResultPdf(null);
        setSession(null);
    };

    const run = async (work: () => Promise<void>) => {
        setLoading(true);
        setError(null);
        try {
            await work();
        } catch (caught) {
            setError(caught);
        } finally {
            setLoading(false);
        }
    };

    const start = (password?: string) =>
        run(async () => {
            if (!file) return;
            const newSession = new TimestampSession(await file.arrayBuffer(), { password });
            const { request: first } = await newSession.createTimestampRequest();
            setSession(newSession);
            setRequest(first);
            setStep(2);
        });

    const readCertificates = async (response: Uint8Array) => {
        setNeededFiles(await findNeededFiles(response, files));
        setFirstResponse(response);
        setStep(3);
    };

    const upload = (key: string, selected: File) =>
        run(async () => {
            const bytes = new Uint8Array(await selected.arrayBuffer());
            const uploaded = new Map(files).set(key, bytes);
            setFiles(uploaded);
            setNeededFiles(await findNeededFiles(firstResponse, uploaded));
        });

    const addLtvData = () =>
        run(async () => {
            if (!session) return;
            await session.addLTVData(firstResponse, uploadedFiles(files));
            // The PDF has changed, so it needs a new request.
            const { request: second } = await session.createTimestampRequest();
            setRequest(second);
            setStep(4);
        });

    const embed = async (response: Uint8Array) => {
        if (!session || !file) return;
        const pdf = await session.embedTimestampToken(response);
        setGaps(session.getLTVErrors());
        setResultPdf({
            blob: new Blob([pdf], { type: "application/pdf" }),
            name: file.name.replace(/(\.pdf)?$/i, "_ltv.pdf"),
        });
    };

    if (!file) {
        return (
            <div className="manual-ltv-panel hcenter vcenter py20">
                <FileDrop onFileSelect={setFile} data-testid="ltv-pdf-drop" />
            </div>
        );
    }

    if (resultPdf) {
        return (
            <div className="done" data-testid="ltv-success-message">
                <CheckCircle size={48} className="text-green-600 mb-4" />
                <h3>{gaps.length > 0 ? "Timestamp Added" : "LTV Timestamp Added Successfully!"}</h3>
                {gaps.length > 0 && (
                    <div className="card alt mt4 text-sm text-left" data-testid="ltv-gaps">
                        <strong className="bold">Missing LTV data:</strong>
                        <ul>
                            {gaps.map((gap) => (
                                <li key={gap}>{gap}</li>
                            ))}
                        </ul>
                    </div>
                )}
                <div className="mt4 flex gap2 vcenter hcenter">
                    <button
                        className="btn"
                        data-testid="btn-download-final-ltv"
                        onClick={() => downloadBlob(resultPdf.blob, resultPdf.name)}
                    >
                        <Download size={20} /> Download Signed PDF
                    </button>
                    <button className="btn sec" onClick={reset}>
                        Sign Another
                    </button>
                </div>
            </div>
        );
    }

    const send = (then: (response: Uint8Array) => Promise<void>) => () =>
        run(async () => then(await sendTimestampRequest(request, { url: tsaUrl, retry: 0 })));

    return (
        <div className="manual-ltv-panel">
            <h2 className="text-xl font-bold mb4 flex gap2 vcenter">
                <PenTool className="text-blue-600" /> Manual LTV Timestamping
            </h2>
            <div className="subhead mb4">
                <div className="flex vcenter between w-full">
                    <span>
                        <strong className="bold">File:</strong> {file.name}
                    </span>
                    <button onClick={reset} className="link">
                        Change File
                    </button>
                </div>
                <div className="steps-indicator flex gap2 mt2 text-sm gray hcenter">
                    {STEPS.map((name, index) => (
                        <span key={name} className={step > index ? "bold blue" : ""}>
                            {index > 0 && <ArrowRight size={14} />} {index + 1}. {name}
                        </span>
                    ))}
                </div>
            </div>

            {loading && (
                <div className="loading" role="status">
                    <Loader2 className="spin" /> <span>Processing...</span>
                </div>
            )}

            {error !== null && (
                <div className="error mb4" role="alert">
                    <AlertCircle size={20} /> <span>{messageOf(error)}</span>
                </div>
            )}

            {!loading && step === 1 && (
                <div data-testid="ltv-step-1">
                    <h3>Step 1: Generate Request</h3>
                    {needsPassword(error) && (
                        <PasswordPrompt onSubmit={(password) => void start(password)} />
                    )}
                    <TsaSelect url={tsaUrl} onChange={setTsaUrl} />
                    <button
                        onClick={() => void start()}
                        className="btn wide"
                        data-testid="btn-generate-tsq"
                    >
                        Generate .tsq File
                    </button>
                </div>
            )}

            {!loading && step === 2 && (
                <div data-testid="ltv-step-2">
                    <h3>Step 2: Get the Certificates of the TSA</h3>
                    <p className="mb4 text-sm">
                        This first response only tells which certificates the TSA uses.
                    </p>
                    <TsaExchange
                        url={tsaUrl}
                        request={request}
                        onSend={send(readCertificates)}
                        onResponse={(bytes) => void run(() => readCertificates(bytes))}
                    />
                </div>
            )}

            {!loading && step === 3 && (
                <div data-testid="ltv-step-3">
                    <h3>Step 3: Add LTV Data</h3>
                    <p className="mb4 text-sm">
                        {neededFiles.length === 0
                            ? "The certificates name no files to download. You can go on."
                            : "Download these files and upload them here. You can go on without them. " +
                              "The commands are for a POSIX shell (sh/bash/zsh), not PowerShell."}
                    </p>
                    {neededFiles.map((needed, index) => (
                        <NeededFileRow
                            key={needed.key}
                            needed={needed}
                            number={index + 1}
                            isUploaded={files.has(needed.key)}
                            onUpload={(selected) => void upload(needed.key, selected)}
                        />
                    ))}
                    <button
                        onClick={() => void addLtvData()}
                        className="btn wide mt4"
                        data-testid="btn-add-ltv"
                    >
                        Add LTV Data to the PDF
                    </button>
                </div>
            )}

            {!loading && step === 4 && (
                <div data-testid="ltv-step-4">
                    <h3>Step 4: Get the Timestamp</h3>
                    <p className="mb4 text-sm">
                        This second request is for the PDF with the LTV data. Its response is the
                        timestamp.
                    </p>
                    <TsaExchange
                        url={tsaUrl}
                        request={request}
                        onSend={send(embed)}
                        onResponse={(bytes) => void run(() => embed(bytes))}
                    />
                </div>
            )}
        </div>
    );
}

interface TsaExchangeProps {
    url: string;
    request: Uint8Array;
    onSend: () => Promise<void>;
    onResponse: (response: Uint8Array) => void;
}

/** Ways to get a request to the TSA and its response back. */
function TsaExchange({ url, request, onSend, onResponse }: TsaExchangeProps) {
    return (
        <>
            <div className="section mb4">
                <div className="bold mb1">A. Download Request File:</div>
                <button
                    onClick={() => downloadBlob(new Blob([request.slice()]), "request.tsq")}
                    className="sec swide"
                    data-testid="btn-download-tsq"
                >
                    <Download size={16} /> Download request.tsq
                </button>
            </div>

            <div className="section mb4">
                <div className="bold mb1">B. Run Curl Command (sh/bash/zsh):</div>
                <div className="code mb2" role="presentation">
                    {generateCurlCommand(url, "response.tsr", "request.tsq")}
                </div>
                <button
                    className="btn wide mt2"
                    data-testid="btn-automatic-fetch"
                    onClick={() => void onSend()}
                >
                    Or Send It From Here (if the TSA allows CORS)
                </button>
            </div>

            <div className="section">
                <div className="bold mb1">C. Upload Response (.tsr):</div>
                <FileDrop
                    onFileSelect={async (selected) =>
                        onResponse(new Uint8Array(await selected.arrayBuffer()))
                    }
                    accept=".tsr,.der,.bin"
                    label="Drop response.tsr here"
                />
            </div>
        </>
    );
}

interface NeededFileRowProps {
    needed: NeededFile;
    number: number;
    isUploaded: boolean;
    onUpload: (file: File) => void;
}

function NeededFileRow({ needed, number, isUploaded, onUpload }: NeededFileRowProps) {
    const { kind, url, request } = needed;
    const requestName = `request-${number}.der`;
    return (
        <div className="cmd-item mb3 p2 border rounded bg-slate-50" data-testid="needed-file">
            <div className="flex between mb1">
                <strong className="badge">{kind}</strong>
                <span className="text-xs gray">{url}</span>
            </div>
            <div className="code text-xs break-all mb2">
                {request === undefined
                    ? generateCurlCommand(url, `file-${number}.der`)
                    : generateCurlCommand(
                          url,
                          `file-${number}.der`,
                          requestName,
                          "application/ocsp-request"
                      )}
            </div>
            {request && (
                <button
                    onClick={() => downloadBlob(new Blob([request.slice()]), requestName)}
                    className="text-xs link blue"
                >
                    Download {requestName}
                </button>
            )}
            <label className="text-xs">
                {isUploaded ? "Uploaded. Replace: " : `Upload file-${number}.der: `}
                <input
                    type="file"
                    onChange={(event) => {
                        const selected = event.target.files?.[0];
                        if (selected) onUpload(selected);
                    }}
                />
            </label>
        </div>
    );
}
