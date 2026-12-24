import { useState, type ReactNode } from "react";
import {
    inspectPdfTimestamps,
    type ExtractedTimestamp,
    type PdfTimestampInspection,
} from "pdf-rfc3161";
import FileDrop from "./FileDrop";
import PasswordPrompt from "./PasswordPrompt";
import { commonName, findSigner, messageOf, needsPassword } from "../utils";
import {
    CheckCircle,
    XCircle,
    Shield,
    FileText,
    List,
    AlertTriangle,
    ShieldOff,
} from "lucide-react";

export default function ValidatorPanel() {
    const [file, setFile] = useState<File | null>(null);
    const [isValidating, setIsValidating] = useState(false);
    const [inspection, setInspection] = useState<PdfTimestampInspection | null>(null);
    const [error, setError] = useState<unknown>(null);

    const validate = async (selected: File, password?: string) => {
        setFile(selected);
        setIsValidating(true);
        setInspection(null);
        setError(null);
        try {
            setInspection(await inspectPdfTimestamps(await selected.arrayBuffer(), { password }));
        } catch (caught) {
            console.error("Validation failed", caught);
            setError(caught);
        } finally {
            setIsValidating(false);
        }
    };

    const { timestamps = [], unreadable = [], dss = null } = inspection ?? {};
    const isEmpty = inspection !== null && timestamps.length + unreadable.length === 0;
    const hasLaterChanges =
        timestamps.length > 0 && !timestamps.some(({ coversWholeDocument }) => coversWholeDocument);

    return (
        <div className="space-y-6">
            <div className="bg-white p-6 rounded-lg shadow-sm border border-gray-200">
                <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
                    <Shield className="w-5 h-5 text-blue-600" />
                    Internal Validator & Inspector
                </h2>

                <FileDrop
                    onFileSelect={(selected) => void validate(selected)}
                    accept=".pdf"
                    label="Drop PDF to Validate"
                />

                {isValidating && (
                    <div className="mt-4 flex justify-end text-blue-600 items-center gap-2">
                        <List className="w-4 h-4 animate-spin" />
                        <span>Inspecting...</span>
                    </div>
                )}
            </div>

            {file && needsPassword(error) && (
                <PasswordPrompt onSubmit={(password) => void validate(file, password)} />
            )}

            {dss && (
                <div className="bg-slate-50 p-4 rounded-lg border border-slate-200" data-testid="dss-section">
                    <h3 className="text-sm font-medium text-slate-700 mb-2">PAdES Structure (DSS)</h3>
                    <div className="grid grid-cols-3 gap-4 text-center">
                        <Count value={dss.certs} label="Embedded Certs" />
                        <Count value={dss.crls} label="Embedded CRLs" />
                        <Count value={dss.ocsps} label="Embedded OCSPs" />
                    </div>
                </div>
            )}

            {error !== null && (
                <div className="bg-red-50 border border-red-200 p-6 rounded-lg text-center" role="alert" data-testid="validation-error">
                    <h3 className="text-red-800 font-medium">This PDF could not be read</h3>
                    <p className="text-sm text-red-700 mt-1">{messageOf(error)}</p>
                </div>
            )}

            {isEmpty && (
                <div className="bg-amber-50 border border-amber-200 p-6 rounded-lg text-center" role="alert" data-testid="no-timestamps-message">
                    <ShieldOff className="w-12 h-12 text-amber-500 mx-auto mb-2 opacity-50" />
                    <h3 className="text-amber-800 font-medium">No Timestamps Found</h3>
                    <p className="text-sm text-amber-700 mt-1">
                        This PDF does not appear to have any RFC 3161 timestamp signatures.
                    </p>
                </div>
            )}

            {hasLaterChanges && (
                <div className="bg-amber-50 border border-amber-200 p-4 rounded-lg text-sm" role="alert" data-testid="later-changes">
                    Something was added to this PDF after its newest timestamp. Adobe Acrobat shows
                    such a timestamp as invalid.
                </div>
            )}

            {unreadable.map(({ fieldName, reason }) => (
                <div
                    key={fieldName}
                    className="bg-red-50 border border-red-200 p-4 rounded-lg text-sm"
                    role="alert"
                    data-testid="unreadable-timestamp"
                >
                    The timestamp &quot;{fieldName}&quot; could not be read: {reason}
                </div>
            ))}

            <div className="space-y-4">
                {timestamps.map((timestamp, index) => (
                    <TimestampCard
                        key={index}
                        number={index + 1}
                        timestamp={timestamp}
                        dss={dss}
                    />
                ))}
            </div>
        </div>
    );
}

function Count({ value, label }: { value: number; label: string }) {
    return (
        <div className="bg-white p-2 rounded shadow-sm">
            <div className="text-2xl font-bold text-slate-900">{value}</div>
            <div className="text-xs text-slate-500">{label}</div>
        </div>
    );
}

interface TimestampCardProps {
    number: number;
    timestamp: ExtractedTimestamp;
    dss: PdfTimestampInspection["dss"];
}

function TimestampCard({ number, timestamp, dss }: TimestampCardProps) {
    const { info, verified, verificationError, certificates = [] } = timestamp;
    const signer = findSigner(timestamp.token, certificates);
    const chain = [...certificates].sort((a, b) => Number(b === signer) - Number(a === signer));

    return (
        <div
            data-testid="timestamp-result"
            data-validation-status={verified ? "valid" : "invalid"}
            className={`border rounded-lg p-4 ${verified ? "bg-green-50 border-green-200" : "bg-red-50 border-red-200"}`}
        >
            <div className="flex items-start justify-between mb-4">
                <div className="flex items-center gap-3">
                    {verified ? (
                        <CheckCircle className="w-6 h-6 text-green-600" />
                    ) : (
                        <XCircle className="w-6 h-6 text-red-600" />
                    )}
                    <div>
                        <h3 className="font-semibold text-gray-900">Timestamp #{number}</h3>
                        <div className="text-sm text-gray-500">
                            Time: {info.genTime.toLocaleString()}
                        </div>
                    </div>
                </div>
                <div className="text-right text-xs text-gray-400">Serial: {info.serialNumber}</div>
            </div>

            <div className="mb-3 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded p-2">
                TSA trust NOT EVALUATED: this demo checks cryptographic consistency only and
                supplies no trust store.
            </div>

            {verificationError && (
                <div className="mb-4 bg-red-100 text-red-700 p-3 rounded text-sm flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 mt-0.5" />
                    <div>{verificationError}</div>
                </div>
            )}

            <div className="bg-white/50 rounded p-3 mb-3 text-sm">
                <div className="grid grid-cols-2 gap-2">
                    <Detail label="Hash Algo">{info.hashAlgorithm}</Detail>
                    <Detail label="Policy">{info.policy}</Detail>
                    <Detail label="Signer">
                        <span data-testid="signer">
                            {signer ? commonName(signer.subject) : "Unknown"}
                        </span>
                    </Detail>
                    <Detail label="Covers">
                        {timestamp.coversWholeDocument ? "the whole file" : "an earlier version"}
                    </Detail>
                    <Detail label="LTV Data">{dss ? "Present" : "Not embedded"}</Detail>
                    {timestamp.reason && <Detail label="Reason">{timestamp.reason}</Detail>}
                    {timestamp.location && <Detail label="Location">{timestamp.location}</Detail>}
                    {timestamp.contactInfo && (
                        <Detail label="Contact">{timestamp.contactInfo}</Detail>
                    )}
                    {timestamp.m && (
                        <Detail label="Signed At">{timestamp.m.toLocaleString()}</Detail>
                    )}
                </div>
            </div>

            {chain.length > 0 && (
                <div className="text-sm">
                    <h4 className="font-medium text-gray-700 mb-2 flex items-center gap-2">
                        <FileText className="w-4 h-4" /> Certificates in the Timestamp
                    </h4>
                    <div className="space-y-2 pl-2 border-l-2 border-gray-300">
                        {chain.map((certificate, index) => (
                            <div key={index} className="relative pl-4">
                                <div className="font-medium text-gray-800">
                                    {commonName(certificate.subject)}
                                </div>
                                <div className="text-xs text-gray-500">
                                    Issued by: {commonName(certificate.issuer)}
                                </div>
                                <div className="text-xs text-gray-400 font-mono">
                                    Serial: {certificate.serialNumber.valueBlock.toString()}
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            )}

            <details className="mt-4 text-xs font-mono text-gray-500 cursor-pointer">
                <summary className="hover:text-blue-600 focus:outline-none focus:text-blue-600 mb-2">Show Raw Info</summary>
                <pre className="bg-gray-50 p-2 rounded overflow-x-auto">
                    {JSON.stringify({ ...info, dss }, null, 2)}
                </pre>
            </details>
        </div>
    );
}

function Detail({ label, children }: { label: string; children: ReactNode }) {
    return (
        <div>
            <span className="text-gray-500">{label}:</span> {children}
        </div>
    );
}
