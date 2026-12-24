import { KNOWN_TSA_URLS } from "pdf-rfc3161";

const CHOICES: Record<string, string> = {
    [KNOWN_TSA_URLS.AIMODA]: "AI Moda (Supports CORS/Automatic)",
    [KNOWN_TSA_URLS.FREETSA]: "FreeTSA.org (No CORS/Manual)",
    [KNOWN_TSA_URLS.DIGICERT]: "DigiCert (HTTP Only)",
};

interface TsaSelectProps {
    url: string;
    onChange: (url: string) => void;
}

/** One of the known TSAs, or the address of another one. */
export default function TsaSelect({ url, onChange }: TsaSelectProps) {
    const isCustom = !Object.hasOwn(CHOICES, url);
    return (
        <div className="flex flex-col gap2 mb4">
            <label htmlFor="tsa-url" className="text-sm bold">
                TSA Server:
            </label>
            <select
                id="tsa-url"
                className="input"
                value={isCustom ? "" : url}
                onChange={(event) => onChange(event.target.value)}
            >
                {Object.entries(CHOICES).map(([address, name]) => (
                    <option key={address} value={address}>
                        {name}
                    </option>
                ))}
                <option value="">-- Custom URL --</option>
            </select>
            {isCustom && (
                <input
                    id="tsa-url-custom"
                    type="text"
                    aria-label="Custom TSA URL"
                    value={url}
                    onChange={(event) => onChange(event.target.value)}
                    className="input mt2"
                    placeholder="https://your-tsa-server.com/tsr"
                />
            )}
        </div>
    );
}
