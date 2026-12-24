import { useState } from "react";
import { KeyRound } from "lucide-react";

/** Asks for the password of an encrypted PDF. It never leaves the browser. */
export default function PasswordPrompt({ onSubmit }: { onSubmit: (password: string) => void }) {
    const [password, setPassword] = useState("");
    return (
        <form
            className="card alt mb4"
            data-testid="password-prompt"
            onSubmit={(event) => {
                event.preventDefault();
                onSubmit(password);
            }}
        >
            <label htmlFor="pdf-password" className="bold text-sm">
                <KeyRound size={16} aria-hidden="true" /> Password of this PDF:
            </label>
            <div className="flex gap2 mt2">
                <input
                    id="pdf-password"
                    type="password"
                    autoComplete="off"
                    className="input grow"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    data-testid="input-password"
                />
                <button type="submit" className="btn sec" data-testid="btn-password">
                    Open
                </button>
            </div>
        </form>
    );
}
