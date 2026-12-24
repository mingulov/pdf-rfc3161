# pdf-rfc3161-cli

`pdf-rfc3161-cli` is the command-line interface for RFC 3161 PDF timestamping.

## Install and run

```bash
npm install --global pdf-rfc3161-cli
pdf-rfc3161 --help
```

Or run it without a global installation:

```bash
npx pdf-rfc3161-cli --help
```

## Commands

```bash
pdf-rfc3161 timestamp FREETSA document.pdf timestamped.pdf
pdf-rfc3161 verify timestamped.pdf
pdf-rfc3161 archive FREETSA timestamped.pdf renewed.pdf
```

The first argument is the address of a TSA, or one of the names that `pdf-rfc3161 --help` lists. FreeTSA is used here only for testing. Selecting a TSA does not trust its timestamps; choose a production TSA and verification roots according to your policy.

| Command     | What it does                                                                                 |
| ----------- | -------------------------------------------------------------------------------------------- |
| `timestamp` | Adds a timestamp. `--ltv` also adds the data to verify it later (LTV data)                   |
| `verify`    | Checks all timestamps of a PDF                                                               |
| `archive`   | Adds the LTV data of the earlier timestamps, and a new timestamp, before the old ones expire |

`timestamp` sends one request to the TSA, and two with `--ltv`. Some TSAs charge for every request.

`pdf-rfc3161 <command> --help` lists all options.

### Output files

Without a name, the result of `document.pdf` is `document-timestamped.pdf`. An existing file is replaced only if it is an earlier result for the same PDF; for any other file, add `--force`. The input is never replaced. Whether the output can be written is checked before the first request to the TSA.

### Passwords and credentials

Other programs can see the arguments of a command, so secrets come from a variable or a file:

```bash
# An encrypted PDF. The result stays encrypted.
pdf-rfc3161 timestamp FREETSA encrypted.pdf --password env:PDF_PASSWORD
pdf-rfc3161 verify encrypted-timestamped.pdf --password file:password.txt

# HTTP headers, one per line, for example "Authorization: Bearer ..."
pdf-rfc3161 timestamp https://tsa.example.com/tsr document.pdf --tsa-headers file:headers.txt
```

### Scripts

- `--json` prints one JSON object to standard output instead of the text. If the command fails, the object is `{ "error": { "code", "message" } }`. Warnings and the log of `--verbose` go to standard error.
- `--require-ltv` makes `timestamp` and `archive` fail, without an output file, if any LTV data is missing. For `timestamp`, it includes `--ltv`. Without it, gaps are only warnings.
- `--policy <oid>` asks the TSA for a policy.

```bash
pdf-rfc3161 verify timestamped.pdf --trust-store roots.pem --json
```

```json
{
    "file": "timestamped.pdf",
    "result": "trusted",
    "timestamps": [
        {
            "fieldName": "Timestamp",
            "status": "trusted",
            "genTime": "2026-12-24T12:00:00.000Z",
            "policy": "1.2.3.4.1",
            "serialNumber": "0a4f",
            "hashAlgorithm": "SHA-256",
            "messageDigest": "9f86d081...",
            "coversWholeDocument": true,
            "certificates": [
                {
                    "subject": "Example TSA 2026",
                    "issuer": "Example Root",
                    "serialNumber": "65",
                    "notBefore": "2026-01-01T00:00:00.000Z",
                    "notAfter": "2036-01-01T00:00:00.000Z"
                }
            ]
        }
    ],
    "unreadable": [],
    "ltv": { "certificates": 2, "crls": 0, "ocspResponses": 1 }
}
```

`result` is `trusted`, `valid`, `failed` or `none`, see the exit codes below. The other names are those of the library.

## Verify with your own trust policy

```bash
pdf-rfc3161 verify timestamped.pdf --trust-store roots.pem
```

`--trust-store` takes a file with the certificates that you trust, as PEM, DER or PKCS #7. Without it, `verify` reports only whether the timestamps are consistent; anybody could have made them. LTV data and a valid structure do not replace a trust policy.

Certificates expire. By default the newest timestamp is checked now, and every older one at the time of the next newer valid one. For a file that was never renewed, `--validation-time genTime` checks the certificates at the time of each timestamp. This does not show whether a certificate was revoked. A time like `2027-01-31` works too.

`archive --trust-store` renews a PDF only if all of its timestamps are valid and trusted.

`verify` prints a warning when the PDF was extended after its newest timestamp. That part is not covered by the timestamp. It can be LTV data, which versions before 0.4.3 added there, or a change to the document.

Exit codes of `verify`:

| Code | `result`           | Meaning                                                                                       |
| ---- | ------------------ | --------------------------------------------------------------------------------------------- |
| `0`  | `trusted`          | Every timestamp is consistent, and trusted under `--trust-store`                              |
| `2`  | `valid`            | Every timestamp is consistent, but trust was not evaluated because `--trust-store` is missing |
| `1`  | `failed` or `none` | A timestamp is not valid or cannot be read, or there is none. An error has this code too      |

`timestamp` and `archive` have the exit code `0` for success and `1` for an error.

See the [full documentation](https://github.com/mingulov/pdf-rfc3161#readme), [CLI source](https://github.com/mingulov/pdf-rfc3161/tree/main/packages/cli), and [trust-store guidance](https://github.com/mingulov/pdf-rfc3161/blob/main/docs/maintain-trust-store.md).
