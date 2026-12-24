import {
    PDFArray,
    PDFDict,
    type PDFDocument,
    PDFHexString,
    PDFName,
    PDFNull,
    PDFObject,
    PDFRawStream,
    PDFRef,
} from "pdf-lib-incremental-save";
import { type Bytes, TimestampError, TimestampErrorCode, type ExtractOptions } from "../types.js";
import { bytesToHex, toArrayBuffer } from "../utils.js";
import { toBytes } from "../utils/input.js";
import { subtleCrypto } from "../utils/web-crypto.js";
import type { LTVData } from "./ltv.js";
import {
    applyLastRevisionXrefFormat,
    assertIncrementalWriterHeadroom,
    assertPdfNotCutOff,
    checkedRegister,
    concatUpdate,
    restoreLargestObjectNumber,
} from "./internals.js";
import { collectAcroFormFields } from "./field-traversal.js";
import { decodePdfStream, loadPdfDocument, PdfWorkBudget } from "./load.js";

export interface ValidationStoreUpdate {
    validationData?: LTVData;
    vri?: VriMutation;
}

type ValidationArrayKey = "Certs" | "CRLs" | "OCSPs";

const MAX_FIELD_PARENT_DEPTH = 256;

interface ValidationArray {
    array: PDFArray;
    ref?: PDFRef;
}

interface ValidationArrayUpdate {
    key: ValidationArrayKey;
    bytes: Uint8Array[];
}

interface ResolvedPdfValue<T extends PDFObject> {
    value: T;
    ref?: PDFRef;
}

interface VriMutation {
    fieldName: string;
    validationData: LTVData;
}

function validationStoreError(message: string, cause?: unknown): TimestampError {
    return new TimestampError(TimestampErrorCode.PDF_ERROR, message, cause);
}

function resolvePdfValue<T extends PDFObject>(
    context: PDFDocument["context"],
    rawValue: PDFObject | undefined,
    isExpectedType: (value: PDFObject) => value is T,
    description: string,
    expectedType: string
): ResolvedPdfValue<T> | undefined {
    if (rawValue === undefined) {
        return undefined;
    }

    const ref = rawValue instanceof PDFRef ? rawValue : undefined;
    const value = ref === undefined ? rawValue : context.lookup(ref);
    // Both mean the same as a missing entry (ISO 32000-1, 7.3.9 and 7.3.10).
    if (value === undefined || value === PDFNull) {
        return undefined;
    }
    if (!isExpectedType(value)) {
        throw validationStoreError(`${description} must be a ${expectedType}`);
    }

    return ref === undefined ? { value } : { value, ref };
}

function resolveDss(pdfDoc: PDFDocument): { dss: PDFDict; ref?: PDFRef } {
    const context = pdfDoc.context;
    const dssName = PDFName.of("DSS");
    const resolved = resolvePdfValue(
        context,
        pdfDoc.catalog.get(dssName),
        (value): value is PDFDict => value instanceof PDFDict,
        "DSS entry",
        "PDF dictionary"
    );

    if (resolved !== undefined) {
        return { dss: resolved.value, ref: resolved.ref };
    }

    const dss = context.obj({ Type: PDFName.of("DSS") });
    const ref = checkedRegister(context, dss);
    pdfDoc.catalog.set(dssName, ref);
    return { dss, ref };
}

function findExistingDss(pdfDoc: PDFDocument): ResolvedPdfValue<PDFDict> | undefined {
    return resolvePdfValue(
        pdfDoc.context,
        pdfDoc.catalog.get(PDFName.of("DSS")),
        (value): value is PDFDict => value instanceof PDFDict,
        "DSS entry",
        "PDF dictionary"
    );
}

function resolveValidationArray(
    context: PDFDocument["context"],
    dss: PDFDict,
    key: ValidationArrayKey,
    createIfMissing: boolean
): ValidationArray | undefined {
    const keyName = PDFName.of(key);
    const resolved = resolvePdfValue(
        context,
        dss.get(keyName),
        (value): value is PDFArray => value instanceof PDFArray,
        `${key} entry`,
        "PDF array"
    );

    if (resolved !== undefined) {
        return { array: resolved.value, ref: resolved.ref };
    }

    if (!createIfMissing) {
        return undefined;
    }

    const array = PDFArray.withContext(context);
    dss.set(keyName, array);
    return { array };
}

/** The entries of a list that lead to a stream. Readers can use no others. */
function streamReferences(context: PDFDocument["context"], list: PDFArray): PDFRef[] {
    return list
        .asArray()
        .filter((entry) => entry instanceof PDFRef)
        .filter((ref) => context.lookup(ref) instanceof PDFRawStream);
}

function existingStreamRefs(
    context: PDFDocument["context"],
    array: PDFArray,
    key: ValidationArrayKey,
    budget: PdfWorkBudget
): Map<string, PDFRef> {
    const refs = new Map<string, PDFRef>();
    const decoded = new Set<PDFRef>();

    for (const ref of streamReferences(context, array)) {
        const stream = context.lookup(ref);
        if (decoded.has(ref) || !(stream instanceof PDFRawStream)) continue;
        decoded.add(ref);

        try {
            refs.set(bytesToHex(decodePdfStream(stream, budget)), ref);
        } catch (error) {
            throw validationStoreError(`${key} stream could not be decoded`, error);
        }
    }

    return refs;
}

function appendValidationData(
    context: PDFDocument["context"],
    snapshot: ReturnType<PDFDocument["takeSnapshot"]>,
    validationArray: ValidationArray | undefined,
    update: ValidationArrayUpdate,
    budget: PdfWorkBudget
): PDFRef[] {
    if (validationArray === undefined) {
        return [];
    }

    const refs = existingStreamRefs(context, validationArray.array, update.key, budget);
    const selectedRefs: PDFRef[] = [];
    const selectedKeys = new Set<string>();
    let changed = false;

    for (const bytes of update.bytes) {
        const byteKey = bytesToHex(bytes);
        let ref = refs.get(byteKey);
        if (ref === undefined) {
            const stream = PDFRawStream.of(PDFDict.withContext(context), bytes);
            ref = checkedRegister(context, stream);
            validationArray.array.push(ref);
            refs.set(byteKey, ref);
            snapshot.markRefForSave(ref);
            changed = true;
        }

        if (!selectedKeys.has(byteKey)) {
            selectedKeys.add(byteKey);
            selectedRefs.push(ref);
        }
    }

    if (changed && validationArray.ref) {
        snapshot.markRefForSave(validationArray.ref);
    }

    return selectedRefs;
}

function resolveSignatureField(pdfDoc: PDFDocument, fieldName: string): ResolvedPdfValue<PDFDict> {
    const context = pdfDoc.context;
    let matches: ResolvedPdfValue<PDFDict>[];
    try {
        matches = collectAcroFormFields(pdfDoc, { strictParentLinks: true })
            .filter((field) => field.fieldName === fieldName)
            .map((field) =>
                field.ref === undefined
                    ? { value: field.field }
                    : { value: field.field, ref: field.ref }
            );
    } catch (error) {
        throw validationStoreError(error instanceof Error ? error.message : String(error), error);
    }

    if (matches.length === 0) {
        throw validationStoreError(`Signature field "${fieldName}" was not found`);
    }
    if (matches.length !== 1) {
        throw validationStoreError(`Signature field "${fieldName}" is ambiguous`);
    }

    const field = matches[0];
    if (field === undefined) {
        throw validationStoreError(`Signature field "${fieldName}" was not found`);
    }
    const inheritedFieldValue = (key: string): PDFObject | undefined => {
        const identities = new Set<PDFObject>();
        let current = field;
        for (let depth = 0; depth < MAX_FIELD_PARENT_DEPTH; depth++) {
            const identity = current.ref ?? current.value;
            if (identities.has(identity)) {
                throw validationStoreError(`Field "${fieldName}" /Parent chain contains a cycle`);
            }
            identities.add(identity);

            const value = current.value.get(PDFName.of(key));
            if (value !== undefined) {
                return value;
            }
            const rawParent = current.value.get(PDFName.of("Parent"));
            const parent = resolvePdfValue(
                context,
                rawParent,
                (value): value is PDFDict => value instanceof PDFDict,
                `Field "${fieldName}" /Parent`,
                "PDF dictionary"
            );
            if (parent === undefined) {
                return undefined;
            }
            if (!(rawParent instanceof PDFRef) || parent.ref === undefined) {
                throw validationStoreError(
                    `Field "${fieldName}" /Parent must be an exact indirect field reference`
                );
            }
            current = parent;
        }
        throw validationStoreError(
            `Field "${fieldName}" /Parent chain exceeds the supported depth`
        );
    };
    const fieldType = resolvePdfValue(
        context,
        inheritedFieldValue("FT"),
        (value): value is PDFName => value instanceof PDFName,
        `Field "${fieldName}" /FT`,
        "PDF name"
    );
    if (fieldType?.value.toString() !== "/Sig") {
        throw validationStoreError(`Field "${fieldName}" must have /FT /Sig`);
    }
    return field;
}

async function vriKeyForSignatureField(pdfDoc: PDFDocument, fieldName: string): Promise<PDFName> {
    const field = resolveSignatureField(pdfDoc, fieldName);
    const signature = resolvePdfValue(
        pdfDoc.context,
        (() => {
            const parentValues = new Set<PDFObject>();
            let current = field;
            for (let depth = 0; depth < MAX_FIELD_PARENT_DEPTH; depth++) {
                const identity = current.ref ?? current.value;
                if (parentValues.has(identity)) {
                    throw validationStoreError(
                        `Signature field "${fieldName}" /Parent chain contains a cycle`
                    );
                }
                parentValues.add(identity);
                const value = current.value.get(PDFName.of("V"));
                if (value !== undefined) {
                    return value;
                }
                const rawParent = current.value.get(PDFName.of("Parent"));
                const parent = resolvePdfValue(
                    pdfDoc.context,
                    rawParent,
                    (value): value is PDFDict => value instanceof PDFDict,
                    `Signature field "${fieldName}" /Parent`,
                    "PDF dictionary"
                );
                if (parent === undefined) {
                    return undefined;
                }
                if (!(rawParent instanceof PDFRef) || parent.ref === undefined) {
                    throw validationStoreError(
                        `Signature field "${fieldName}" /Parent must be an exact indirect field reference`
                    );
                }
                current = parent;
            }
            throw validationStoreError(
                `Signature field "${fieldName}" /Parent chain exceeds the supported depth`
            );
        })(),
        (value): value is PDFDict => value instanceof PDFDict,
        `Signature field "${fieldName}" /V`,
        "PDF dictionary"
    );
    if (signature === undefined) {
        throw validationStoreError(`Signature field "${fieldName}" is unsigned`);
    }

    const contents = resolvePdfValue(
        pdfDoc.context,
        signature.value.get(PDFName.of("Contents")),
        (value): value is PDFHexString => value instanceof PDFHexString,
        `Signature field "${fieldName}" /Contents`,
        "PDF hex string"
    );
    if (contents === undefined) {
        throw validationStoreError(
            `Signature field "${fieldName}" /Contents must be a PDF hex string`
        );
    }

    const contentsValueBytes = contents.value.asBytes();
    const hash = new Uint8Array(
        await subtleCrypto().digest("SHA-1", toArrayBuffer(contentsValueBytes))
    );
    return PDFName.of(bytesToHex(hash).toUpperCase());
}

function resolveVriDictionary(
    context: PDFDocument["context"],
    dss: PDFDict
): ResolvedPdfValue<PDFDict> {
    const existing = resolvePdfValue(
        context,
        dss.get(PDFName.of("VRI")),
        (value): value is PDFDict => value instanceof PDFDict,
        "DSS /VRI",
        "PDF dictionary"
    );
    if (existing !== undefined) {
        return existing;
    }

    const vri = context.obj({});
    dss.set(PDFName.of("VRI"), vri);
    return { value: vri };
}

function resolveVriEntry(
    context: PDFDocument["context"],
    vri: PDFDict,
    key: PDFName
): ResolvedPdfValue<PDFDict> {
    const existing = resolvePdfValue(
        context,
        vri.get(key),
        (value): value is PDFDict => value instanceof PDFDict,
        `VRI entry ${key.decodeText()}`,
        "PDF dictionary"
    );
    if (existing !== undefined) {
        return existing;
    }

    const entry = context.obj({ Type: PDFName.of("VRI") });
    vri.set(key, entry);
    return { value: entry };
}

const VRI_VALIDATION_KEYS = [
    { vri: "Cert", dss: "Certs" },
    { vri: "CRL", dss: "CRLs" },
    { vri: "OCSP", dss: "OCSPs" },
] as const;

/** Marks the innermost object of its own that contains a changed value. */
function markForSave(
    snapshot: ReturnType<PDFDocument["takeSnapshot"]>,
    ...containers: ({ ref?: PDFRef } | undefined)[]
): void {
    const ref = containers.find((container) => container?.ref !== undefined)?.ref;
    // The catalog, which contains all of them, is always saved.
    if (ref !== undefined) snapshot.markRefForSave(ref);
}

/**
 * Removes the entries that lead to no stream. A new object could otherwise get
 * the number of a missing one, and so become an entry of this list.
 */
function dropDeadEntries(context: PDFDocument["context"], list: PDFArray): boolean {
    const usable = streamReferences(context, list);
    if (usable.length === list.size()) return false;
    while (list.size() > 0) list.remove(list.size() - 1);
    for (const ref of usable) list.push(ref);
    return true;
}

/**
 * Prepares the data that another program has written. Everything that the entry
 * of one signature names must also be in the lists for the whole file.
 */
function repairExistingData(
    context: PDFDocument["context"],
    snapshot: ReturnType<PDFDocument["takeSnapshot"]>,
    dss: ResolvedPdfValue<PDFDict>
): void {
    for (const { dss: key } of VRI_VALIDATION_KEYS) {
        const list = resolveValidationArray(context, dss.value, key, false);
        if (list !== undefined && dropDeadEntries(context, list.array)) {
            markForSave(snapshot, list, dss);
        }
    }

    const vri = resolvePdfValue(
        context,
        dss.value.get(PDFName.of("VRI")),
        (value): value is PDFDict => value instanceof PDFDict,
        "DSS /VRI",
        "PDF dictionary"
    );
    for (const [entryKey, rawEntry] of vri?.value.entries() ?? []) {
        const name = `VRI entry ${entryKey.decodeText()}`;
        const entry = resolvePdfValue(
            context,
            rawEntry,
            (value): value is PDFDict => value instanceof PDFDict,
            name,
            "PDF dictionary"
        );
        if (entry === undefined) {
            vri?.value.delete(entryKey);
            markForSave(snapshot, vri, dss);
            continue;
        }

        const type = resolvePdfValue(
            context,
            entry.value.get(PDFName.of("Type")),
            (value): value is PDFName => value instanceof PDFName,
            `${name} /Type`,
            "PDF name"
        );
        if (type === undefined) {
            entry.value.set(PDFName.of("Type"), PDFName.of("VRI"));
            markForSave(snapshot, entry, vri, dss);
        } else if (type.value.toString() !== "/VRI") {
            throw validationStoreError(`${name} /Type must be /VRI`);
        }

        for (const { vri: vriKey, dss: dssKey } of VRI_VALIDATION_KEYS) {
            const list = resolvePdfValue(
                context,
                entry.value.get(PDFName.of(vriKey)),
                (value): value is PDFArray => value instanceof PDFArray,
                `VRI /${vriKey}`,
                "PDF array"
            );
            if (list === undefined) continue;
            if (dropDeadEntries(context, list.value)) markForSave(snapshot, list, entry, vri, dss);

            const global = resolveValidationArray(
                context,
                dss.value,
                dssKey,
                list.value.size() > 0
            );
            const known = new Set(global?.array.asArray());
            for (const ref of list.value.asArray()) {
                if (known.has(ref)) continue;
                known.add(ref);
                global?.array.push(ref);
                markForSave(snapshot, global, dss);
            }
        }
    }
}

function mergeVriReferences(
    context: PDFDocument["context"],
    snapshot: ReturnType<PDFDocument["takeSnapshot"]>,
    entry: ResolvedPdfValue<PDFDict>,
    key: "Cert" | "CRL" | "OCSP",
    refs: PDFRef[]
): void {
    if (refs.length === 0) {
        return;
    }

    const keyName = PDFName.of(key);
    const existing = resolvePdfValue(
        context,
        entry.value.get(keyName),
        (value): value is PDFArray => value instanceof PDFArray,
        `VRI /${key}`,
        "PDF array"
    );
    const array = existing?.value ?? PDFArray.withContext(context);
    if (existing === undefined) {
        entry.value.set(keyName, array);
    }

    const knownRefs = new Set(array.asArray());
    let changed = existing === undefined;
    for (const ref of refs) {
        if (!knownRefs.has(ref)) {
            knownRefs.add(ref);
            array.push(ref);
            changed = true;
        }
    }

    if (changed && existing?.ref) {
        snapshot.markRefForSave(existing.ref);
    }
    if (changed && entry.ref) {
        snapshot.markRefForSave(entry.ref);
    }
}

function updateVri(
    pdfDoc: PDFDocument,
    snapshot: ReturnType<PDFDocument["takeSnapshot"]>,
    dss: PDFDict,
    key: PDFName,
    references: Record<ValidationArrayKey, PDFRef[]>
): void {
    const vri = resolveVriDictionary(pdfDoc.context, dss);
    const entry = resolveVriEntry(pdfDoc.context, vri.value, key);

    mergeVriReferences(pdfDoc.context, snapshot, entry, "Cert", references.Certs);
    mergeVriReferences(pdfDoc.context, snapshot, entry, "CRL", references.CRLs);
    mergeVriReferences(pdfDoc.context, snapshot, entry, "OCSP", references.OCSPs);

    if (vri.ref) {
        snapshot.markRefForSave(vri.ref);
    }
    if (entry.ref) {
        snapshot.markRefForSave(entry.ref);
    }
}

/**
 * Adds validation material to a PDF Document Security Store without replacing
 * existing DSS entries or VRI data.
 */
export async function updateValidationStore(
    pdf: Uint8Array | ArrayBuffer,
    update: ValidationStoreUpdate,
    options?: ExtractOptions
): Promise<Bytes> {
    const pdfBytes = toBytes(pdf, "pdf");
    try {
        assertPdfNotCutOff(pdfBytes);
        const pdfDoc = await loadPdfDocument(pdfBytes, {
            ignoreEncryption: options?.ignoreEncryption ?? false,
        });
        const context = pdfDoc.context;
        restoreLargestObjectNumber(pdfBytes, context);
        if (update.vri !== undefined && pdfDoc.catalog.has(PDFName.of("VRI"))) {
            throw validationStoreError(
                "Catalog /VRI is not permitted; VRI must be stored under DSS"
            );
        }
        let vriKey: PDFName | undefined;
        const existingDss = findExistingDss(pdfDoc);
        if (update.vri !== undefined) {
            vriKey = await vriKeyForSignatureField(pdfDoc, update.vri.fieldName);
        }
        const snapshot = pdfDoc.takeSnapshot();
        if (existingDss !== undefined) {
            // Before a new object can get the number of a missing one.
            repairExistingData(context, snapshot, existingDss);
        }
        const { dss, ref: dssRef } = resolveDss(pdfDoc);

        const validationData = update.vri?.validationData ?? update.validationData;
        const arrayUpdates: ValidationArrayUpdate[] = [
            { key: "Certs", bytes: validationData?.certificates ?? [] },
            { key: "CRLs", bytes: validationData?.crls ?? [] },
            { key: "OCSPs", bytes: validationData?.ocspResponses ?? [] },
        ];
        const references: Record<ValidationArrayKey, PDFRef[]> = {
            Certs: [],
            CRLs: [],
            OCSPs: [],
        };

        const budget = new PdfWorkBudget(pdfBytes.length);
        for (const arrayUpdate of arrayUpdates) {
            const validationArray = resolveValidationArray(
                context,
                dss,
                arrayUpdate.key,
                arrayUpdate.bytes.length > 0
            );
            references[arrayUpdate.key] = appendValidationData(
                context,
                snapshot,
                validationArray,
                arrayUpdate,
                budget
            );
        }

        if (update.vri !== undefined) {
            if (vriKey === undefined) {
                throw validationStoreError("VRI key could not be resolved");
            }
            updateVri(pdfDoc, snapshot, dss, vriKey, references);
        }

        if (dssRef) {
            snapshot.markRefForSave(dssRef);
        }

        const catalogRef = context.trailerInfo.Root;
        if (catalogRef instanceof PDFRef) {
            snapshot.markRefForSave(catalogRef);
        }

        // saveIncremental picks PDFStreamWriter when the parser saw an xref
        // stream (pdfFileDetails.useObjectStreams). The update section must use
        // the same cross-reference format as the revision it chains to, i.e.
        // the input's LAST one: CoreGraphics refuses a section whose /Prev
        // points at the other format (PR#63). pdf-lib's own flag is set by any
        // xref stream anywhere in the history, so re-derive it from the tail.
        // PDFStreamWriter invents ObjStm/XRef refs outside checkedRegister, so
        // decide the format first, then prove the allocation headroom.
        applyLastRevisionXrefFormat(pdfBytes, context);
        assertIncrementalWriterHeadroom(context);
        const incrementalBytes = await pdfDoc.saveIncremental(snapshot);
        return concatUpdate(pdfBytes, incrementalBytes);
    } catch (error) {
        if (error instanceof TimestampError) {
            throw error;
        }
        throw validationStoreError(
            `Failed to update PDF validation store: ${error instanceof Error ? error.message : String(error)}`,
            error
        );
    }
}
