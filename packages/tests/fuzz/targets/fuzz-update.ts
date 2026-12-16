import { preparePdfForTimestamp } from "../../../core/src/pdf/prepare.js";
import { updateValidationStore } from "../../../core/src/pdf/validation-store.js";
import { inputBytes, installNetworkDeny, runAsyncParse } from "./fuzz-common.js";

installNetworkDeny();

/**
 * Fuzzes both write paths over arbitrary PDF bytes: signature preparation
 * (page tree, fields) and the DSS update (existing validation streams).
 * Neither path is reached by the extraction target.
 */
export async function fuzz(buf: Buffer): Promise<void> {
    const bytes = inputBytes(buf);
    await runAsyncParse(async () => {
        await preparePdfForTimestamp(bytes);
    });
    await runAsyncParse(async () => {
        await updateValidationStore(bytes, {});
    });
}
