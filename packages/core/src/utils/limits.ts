import { TimestampError, TimestampErrorCode, type NetworkOptions } from "../types.js";
import { MAX_TIMER_DELAY_MS } from "./clock.js";

/**
 * Runs an operation with one signal for the caller's signal and time limit.
 * After a cancellation the signal has the caller's reason, and after the time
 * limit an error with the code `TIMEOUT`.
 */
export async function withinLimits<T>(
    { signal, totalTimeout }: NetworkOptions,
    run: (signal: AbortSignal | undefined) => Promise<T>
): Promise<T> {
    if (totalTimeout !== undefined && !(totalTimeout > 0 && totalTimeout <= MAX_TIMER_DELAY_MS)) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            `Invalid totalTimeout ${String(totalTimeout)}: finite number ` +
                `in (0, ${MAX_TIMER_DELAY_MS.toString()}]`
        );
    }
    signal?.throwIfAborted();
    if (totalTimeout === undefined) return run(signal);

    const controller = new AbortController();
    const cancel = (): void => {
        controller.abort(signal?.reason);
    };
    const timer = setTimeout(() => {
        controller.abort(
            new TimestampError(
                TimestampErrorCode.TIMEOUT,
                `The time limit of ${totalTimeout.toString()} ms for the whole operation was exceeded`
            )
        );
    }, totalTimeout);
    signal?.addEventListener("abort", cancel, { once: true });
    try {
        return await run(controller.signal);
    } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", cancel);
    }
}
