/** Explicit await boundaries for lifecycle tests, without timers. */
export function deferred<T>() {
    let resolve!: (value: T | PromiseLike<T>) => void;
    let reject!: (reason?: unknown) => void;
    const promise = new Promise<T>((resolvePromise, rejectPromise) => {
        resolve = resolvePromise;
        reject = rejectPromise;
    });
    return { promise, resolve, reject };
}

/** Run the real dependency, then hold its result at the caller's await. */
export function pauseAfter<Args extends unknown[], Result>(
    operation: (...args: Args) => Promise<Result>
) {
    const entered = deferred<undefined>();
    const resume = deferred<undefined>();
    return {
        entered: entered.promise,
        resume,
        run: async (...args: Args): Promise<Result> => {
            const result = await operation(...args);
            entered.resolve(undefined);
            await resume.promise;
            return result;
        },
    };
}
