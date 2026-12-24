import { expect } from "vitest";

/**
 * Checks that the work since `started` (from `performance.now()`) was quick. With
 * coverage, the time says nothing about the code: the counters make tight loops up
 * to 24 times slower. CI also runs the tests without coverage.
 */
export function expectQuick(started: number, maxMilliseconds: number): void {
    const elapsed = performance.now() - started;
    if (process.env.COUNTS_COVERAGE !== "true") expect(elapsed).toBeLessThan(maxMilliseconds);
}
