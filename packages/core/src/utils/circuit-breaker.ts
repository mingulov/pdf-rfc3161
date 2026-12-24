/**
 * Circuit Breaker States
 */
export enum CircuitState {
    CLOSED = "CLOSED",
    OPEN = "OPEN",
    HALF_OPEN = "HALF_OPEN",
}

/**
 * Circuit Breaker configuration
 */
export interface CircuitBreakerConfig {
    /** Number of failures before opening the circuit (default: 5) */
    failureThreshold?: number;
    /** Time in ms before attempting half-open state (default: 30000) */
    resetTimeoutMs?: number;
    /** Success count needed to close from half-open (default: 1) */
    successThreshold?: number;
}

/**
 * Circuit Breaker for preventing cascade failures in distributed systems.
 *
 * State Machine:
 * - CLOSED: Normal operation, requests pass through
 * - OPEN: After failure threshold reached, requests fail immediately
 * - HALF_OPEN: After reset timeout, the next result decides. All requests pass
 *   until then: several certificates of one PDF often share a responder, and
 *   refusing some of them would lose LTV data of a service that works again
 *
 * Usage:
 * ```typescript
 * const breaker = new CircuitBreaker({ failureThreshold: 3, resetTimeoutMs: 30000 });
 *
 * try {
 *     return await breaker.execute(() => fetchOCSP(url, request));
 * } catch (error) {
 *     if (breaker.currentState === CircuitState.OPEN) {
 *         console.log('Service is down, circuit is open');
 *     }
 * }
 * ```
 */
export class CircuitBreaker {
    private _state: CircuitState = CircuitState.CLOSED;
    private _failureCount = 0;
    private _successCount = 0;
    private _lastFailureTime = 0;
    private readonly config: Required<CircuitBreakerConfig>;

    constructor(config: CircuitBreakerConfig = {}) {
        this.config = {
            failureThreshold: config.failureThreshold ?? 5,
            resetTimeoutMs: config.resetTimeoutMs ?? 30000,
            successThreshold: config.successThreshold ?? 1,
        };
    }

    /**
     * Current state of the circuit breaker
     */
    get currentState(): CircuitState {
        // Check if we should transition from OPEN to HALF_OPEN
        if (this._state === CircuitState.OPEN) {
            if (Date.now() - this._lastFailureTime >= this.config.resetTimeoutMs) {
                this._state = CircuitState.HALF_OPEN;
                this._successCount = 0;
            }
        }
        return this._state;
    }

    /**
     * Get current failure count
     */
    get failureCount(): number {
        return this._failureCount;
    }

    /**
     * Get current success count (in half-open state)
     */
    get successCount(): number {
        return this._successCount;
    }

    /**
     * Execute a function with circuit breaker protection
     *
     * @param fn - The async function to execute
     * @returns The result of the function
     * @throws CircuitBreakerError if circuit is open
     */
    async execute<T>(fn: () => Promise<T>): Promise<T> {
        // Check state before execution
        if (this.currentState === CircuitState.OPEN) {
            throw new CircuitBreakerError(
                `Circuit breaker is OPEN. Service unavailable. Retry after ${String(this.config.resetTimeoutMs)}ms.`,
                this.currentState
            );
        }

        try {
            const result = await fn();
            this.onSuccess();
            return result;
        } catch (error) {
            this.onFailure();
            throw error;
        }
    }

    /**
     * Force the circuit breaker into a specific state (for testing/admin)
     */
    setState(state: CircuitState): void {
        this._state = state;
        if (state === CircuitState.CLOSED) {
            this._failureCount = 0;
            this._successCount = 0;
        } else if (state === CircuitState.OPEN) {
            this._lastFailureTime = Date.now();
        }
    }

    /**
     * Reset the circuit breaker to initial state
     */
    reset(): void {
        this._state = CircuitState.CLOSED;
        this._failureCount = 0;
        this._successCount = 0;
        this._lastFailureTime = 0;
    }

    public onSuccess(): void {
        if (this._state === CircuitState.HALF_OPEN) {
            this._successCount++;
            if (this._successCount >= this.config.successThreshold) {
                this._state = CircuitState.CLOSED;
                this._failureCount = 0;
                this._successCount = 0;
            }
        } else {
            // In CLOSED state, reset failure count on success
            this._failureCount = 0;
        }
    }

    public onFailure(): void {
        this._failureCount++;
        this._lastFailureTime = Date.now();

        if (this._state === CircuitState.HALF_OPEN) {
            // Any failure in HALF_OPEN goes back to OPEN
            this._state = CircuitState.OPEN;
        } else if (this._failureCount >= this.config.failureThreshold) {
            this._state = CircuitState.OPEN;
        }
    }
}

/**
 * Error thrown when circuit breaker is open
 */
export class CircuitBreakerError extends Error {
    constructor(
        message: string,
        public readonly circuitState: CircuitState
    ) {
        super(message);
        this.name = "CircuitBreakerError";
    }
}

/**
 * A map of circuit breakers keyed by service URL.
 * Useful for managing multiple independent services.
 *
 * Serverless caveat (L7): when this map is held as a module-level
 * singleton (which is what `cert-client.ts`, `ocsp-client.ts`,
 * `crl-client.ts` do), the breaker state may persist across requests
 * in long-running serverless workers (Cloudflare Workers, AWS Lambda
 * keep-warm, Vercel Edge). A transient failure during one request can
 * trip the breaker for every subsequent request handled by the same
 * isolate until reset() is called or the isolate recycles.
 *
 * Mitigations if this matters for your deployment:
 *   - Call `reset*Circuits()` at the start of each request.
 *   - Inject your own per-request CircuitBreakerMap via a custom
 *     fetcher implementation (`RevocationDataFetcher`).
 *   - Lower `resetTimeoutMs` so OPEN -> HALF_OPEN transition is fast.
 */
/**
 * Default cap on entries per breaker map. Distinct hostile URLs must not
 * grow a persistent map without bound; eviction is oldest-first and does
 * not replace the per-completion operation budget.
 */
export const DEFAULT_CIRCUIT_BREAKER_MAX_ENTRIES = 256;

export class CircuitBreakerMap {
    private readonly breakers = new Map<string, CircuitBreaker>();
    private readonly defaultConfig: CircuitBreakerConfig;
    private readonly maxEntries: number;

    constructor(
        defaultConfig: CircuitBreakerConfig = {},
        maxEntries: number = DEFAULT_CIRCUIT_BREAKER_MAX_ENTRIES
    ) {
        if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
            throw new Error(`Invalid maxEntries ${String(maxEntries)}: integer >= 1`);
        }
        this.defaultConfig = defaultConfig;
        this.maxEntries = maxEntries;
    }

    /**
     * Get or create a circuit breaker for a specific URL. Access refreshes
     * recency; creating past the cap evicts the least-recently-used entry.
     */
    getBreaker(url: string): CircuitBreaker {
        const existing = this.breakers.get(url);
        if (existing !== undefined) {
            // Refresh recency so eviction below stays least-recently-used.
            this.breakers.delete(url);
            this.breakers.set(url, existing);
            return existing;
        }
        if (this.breakers.size >= this.maxEntries) {
            const oldest = this.breakers.keys().next();
            if (!oldest.done) this.breakers.delete(oldest.value);
        }
        const created = new CircuitBreaker(this.defaultConfig);
        this.breakers.set(url, created);
        return created;
    }

    /**
     * Execute with circuit breaker protection for a specific URL
     */
    async execute<T>(url: string, fn: () => Promise<T>): Promise<T> {
        const breaker = this.getBreaker(url);
        return breaker.execute(fn);
    }

    /**
     * Get all tracked URLs
     */
    getUrls(): string[] {
        return Array.from(this.breakers.keys());
    }

    /**
     * Get the state of a breaker for a specific URL
     */
    getState(url: string): CircuitState | undefined {
        return this.breakers.get(url)?.currentState;
    }

    /**
     * Clear all circuit breakers
     */
    reset(): void {
        for (const breaker of Array.from(this.breakers.values())) {
            breaker.reset();
        }
        this.breakers.clear();
    }

    /**
     * Record a success for a specific URL (manually call onSuccess)
     */
    recordSuccess(url: string): void {
        const breaker = this.getBreaker(url);
        breaker.onSuccess();
    }

    /**
     * Record a failure for a specific URL (manually call onFailure)
     */
    recordFailure(url: string): void {
        const breaker = this.getBreaker(url);
        breaker.onFailure();
    }

    /**
     * Remove a specific URL's circuit breaker
     */
    remove(url: string): void {
        this.breakers.delete(url);
    }
}
