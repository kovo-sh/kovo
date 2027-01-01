/**
 * Request-broker refusal and failure classes: admission denial, circuit / throttle refusals, operator approval and
 * redaction capacity. Split out of `broker-types.ts` (behavior-preserving), which re-exports every public symbol here;
 * each class is defined only in this module.
 */
import type { BrokerRejection } from '../../core/fx/index.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export class BrokerDenied extends Error {
  static {
    brandAcrossModuleCopies(this, 'BrokerDenied')
  }

  /** Closed-enum admission reason (`malformed_path`, `out_of_scope`, ...) when the denial came from admission. */
  readonly reasonCode: string | undefined
  /**
   * Admission `matchedRule` (e.g. `explicit_denylist:path` vs `explicit_denylist:origin:<origin>`): disambiguates the
   * denial's scope where one `reasonCode` covers both a single path and a whole origin.
   */
  readonly matchedRule: string | undefined
  #answered = false
  constructor(message: string, reasonCode?: string, matchedRule?: string) {
    super(message)
    this.name = 'BrokerDenied'
    this.reasonCode = reasonCode
    this.matchedRule = matchedRule
  }

  /** The target had answered a hop of this exchange before the refusal (e.g. the next hop's address was refused). */
  get answered(): boolean {
    return this.#answered
  }

  /** Monotonic: the exchange that propagates this refusal already holds a response. */
  markAnswered(): void {
    this.#answered = true
  }
}

export const toBrokerDenied = (rejection: BrokerRejection): BrokerDenied =>
  new BrokerDenied(
    rejection.message,
    typeof rejection.meta?.reasonCode === 'string' ? rejection.meta.reasonCode : undefined,
    typeof rejection.meta?.matchedRule === 'string' ? rejection.meta.matchedRule : undefined,
  )

/**
 * Whether the refused exchange put any bytes on the wire: `unsent` only for an admission refusal before the exchange's
 * first dispatch (re-admitting the same request is then exact); `sent` once any hop of the exchange was dispatched (a
 * response-capture / wire-error trip, or a later redirect / re-auth hop refused) — the target may already have acted.
 */
export type CircuitOpenWire = 'unsent' | 'sent'

/** `transient`: the circuit half-opens or refills, so waiting can help; `terminal`: a spent budget, closed for the run. */
export type CircuitRecovery = 'transient' | 'terminal'

/** What an open circuit and a rate-limit deferral share: the origin, why, and whether the exchange reached the wire. */
abstract class BrokerAdmissionStop extends Error {
  readonly origin: string
  readonly reason: string
  #wire: CircuitOpenWire
  constructor(message: string, origin: string, reason: string, wire: CircuitOpenWire) {
    super(message)
    this.origin = origin
    this.reason = reason
    this.#wire = wire
  }

  get wire(): CircuitOpenWire {
    return this.#wire
  }

  /** Monotonic: the exchange that propagates this refusal had already dispatched a hop. */
  markWireSent(): void {
    this.#wire = 'sent'
  }
}

/** `scope: 'route'` = only that (origin, method, route[, Server Action]) is cooling down; siblings stay reachable. */
export class BrokerCircuitOpen extends BrokerAdmissionStop {
  static {
    brandAcrossModuleCopies(this, 'BrokerCircuitOpen')
  }

  readonly scope: 'origin' | 'route'
  readonly routeTemplate?: string
  readonly recovery: CircuitRecovery
  constructor(
    origin: string,
    reason: string,
    wire: CircuitOpenWire,
    scope: 'origin' | 'route' = 'origin',
    routeTemplate?: string,
    recovery: CircuitRecovery = 'transient',
  ) {
    super(`Defensive circuit breaker opened for ${origin}: ${reason}`, origin, reason, wire)
    this.name = 'BrokerCircuitOpen'
    this.scope = scope
    this.recovery = recovery
    if (routeTemplate !== undefined) this.routeTemplate = routeTemplate
  }
}

/**
 * Admission deferred by target rate limiting (Retry-After / queue wait over budget) — never a network timeout, and
 * never a hard circuit: the deferred hop sent nothing, so callers wait out `retryAfterMs` (or surface the typed
 * `BROKER_THROTTLED` fact) instead of failing as circuit-open. A sibling of `BrokerCircuitOpen`, never an instance of
 * it: the origin is up, so a consumer that stops on either names both.
 */
export class BrokerThrottled extends BrokerAdmissionStop {
  static {
    brandAcrossModuleCopies(this, 'BrokerThrottled')
  }

  readonly code = 'BROKER_THROTTLED'
  readonly retryAfterMs: number
  constructor(origin: string, retryAfterMs: number, detail: string) {
    const waitMs = Number.isFinite(retryAfterMs) ? Math.max(0, Math.ceil(retryAfterMs)) : 0
    const reason = `rate-limited, deferred ${Math.ceil(waitMs / 1000)}s (${detail}).`
    super(`Rate-limit admission deferral for ${origin}: ${reason}`, origin, reason, 'unsent')
    this.name = 'BrokerThrottled'
    this.retryAfterMs = waitMs
  }
}

/** The `BrokerThrottled` pre-wire deferral on `err` or its `cause` chain (cycle-safe), else `null`. */
export function brokerThrottleOf(err: unknown): BrokerThrottled | null {
  const seen = new Set<unknown>()
  for (let cur: unknown = err; cur !== null && typeof cur === 'object' && !seen.has(cur);) {
    if (cur instanceof BrokerThrottled) return cur
    seen.add(cur)
    cur = (cur as { cause?: unknown }).cause
  }
  return null
}

export class BrokerApprovalRequired extends Error {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  constructor(origin: string, method: string, pathAndQuery: string) {
    super(`Tier 3 operator approval required for ${method} ${origin}${pathAndQuery}`)
    this.name = 'BrokerApprovalRequired'
    this.origin = origin
    this.method = method
    this.pathAndQuery = pathAndQuery
  }
}

export class RedactionCapacityError extends Error {
  readonly runId: string
  readonly cap: number
  readonly activeCount: number
  constructor(runId: string, cap: number, activeCount: number) {
    super(
      `Redaction registry capacity (${cap}) exceeded for run "${runId}" (${activeCount} active secrets); failing closed instead of evicting live secrets.`,
    )
    this.name = 'RedactionCapacityError'
    this.runId = runId
    this.cap = cap
    this.activeCount = activeCount
  }
}
