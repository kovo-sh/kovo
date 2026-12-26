/**
 * C-8 nonce custody for `scoped-browser-attestor.ts`: the run-scoped settled-nonce ledger (owned by `ScopedBrowser`) and
 * the closed judgement of one binding call by the nonce it presented.
 */
// @closed-union
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../../core/budgets/run-safety-budgets-witness.ts'
import type { FrameBoundAttestedCallback } from './scoped-browser-types.ts'

/**
 * Why a call that presented the exact armed nonce attests nothing: its execution context was already gone, its frame's
 * ancestry or committed document could not be read, or its frame runs in an origin the attestor does not admit.
 */
export type ArmedNonceRefusal = 'context_unbound' | 'ancestry_unreadable' | 'origin_not_admitted'

/**
 * One binding call judged by the nonce it presented (host clock captured at callback time). `foreign_nonce` executed
 * without the armed nonce (an inert twin token, a forged or undecodable call); `armed_nonce_refused` DID execute with it.
 */
export type JudgedBindingCall =
  | { readonly kind: 'foreign_nonce' }
  | { readonly kind: 'armed_nonce_refused'; readonly why: ArmedNonceRefusal }
  | { readonly kind: 'prior'; readonly standing: PriorNonceStanding }
  | {
      readonly kind: 'accepted'
      readonly callback: FrameBoundAttestedCallback
      readonly sinkTag: string
    }

/** Ledger standing of a run's other armed nonce when a call presented it. */
export type PriorNonceStanding =
  | { readonly kind: 'settled'; readonly settledAtMs: number }
  | { readonly kind: 'unsettled' }

/** Read side of the ledger handed to one attestor: `null` = not an armed nonce of this run. */
export interface PriorNonceLookup {
  standingOf(rawNonce: string): PriorNonceStanding | null
}

/** A ledger with no armed nonces (a run-less visit): every foreign nonce stays a rejected call (fail closed). */
export const NO_PRIOR_NONCES: PriorNonceLookup = Object.freeze({ standingOf: () => null })

interface LedgerEntry {
  active: number
  settledAtMs: number | null
}

/**
 * Run-keyed ledger of every armed attestation nonce: armed while any visit carrying it is in flight, settled at the
 * host clock its last visit ended. Bounded by the registered `maxLedgerNonces` ceiling: the oldest run is evicted
 * whole (its nonces then read unknown, i.e. rejected calls: fail closed) with truncation telemetry.
 */
export class SettledNonceLedger {
  private readonly runs = new Map<string, Map<string, LedgerEntry>>()
  private size = 0

  /** Arm `nonce` for `runId` now; the returned `settle` (idempotent) records the host clock the visit ended. */
  arm(runId: string | undefined, nonce: string | undefined): { settle(): void } {
    if (runId === undefined || nonce === undefined || nonce.length === 0)
      return { settle: () => undefined }
    let run = this.runs.get(runId)
    let entry = run?.get(nonce)
    if (entry === undefined) {
      this.evictFor(runId)
      run = this.runs.get(runId) ?? new Map<string, LedgerEntry>()
      this.runs.set(runId, run)
      entry = { active: 0, settledAtMs: null }
      run.set(nonce, entry)
      this.size += 1
    }
    const held = entry
    held.active += 1
    held.settledAtMs = null
    let settled = false
    return {
      settle: () => {
        if (settled) return
        settled = true
        held.active -= 1
        if (held.active === 0) held.settledAtMs = Date.now()
      },
    }
  }

  /** The lookup of `runId`'s armed nonces other than `ownNonce` (constant-time compare per entry). */
  lookupFor(runId: string | undefined): PriorNonceLookup {
    if (runId === undefined) return NO_PRIOR_NONCES
    return {
      standingOf: rawNonce => {
        const run = this.runs.get(runId)
        if (run === undefined || rawNonce.length === 0) return null
        for (const [nonce, entry] of run) {
          if (!constantTimeStringEqual(rawNonce, nonce)) continue
          return entry.active > 0 || entry.settledAtMs === null
            ? { kind: 'unsettled' }
            : { kind: 'settled', settledAtMs: entry.settledAtMs }
        }
        return null
      },
    }
  }

  /** Owner teardown: drop every run. */
  clear(): void {
    this.runs.clear()
    this.size = 0
  }

  private evictFor(runId: string): void {
    while (this.size >= HOST_EXECUTION_ATTESTATION_BUDGETS.maxLedgerNonces) {
      const oldest = [...this.runs.keys()].find(id => id !== runId)
      const victim = oldest ?? runId
      const dropped = this.runs.get(victim)?.size ?? 0
      this.runs.delete(victim)
      this.size -= dropped
      console.warn(
        `C-8 settled-nonce ledger ceiling (${HOST_EXECUTION_ATTESTATION_BUDGETS.maxLedgerNonces}) evicted ` +
          `${dropped} nonce(s) of one run; their later calls count as rejected (fail closed).`,
      )
      if (dropped === 0) return
    }
  }
}
