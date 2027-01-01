/**
 * The one row of the open work each worker is on. Keyed by worker, so a worker never holds two: taking the next row gives
 * the last one back in the same step. Leads are claimed apart from it (`BoardLeadLifecycle`, which decides who may take).
 */
import { claimNameOf, type BoardClaimTarget } from './board-claim-names.ts'
import type { LeadWireRow } from './lead-wire-answer.ts'

/** One operation or GraphQL root field a worker holds. */
export interface FrontierLease {
  readonly claim: BoardClaimTarget
  /** `claimNameOf(claim)`. */
  readonly name: string
  readonly workerId: string
}

export type FrontierClaimResult =
  /**
   * `wire`: what the run already recorded on a claimed operation (`[]` for a GraphQL root field). `released`: the name of
   * the row the worker was on before (`null`: none, or this very row).
   */
  | {
      readonly kind: 'claimed'
      readonly wire: readonly LeadWireRow[]
      readonly released: string | null
    }
  | { readonly kind: 'refused'; readonly reason: string }

/** Why a worker that is not on row `name` cannot give it back; `holder` is who has it (`null`: nobody). */
export function notOnRowReason(name: string, holder: string | null, workerId: string): string {
  if (holder === workerId) return `you hold ${name} through a lead you claimed: release that lead`
  const state = holder === null ? 'open' : `claimed by ${holder}`
  return `${name} is ${state}: only the worker holding its claim releases a row`
}

export class ActiveFrontier {
  private readonly byWorker = new Map<string, FrontierLease>()

  /** Every held row, in claim order. */
  leases(): readonly FrontierLease[] {
    return [...this.byWorker.values()]
  }

  holderOf(name: string): string | null {
    for (const lease of this.byWorker.values()) if (lease.name === name) return lease.workerId
    return null
  }

  /** Put `workerId` on a row no other worker holds; returns the row it was on before, given back (`null`: none). */
  take(claim: BoardClaimTarget, workerId: string): FrontierLease | null {
    const previous = this.release(workerId)
    this.byWorker.set(workerId, { claim, name: claimNameOf(claim), workerId })
    return previous
  }

  /** Give back the row `workerId` is on (`null`: none). */
  release(workerId: string): FrontierLease | null {
    const held = this.byWorker.get(workerId) ?? null
    this.byWorker.delete(workerId)
    return held
  }

  clear(): void {
    this.byWorker.clear()
  }
}
