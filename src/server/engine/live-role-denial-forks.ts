// @closed-union
/**
 * Role-denial ledgers of the run's lab forks (`layer: engine`, run-scoped). A fork hop records the canonical origin, yet
 * its grants and refusals never happened on the live target, so it never enters the canonical ledger. A proof round that
 * runs on its own fork needs the denials it saw THERE: it opens one ledger for that fork, which only hops dialing the
 * fork feed and only that round reads, and closes it when it gives the fork up. A hop of a fork no round opened (explore,
 * twins, ablation siblings) enters no ledger at all. Who a persona is does not change on a fork: its ledger starts with
 * the login identities the canonical one learned, and with no exchange.
 */
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'

export class ForkRoleDenialLedgers {
  readonly #open = new Map<string, LiveRoleDenialLedger>()
  readonly #fresh: () => LiveRoleDenialLedger

  constructor(fresh: () => LiveRoleDenialLedger) {
    this.#fresh = fresh
  }

  /** Open `forkId`'s ledger, no exchange recorded yet (a fork belongs to one round, so a second open is a host defect). */
  open(forkId: string): LiveRoleDenialLedger {
    if (this.#open.has(forkId)) throw new Error(`role-denial ledger of ${forkId} is already open`)
    const ledger = this.#fresh()
    this.#open.set(forkId, ledger)
    return ledger
  }

  /** The open ledger of `forkId` (`null`: no round opened one). */
  ledgerOf(forkId: string): LiveRoleDenialLedger | null {
    return this.#open.get(forkId) ?? null
  }

  close(forkId: string): void {
    this.#open.get(forkId)?.dispose()
    this.#open.delete(forkId)
  }

  dispose(): void {
    for (const forkId of [...this.#open.keys()]) this.close(forkId)
  }
}
