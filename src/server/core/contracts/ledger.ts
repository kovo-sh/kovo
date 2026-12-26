/**
 * Record-first ledger of one contract scope: a trip is in memory before any outlet runs and before anything throws, so
 * neither a `catch` around the check nor a failing outlet can hide it.
 */
import { describeViolation, type ContractId, type ContractViolation } from './contract.ts'

/** The first violation of one contract and how often it tripped (outlets receive every single trip). */
export interface ContractTrip {
  readonly first: ContractViolation
  readonly count: number
}

export interface ContractOutlet {
  readonly name: string
  readonly emit: (violation: ContractViolation) => void
}

export class ContractLedger {
  /** One entry per declared contract, so a repeated diagnostic cannot grow it. */
  readonly #trips = new Map<ContractId, ContractTrip>()
  readonly #outletFaults = new Map<string, number>()
  readonly #outlets: readonly ContractOutlet[]

  constructor(outlets: readonly ContractOutlet[]) {
    this.#outlets = outlets
  }

  record(violation: ContractViolation): void {
    const seen = this.#trips.get(violation.id)
    this.#trips.set(violation.id, {
      first: seen?.first ?? violation,
      count: (seen?.count ?? 0) + 1,
    })
    for (const { name, emit } of this.#outlets) {
      try {
        emit(violation)
      } catch (err) {
        // The trip stays recorded and still throws; a lost copy is itself a failure `assertClean` reports.
        this.#outletFaults.set(name, (this.#outletFaults.get(name) ?? 0) + 1)
        const error = err instanceof Error ? err.name : typeof err
        console.warn(
          JSON.stringify({
            event: 'contract.outlet_failed',
            outlet: name,
            id: violation.id,
            error,
          }),
        )
      }
    }
  }

  trips(): readonly ContractTrip[] {
    return [...this.#trips.values()]
  }

  /** Throws unless every trip is `tolerated` and every outlet accepted every trip. */
  assertClean(tolerated: (violation: ContractViolation) => boolean): void {
    const bad = this.trips().filter(trip => !tolerated(trip.first))
    const lines = [
      ...bad.map(
        ({ first, count }) => `${describeViolation(first)}${count > 1 ? ` x${count}` : ''}`,
      ),
      ...[...this.#outletFaults].map(([name, count]) => `outlet ${name} failed x${count}`),
    ]
    if (lines.length === 0) return
    const trips = `${bad.length} ${bad.length === 1 ? 'trip' : 'trips'}`
    throw new Error(`ContractScope: ${trips}: ${lines.join('; ')}`)
  }
}
