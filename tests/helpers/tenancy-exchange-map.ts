/**
 * Exchange-wise maps over a legacy `TenancyCanaryInput` (every slot, list, and own-FK witness arm), shared by the tenancy
 * parity-corpus test helpers.
 */
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../src/server/kernel/support/tenancy-types.ts'

/** `input` with `f` applied to every exchange it carries (slots, lists, and the own-FK witness arms). */
export function mapTenancyExchanges(
  input: TenancyCanaryInput,
  f: (x: TenancyCanaryExchange) => TenancyCanaryExchange,
): TenancyCanaryInput {
  const i = input
  const w = i.secondaryFkAttachWitness
  const list = (xs: readonly TenancyCanaryExchange[] | undefined) => xs?.map(f)
  return {
    ...i,
    ...(i.victimSetupExchange ? { victimSetupExchange: f(i.victimSetupExchange) } : {}),
    ...(i.beforeReadExchange ? { beforeReadExchange: f(i.beforeReadExchange) } : {}),
    probeExchange: f(i.probeExchange),
    ...(i.afterReadExchange ? { afterReadExchange: f(i.afterReadExchange) } : {}),
    ...(i.attackerBaselineExchange
      ? { attackerBaselineExchange: f(i.attackerBaselineExchange) }
      : {}),
    ...(i.anonExchanges ? { anonExchanges: list(i.anonExchanges) } : {}),
    ...(i.controlExchanges ? { controlExchanges: list(i.controlExchanges) } : {}),
    ...(i.transcript ? { transcript: list(i.transcript) } : {}),
    priorRunGrants: i.priorRunGrants.map(f),
    ...(w
      ? {
          secondaryFkAttachWitness: {
            ...w,
            ownWrites: [
              { ...w.ownWrites[0], exchange: f(w.ownWrites[0].exchange) },
              { ...w.ownWrites[1], exchange: f(w.ownWrites[1].exchange) },
            ],
            controlAfterRead: f(w.controlAfterRead),
          },
        }
      : {}),
  }
}

/**
 * A live round's sequential prove-host stamps on a legacy unstamped capsule: each exchange that has no stamp yet is sent
 * and completed in its `seq` slot (`[2 seq, 2 seq + 1]`), so no two exchanges overlap (the causal handle-flow cone orders
 * its traced hop on host stamps only, W1.7). An exchange with no recorded `seq` stays unstamped.
 */
export function stampHostOrderBySeq(input: TenancyCanaryInput): TenancyCanaryInput {
  return mapTenancyExchanges(input, x =>
    typeof x.seq === 'number' && x.sentOrder === undefined && x.doneOrder === undefined
      ? { ...x, sentOrder: x.seq * 2, doneOrder: x.seq * 2 + 1 }
      : x,
  )
}
