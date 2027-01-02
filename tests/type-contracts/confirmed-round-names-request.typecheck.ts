/**
 * Compile-time suite (type-only; never executed): a confirmed round names the request that proved it. Every
 * `@ts-expect-error` is a confirmation that names none; each sits beside a positive control. Checked by `tsconfig.json`.
 */
import type { RoundExecutionResult } from '../../src/server/verify/coding-prove/prove-round-state.ts'
import {
  confirmedSettlement,
  type ConfirmedRoundReceipt,
  type DecidingRequest,
} from '../../src/server/verify/coding-prove/settlement-result.ts'
import type { HostReceiptTarget } from '../../src/server/engine/coding-swarm/seam-host-receipt.ts'
import type { KernelWitness } from '../../src/server/verify/inline/kernel-witness-relay.ts'

declare const witness: KernelWitness
declare const anyReceipt: Readonly<Record<string, unknown>>
declare const navigatedTarget: Extract<
  DecidingRequest,
  { readonly navigatedTarget: unknown }
>['navigatedTarget']

// --- a settlement's receipt ---
export const byExchange = confirmedSettlement(witness, '/a', 'confirmed', {
  oracle: 'x',
  probeExchangeId: 'r2:3',
  exchangeIds: ['r2:3'],
})
export const byPage: ConfirmedRoundReceipt = {
  executingPage: { navigationId: 'n', origin: 'http://a', path: '/' },
  exchangeIds: [],
}
export const byNavigation: ConfirmedRoundReceipt = { navigatedTarget, exchangeIds: ['r2:4'] }
export const byChain: ConfirmedRoundReceipt = { chainId: 'c', exchangeIds: ['r2:5'] }
// @ts-expect-error a receipt that only cites its exchanges names none of them
export const citesOnly: ConfirmedRoundReceipt = { oracle: 'x', exchangeIds: ['r2:3'] }
// @ts-expect-error an untyped receipt may name none
export const untyped = confirmedSettlement(witness, '/a', 'confirmed', anyReceipt)

// --- a round's outcome ---
export const confirmed: RoundExecutionResult = {
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  receipt: { probeExchangeId: 'r2:3', exchangeIds: ['r2:3'] },
}
export const rejected: RoundExecutionResult = { confirmed: false, reasonCode: 'no' }
// @ts-expect-error a confirmed round without a receipt names no request
export const receiptless: RoundExecutionResult = { confirmed: true, reasonCode: 'kernel_confirmed' }
export const unnamed: RoundExecutionResult = {
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  // @ts-expect-error a confirmed round's receipt names its deciding request
  receipt: { exchangeIds: ['r2:3'] },
}

// --- the finding's address ---
export const named: HostReceiptTarget = { kind: 'probe_exchange', exchangeId: 'r2:3' }
// @ts-expect-error the last request on record is no address
export const guessed: HostReceiptTarget = { kind: 'last_cited_exchange' }
