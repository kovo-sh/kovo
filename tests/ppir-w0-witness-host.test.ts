/**
 * PPIR Wave-0 Track B2: host settlement confirms only on a kernel-minted `KernelConfirmedVerdict` witness.
 *
 * Compile time (`tsc` is the assertion): a raw `true`, an unbranded `{ confirmed: true }` and a relayed outcome with
 * no witness are type errors at `confirmedSettlement(...)` / `relayCustodyOutcome(...)`. Runtime: a witness the real
 * kernel facade minted for a sealed `algebraic_eval` round settles cleanly, and the round's failing twin stays rejected.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { AlgebraicEvalRound } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { settleAlgebraicEvalRound } from '../src/server/kernel/index.ts'
import {
  confirmedSettlement,
  relayCustodyOutcome,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import type { KernelRelayInput } from '../src/server/verify/inline/kernel-witness-relay.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import { buildAlgebraicRound, setText } from './helpers/algebraic-eval-round-kit.ts'

/* --- Compile-time negative checks (never executed) --- */
export function forgedConfirmationsAreTypeErrors(flag: boolean): void {
  const named = { oracle: 'compute_expr', reasonCode: 'confirmed', reason: 'forged' }
  // @ts-expect-error A raw `true` is never a kernel-minted witness.
  confirmedSettlement(true, '/p', 'confirmed', {})
  // @ts-expect-error A bare boolean is never a kernel-minted witness.
  confirmedSettlement(flag, '/p', 'confirmed', {})
  // @ts-expect-error An unbranded `{ confirmed: true }` is never a kernel-minted witness.
  confirmedSettlement({ confirmed: true }, '/p', 'confirmed', {})
  // @ts-expect-error A raw `true` is never a custody outcome.
  relayCustodyOutcome(true, '/p', {})
  // @ts-expect-error A confirmed outcome must carry the witness the kernel minted for it.
  relayCustodyOutcome({ ...named, confirmed: true }, '/p', {})
  // @ts-expect-error An unbranded `{ confirmed: true }` never stands in for the witness.
  relayCustodyOutcome({ ...named, confirmed: true, witness: { confirmed: true } }, '/p', {})
  // @ts-expect-error The dispatcher's relay input itself admits no unbranded confirmation.
  const forged: KernelRelayInput = { confirmed: true }
  void forged
}

test('a kernel-minted witness settles through confirmedSettlement', () => {
  const r = settleAlgebraicEvalRound(buildAlgebraicRound().round as AlgebraicEvalRound)
  assert.ok(r.ok)
  assert.deepEqual(
    confirmedSettlement(r.verdict, '/p', r.verdict.reason, {
      oracle: 'x',
      decidingExchangeId: 'x1',
    }),
    {
      confirmed: true,
      pathTemplate: '/p',
      reasonCode: 'confirmed',
      receipt: { oracle: 'x', decidingExchangeId: 'x1' },
    },
  )
})

test('a dispatched confirmation relays its minted witness, which never leaks into the settlement', () => {
  const input = buildAlgebraicRound().round as AlgebraicEvalRound
  const out = dispatchNonAuthzCustody({ family: 'compute_expr', input })
  assert.ok(out.confirmed, out.reason)
  assert.ok(Object.isFrozen(out.witness))
  assert.deepEqual(
    relayCustodyOutcome(out, '/p', { vulnClass: 'ssti', decidingExchangeId: 'x1' }),
    {
      confirmed: true,
      pathTemplate: '/p',
      reasonCode: 'confirmed',
      receipt: { oracle: 'algebraic_eval', vulnClass: 'ssti', decidingExchangeId: 'x1' },
    },
  )
})

test('the unsolved twin of the same round carries no witness and settles as a rejection', () => {
  const b = buildAlgebraicRound()
  setText(b.arm(b.round.probe), '<p>no answer</p>')
  const input = b.round as AlgebraicEvalRound
  const out = dispatchNonAuthzCustody({ family: 'compute_expr', input })
  assert.equal(out.confirmed, false)
  assert.ok(!('witness' in out))
  assert.equal(relayCustodyOutcome(out, '/p', null).confirmed, false)
})
