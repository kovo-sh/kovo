/**
 * An attached stack without a database whose siblings this host cannot freeze in `S_0`: the real checkout runs over the
 * real attach router (`helpers/attached-stack.ts`), and every refusal keeps the live target closed. Also trips each lab
 * fork contract on its broken state.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  ContractViolationError,
  createContractScope,
  currentContractScope,
  withContractScope,
  type ContractScope,
} from '../src/server/core/contracts/index.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  checkLeasesReaped,
  checkUniverseTupleAligned,
  inRunContracts,
} from '../src/server/runtime/lab/lab-fork-contracts.ts'
import {
  checkoutFork,
  targetIsForkable,
  targetProvenForkable,
} from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attached, ORIGIN, STATELESS } from './helpers/attached-stack.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import type { ShimTopology } from './helpers/sealed-egress-docker-shim.ts'

const enforce = () => createContractScope({ kind: 'enforce', expectDiagnostics: [] })

/** Proof rounds checking a fork out of the attached `topology`, as the prove host does. */
function roundsOn(t: TestContext, topology: ShimTopology) {
  const stack = attached(t, topology)
  const counters = new Map<string, number>()
  const core = {
    forkUniverse: boundForkUniverse(stack.port),
    targetOrigin: ORIGIN,
    onCounter: (name: string, by = 1) => void counters.set(name, (counters.get(name) ?? 0) + by),
  }
  const round = () => ({
    signal: t.signal,
    clock: new ProveRoundClock(liveHostRuntime),
    explore: false,
    ...{ round: 1 as const, mints: new Map(), oobMints: [], fork: newSharedRoundForkLedger() },
  })
  return {
    stack,
    core,
    round,
    checkout: () => checkoutFork(core, round()),
    count: (name: string) => counters.get(`coding_prove.fork.${name}`) ?? 0,
  }
}

describe('an attached stack whose siblings this host cannot freeze', { concurrency: true }, () => {
  it('is asked once per round, never retried, and never opens the live target', async t => {
    const scope = enforce()
    await withContractScope(scope, async () => {
      const r = roundsOn(t, STATELESS)
      for (let round = 0; round < 5; round += 1) {
        const checkout = await r.checkout()
        assert.ok(checkout.kind === 'failed', 'failed, never unforkable: no twin runs live')
        const { failure } = checkout
        assert.equal(failure.kind === 'refused' && failure.refusal, 's0_freeze_refused')
      }
      // Each round asks for the fork, then for the attestation, and none asks twice.
      assert.equal(r.stack.state.discoveries, 10)
      assert.equal(r.count('checkout_retried'), 0)
      assert.equal(await targetIsForkable(r.core, r.round()), true, 'a live write stays closed')
      assert.equal(await targetProvenForkable(r.core, r.round()), false)
    })
    scope.assertClean()
  })
})

const idsOf = (scope: ContractScope) => scope.trips().map(({ first }) => String(first.id))

describe('lab fork contracts', () => {
  it('a misaligned universe tuple and an unaccounted lease throw into the given run', () => {
    const [ambient, owner] = [enforce(), enforce()]
    withContractScope(ambient, () => {
      checkUniverseTupleAligned(2, 2)
      checkLeasesReaped(0, owner)
      assert.throws(() => checkLeasesReaped(1, owner), ContractViolationError)
      ambient.assertClean()
      assert.throws(() => checkUniverseTupleAligned(2, 1), ContractViolationError)
    })
    assert.deepEqual(idsOf(owner), ['runtime.lab_fork.lease_reap_conservation'])
    assert.deepEqual(idsOf(ambient), ['runtime.lab_fork.universe_tuple_aligned'])
  })

  it('work of a run without a scope never reports into the ambient one', () => {
    withContractScope(enforce(), () => {
      assert.equal(
        inRunContracts(null, () => currentContractScope()),
        null,
      )
    })
  })
})
