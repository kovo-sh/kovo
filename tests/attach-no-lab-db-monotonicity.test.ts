/**
 * An attached stack that settled "no forkable database" costs one survey, never one per retry: the real checkout runs
 * over the real attach router (`helpers/attached-stack.ts`), and every refusal still keeps the live target closed. A
 * stack the engine could not observe (`startedAt` missing: it may still be starting) stays retryable. Also trips each
 * lab fork contract on its broken state.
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
  checkSettledStackNotRediscovered,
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
import { attached, ORIGIN, STATELESS, stackOf, WEB, WORKER } from './helpers/attached-stack.ts'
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

const NO_DB = 'attached stack has no attested forkable database'
const SETTLED = {
  kind: 'failed',
  failure: { kind: 'refused', refusal: 'attach_databaseless_settled', detail: NO_DB },
}

describe('a settled database-less attached stack', { concurrency: true }, () => {
  it('is surveyed once over many rounds, never retried, and never opens the live target', async t => {
    const scope = enforce()
    await withContractScope(scope, async () => {
      const r = roundsOn(t, STATELESS)
      for (let nth = 1; nth <= 5; nth += 1) {
        assert.deepEqual(await r.checkout(), SETTLED, 'failed, never unforkable: no twin runs live')
        assert.equal(r.count('attach_databaseless_settled'), nth)
      }
      assert.equal(r.stack.state.discoveries, 1)
      assert.equal(r.count('checkout_retried'), 0)
      assert.equal(await targetIsForkable(r.core, r.round()), true, 'a live write stays closed')
      assert.equal(await targetProvenForkable(r.core, r.round()), false)
    })
    scope.assertClean()
  })

  it('is surveyed once more when its primary is replaced', async t => {
    const r = roundsOn(t, STATELESS)
    await r.checkout()
    r.stack.shim.setTopology(stackOf({ ...WEB, id: 'c'.repeat(64) }, WORKER))
    for (let i = 0; i < 3; i += 1) assert.deepEqual(await r.checkout(), SETTLED)
    assert.equal(r.stack.state.discoveries, 2)
    assert.equal(r.count('checkout_retried'), 0)
  })

  it('an unobserved stack is still retried: it may be starting', async t => {
    const r = roundsOn(t, stackOf({ ...WEB, startedAt: '' }))
    assert.deepEqual(await r.checkout(), {
      kind: 'failed',
      failure: { kind: 'refused', refusal: 'db_discovery_incomplete', detail: NO_DB },
    })
    assert.equal(r.count('checkout_retried'), 1)
    assert.equal(r.count('attach_databaseless_settled'), 0)
    assert.equal(
      r.stack.state.discoveries,
      4,
      'each attempt asks for the fork, then for the attestation',
    )
  })
})

const idsOf = (scope: ContractScope) => scope.trips().map(({ first }) => String(first.id))

describe('lab fork contracts', () => {
  it('rediscovering an unchanged settled stack is recorded, never thrown', () => {
    const scope = enforce()
    withContractScope(scope, () => {
      checkSettledStackNotRediscovered(undefined, 'stack-a')
      checkSettledStackNotRediscovered('stack-a', 'stack-b')
      checkSettledStackNotRediscovered('stack-a', null)
      scope.assertClean()
      checkSettledStackNotRediscovered('stack-a', 'stack-a')
    })
    assert.deepEqual(idsOf(scope), ['runtime.lab_fork.standing_refusal_non_retry'])
  })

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
