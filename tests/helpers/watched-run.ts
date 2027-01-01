/**
 * The real run and egress context of a test (`real-grant.ts`, `real-egress-context.ts`), watched until the test ends: the
 * test also fails when the run reported something it does not expect (a cut scan, an evicted jar, a refused request), or
 * when an exchange of its fact log has no stamp event or never reached the run's role-denial ledger (one sent to a fork of
 * the lab belongs to the ledger of that fork).
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { LIVE_EGRESS_STAMP_EVENT } from '../../src/server/engine/live-egress-witness-fields.ts'
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  onForksOnly,
  originDispatchLedgerOf,
} from '../../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { realEgressContext } from './real-egress-context.ts'
import { realGrant, type RealGrantSetup } from './real-grant.ts'

/** What a run stores of its accounts and of every request that was answered. */
const ORDINARY = [
  'persona.created',
  'broker.allowed',
  'broker.observed',
  'broker.wire_auth_atoms.projected',
  'broker.arm_identity.projected',
  'broker.exchange',
  LIVE_EGRESS_STAMP_EVENT,
]

export interface Watch {
  /** The event kinds this run may store beside those of every request. */
  readonly reports?: readonly string[]
  /** The run's own fact log, when it opens with facts an operator's login capture recorded. */
  readonly factLog?: HostFactLog
}

export function watchedRun(
  t: Pick<TestContext, 'after'>,
  setup: RealGrantSetup,
  watch: Watch = {},
) {
  let check = (): void => {}
  // The run closes its store in the first hook it registers: the check reads it just before.
  const after: TestContext['after'] = (close, options) =>
    t.after(async context => {
      try {
        check()
      } finally {
        await close?.(context, () => {})
      }
    }, options)
  const run = realGrant({ after }, setup)
  const context = realEgressContext(run)
  const egress = { ...context, factLog: watch.factLog ?? context.factLog }
  const [target] = setup.origins
  check = () => {
    const events = run.stored.events()
    const expected = new Set([...ORDINARY, ...(watch.reports ?? [])])
    const strange = events.filter(({ kind }) => !expected.has(kind))
    assert.deepEqual(strange, [], 'the run reports nothing it does not expect')
    const facts = egress.factLog.orderedExchanges()
    const ids = facts.map(fact => fact.exchangeId)
    const stamped = events.filter(({ kind }) => kind === LIVE_EGRESS_STAMP_EVENT)
    assert.deepEqual(new Set(stamped.map(({ detail }) => detail.exchangeId)), new Set(ids))
    const dispatches = originDispatchLedgerOf(egress.factLog)
    const live = facts.filter(fact => !onForksOnly(dispatches.universesOf([fact])))
    const fed = egress.liveRoleDenial.ledger.sameOriginExchanges(target)
    if (fed.kind === 'complete')
      assert.deepEqual(
        fed.exchanges.map(ex => ex.exchangeId),
        live.map(fact => fact.exchangeId),
        'the ledger has every exchange',
      )
    else assert.ok(facts.some(fact => fact.responseHeaders['x-kovo-truncated'] === '1'))
  }
  return { run, egress }
}

export type WatchedRun = ReturnType<typeof watchedRun>
