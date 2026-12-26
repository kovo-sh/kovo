/**
 * BH44-CLEAN-REPLAY-REFUSED-CUTOFF: the `fresh_clean_replay` post-mutation window may only be opened by an
 * accepted, clean write. A refused write (403/404 POST, never tainted) or a dirty deferred differential arm
 * must not switch off the clean-session check for later arms. Clean twins keep passing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  resolveDeferredDiffArms,
  verifyFreshCleanReplay,
} from '../src/server/kernel/receipts/composite-clean-replay.ts'
import type { CleanReplayScope } from '../src/server/kernel/receipts/composite-clean-replay.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const ROUTE = '/api/v1/projects/7/members'

interface Arm {
  id: string
  ts: number
  status: number
  method?: string
  cleanSession?: boolean
  stamped?: boolean
  arm?: 'probe' | 'setup' | 'control'
}

const entry = (a: Arm): HostTranscriptEntry =>
  ({
    exchangeId: a.id,
    timestampMs: a.ts,
    ...(a.cleanSession === undefined ? {} : { cleanSession: a.cleanSession }),
    ...(a.stamped ? { hostBooleanPair: { challengeId: 'pair-a' } } : {}),
    step: {
      id: a.id,
      method: a.method ?? 'POST',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: a.status,
      arm: a.arm ?? 'setup',
    },
  }) as unknown as HostTranscriptEntry

const scope = (arms: Arm[], over: Partial<CleanReplayScope> = {}): CleanReplayScope => {
  const items = arms.map(a => ({ id: a.id, e: entry(a) }))
  return {
    r: { hops: [{}, {}], causalEdges: [{}] },
    cls: 'idor',
    isCross: true,
    isPrivEsc: false,
    opt: {},
    custodyOf: LEGACY_UNSTAMPED,
    execItems: items,
    exOf: id => items.find(i => i.id === id)?.e,
    ...over,
  }
}

const dirtySetup: Arm = { id: 's1', ts: 200, status: 200, cleanSession: false }
const probe: Arm = {
  id: 'p',
  ts: 300,
  status: 200,
  method: 'GET',
  cleanSession: true,
  arm: 'probe',
}

describe('fresh_clean_replay: only an accepted, clean write opens the post-mutation window', () => {
  test('baseline: a dirty 2xx setup write rejects', () => {
    const gate = verifyFreshCleanReplay(scope([dirtySetup, probe]))
    assert.equal(gate.ok, false)
  })

  test('a refused write before a dirty 2xx setup write never launders it', () => {
    for (const status of [401, 403, 404, 422]) {
      const refused: Arm = { id: 's0', ts: 100, status, cleanSession: true }
      const gate = verifyFreshCleanReplay(scope([refused, dirtySetup, probe]))
      assert.equal(gate.ok, false, `refused ${status}`)
      if (!gate.ok) assert.match(gate.reason, /"s1" marked cleanSession=false/)
    }
  })

  test('a refused untainted write does not open the window under requireCleanSessionFlag', () => {
    const refused: Arm = { id: 's0', ts: 100, status: 403, cleanSession: true }
    const later: Arm = { id: 's1', ts: 200, status: 200 }
    const gate = verifyFreshCleanReplay(
      scope([refused, later, probe], { opt: { requireCleanSessionFlag: true } }),
    )
    assert.equal(gate.ok, false)
  })

  test('a deferred dirty differential arm does not launder a later unstamped dirty arm', () => {
    const arms: Arm[] = [
      { id: 'b1', ts: 100, status: 200, cleanSession: false, stamped: true, arm: 'control' },
      { id: 'x1', ts: 200, status: 200, cleanSession: false, arm: 'probe' },
    ]
    const gate = verifyFreshCleanReplay(
      scope(arms, {
        r: { hops: [{}], causalEdges: [] },
        cls: 'sqli',
        isCross: false,
      }),
    )
    assert.equal(gate.ok, false)
    if (!gate.ok) assert.match(gate.reason, /"x1" marked cleanSession=false/)
  })

  test('clean twin: an accepted clean write still opens the window for its own post-mutation arms', () => {
    const cleanWrite: Arm = { id: 's0', ts: 100, status: 201, cleanSession: true }
    const gate = verifyFreshCleanReplay(scope([cleanWrite, dirtySetup, probe]))
    assert.deepEqual(gate, { ok: true, deferred: [] })
  })

  test('clean twin: every stamped differential arm defers and resolves against the verified challenge', () => {
    const arms: Arm[] = ['b1', 't1', 'f1'].map((id, i) => ({
      id,
      ts: 100 * (i + 1),
      status: 200,
      cleanSession: false,
      stamped: true,
      arm: i === 2 ? 'probe' : 'control',
    }))
    const s = scope(arms, { r: { hops: [{}], causalEdges: [] }, cls: 'sqli', isCross: false })
    const gate = verifyFreshCleanReplay(s)
    assert.equal(gate.ok, true)
    if (gate.ok)
      assert.deepEqual(
        gate.deferred?.map(d => d.id),
        ['b1', 't1', 'f1'],
      )
    const tv = {
      confirmed: true,
      vulnClass: 'sqli',
      rule: 'boolean' as const,
      reason: 'ok',
      observed: '',
      expected: '',
      evidence: { hostBooleanPairIds: ['pair-a'] },
    }
    assert.equal(resolveDeferredDiffArms(gate, s, tv), null)
  })
})
