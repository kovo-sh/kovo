/**
 * NEG-CONTROLS Track A2: the unified host negative-control planner (`prove-neg-control-planner.ts`) and its family
 * planners. The plan is pure and deterministic, the executor sends arms strictly in plan order (the host order the
 * kernel reads), and the secondary-FK small-int premise lives in the non-kernel int-control module (kernel parity).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isSmallIntKey } from '../src/server/kernel/support/object-binding-scope.ts'
import type { AnonControlPlan } from '../src/server/verify/coding-prove/prove-arm-plan.ts'
import {
  armNegControls,
  planNegControls,
  type NegControlPorts,
} from '../src/server/verify/coding-prove/prove-neg-control-planner.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  isSmallIntFkId,
  mapFkLeaves,
  smallIntFkControlPremiseOf,
} from '../src/server/verify/coding-prove/prove-secondary-fk-int-control.ts'

function exchange(over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  return {
    exchangeId: 'ex-probe',
    seq: 3,
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/api/tasks',
    pathAndQuery: '/api/tasks',
    query: {},
    rawRequestUrl: 'http://127.0.0.1:4000/api/tasks',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'attacker',
    actorTenant: 't-b',
    actorRole: null,
    credentialFingerprint: 'fp-attacker',
    usedHandles: [],
    ...over,
  }
}

const anonReadProbe = exchange({
  method: 'GET',
  actorPersona: 'anonymous',
  actorTenant: null,
  credentialFingerprint: null,
})

type Sent = { readonly kind: string; readonly persona: string; readonly detail: string }

/** Recording ports: each send resolves only after a macrotask, so an unawaited next arm would interleave. */
function recordingPorts(): { readonly ports: NegControlPorts; readonly log: string[] } {
  const log: string[] = []
  const slow = (entry: Sent) => async () => {
    log.push(`start:${entry.kind}`)
    await new Promise(r => setTimeout(r, 1))
    log.push(`end:${entry.kind}:${entry.detail}`)
  }
  const ports: NegControlPorts = {
    onCounter: name => log.push(`counter:${name}`),
    anonReplay: (probe, plan: AnonControlPlan) =>
      slow({ kind: 'anon', persona: probe.actorPersona, detail: plan.placement })(),
    smallIntFk: (probe, premise) =>
      slow({ kind: 'int', persona: probe.actorPersona, detail: premise.kind })(),
  }
  return { ports, log }
}

describe('planNegControls', () => {
  test('tenancy canary: a minted victim anonymous read probe is its own control (no self-vetoing replay)', () => {
    const arms = planNegControls({
      family: 'tenancy_canary',
      mode: 'read',
      probe: anonReadProbe,
      victimMinted: true,
      keepSecrets: ['victim'],
    })
    assert.deepEqual(arms, [])
  })

  test('tenancy canary: a no-mint baseline still arms the anonymous replay of an anonymous read probe', () => {
    const arms = planNegControls({
      family: 'tenancy_canary',
      mode: 'read',
      probe: anonReadProbe,
      victimMinted: false,
      keepSecrets: ['baseline'],
    })
    assert.equal(arms.length, 1)
    assert.equal(arms[0]!.kind, 'anon_replay')
  })

  test('tenancy canary: delete places the control before the probe, write after it, secrets kept verbatim', () => {
    const plan = (mode: 'delete' | 'write') =>
      planNegControls({
        family: 'tenancy_canary',
        mode,
        probe: exchange(),
        victimMinted: true,
        keepSecrets: ['victim', 'mutation'],
      })
    const [del] = plan('delete')
    const [write] = plan('write')
    assert.ok(del?.kind === 'anon_replay' && write?.kind === 'anon_replay')
    assert.deepEqual(del.plan, { placement: 'before_probe', keepSecrets: ['victim', 'mutation'] })
    assert.deepEqual(write.plan, { placement: 'after_probe', keepSecrets: ['victim', 'mutation'] })
  })

  test('handle squat: the post-probe anonymous replay keeps the squat secrets', () => {
    const [arm] = planNegControls({ family: 'handle_squat', probe: exchange(), keepSecrets: ['h'] })
    assert.ok(arm?.kind === 'anon_replay')
    assert.deepEqual(arm.plan, { placement: 'after_probe', keepSecrets: ['h'] })
  })

  test('secondary FK: canary-blank anonymous replay first, then the unissued-id control', () => {
    const premise = smallIntFkControlPremiseOf('42', ['team_id'])
    const arms = planNegControls({ family: 'secondary_fk', probe: exchange(), fkControl: premise })
    assert.deepEqual(
      arms.map(a => a.kind),
      ['anon_replay', 'small_int_fk_unissued'],
    )
    assert.ok(arms[0]?.kind === 'anon_replay')
    assert.deepEqual(arms[0].plan, { placement: 'after_probe', keepSecrets: [] })
    assert.ok(arms[1]?.kind === 'small_int_fk_unissued')
    assert.equal(arms[1].premise, premise)
  })

  test('header contract: the variant anonymous replay on either side of the variant', () => {
    const variant = exchange({ exchangeId: 'ex-variant' })
    const [arm] = planNegControls({ family: 'header_contract', variant })
    assert.ok(arm?.kind === 'anon_replay')
    assert.equal(arm.probe, variant)
    assert.equal(arm.plan.placement, 'any')
  })

  test('planning is deterministic and its arms are frozen', () => {
    const req = {
      family: 'secondary_fk',
      probe: exchange(),
      fkControl: smallIntFkControlPremiseOf('7', ['org_id']),
    } as const
    assert.deepEqual(planNegControls(req), planNegControls(req))
    for (const arm of planNegControls(req)) assert.ok(Object.isFrozen(arm))
  })
})

describe('armNegControls', () => {
  test('sends arms strictly in plan order, each awaited before the next, counted per arm', async () => {
    const { ports, log } = recordingPorts()
    const arms = planNegControls({
      family: 'secondary_fk',
      probe: exchange(),
      fkControl: smallIntFkControlPremiseOf('42', ['team_id']),
    })
    await armNegControls(ports, 'secondary_fk', arms)
    assert.deepEqual(log, [
      'counter:coding_prove.neg_control.secondary_fk.anon_replay',
      'start:anon',
      'end:anon:after_probe',
      'counter:coding_prove.neg_control.secondary_fk.small_int_fk_unissued',
      'start:int',
      'end:int:small_int',
    ])
  })

  test('an empty plan sends nothing and is counted, never silent', async () => {
    const { ports, log } = recordingPorts()
    await armNegControls(ports, 'tenancy_canary', [])
    assert.deepEqual(log, ['counter:coding_prove.neg_control.tenancy_canary.empty'])
  })

  test('a failed arm stops the plan: no later control lands after an unsent earlier one', async () => {
    const sent: string[] = []
    const ports: NegControlPorts = {
      onCounter: () => {},
      anonReplay: async () => {
        throw new Error('anon send failed')
      },
      smallIntFk: async () => {
        sent.push('int')
      },
    }
    const arms = planNegControls({
      family: 'secondary_fk',
      probe: exchange(),
      fkControl: smallIntFkControlPremiseOf('42', ['team_id']),
    })
    await assert.rejects(armNegControls(ports, 'secondary_fk', arms), /anon send failed/)
    assert.deepEqual(sent, [])
  })
})

describe('secondary-FK small-int premise (non-kernel int-control module)', () => {
  test('isSmallIntFkId is the kernel predicate, unchanged', () => {
    for (const id of [
      '0',
      '1',
      '42',
      '999999999',
      '0042',
      '-1',
      '1.5',
      'abc',
      '',
      '12345678901234567890',
    ])
      assert.equal(isSmallIntFkId(id), isSmallIntKey(id), id)
  })

  test('the premise arms only a small-int victim id', () => {
    assert.deepEqual(smallIntFkControlPremiseOf('42', ['team_id']), {
      kind: 'small_int',
      victimFkId: '42',
      fkLeafPath: ['team_id'],
    })
    const uuid = '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f'
    assert.deepEqual(smallIntFkControlPremiseOf(uuid, ['team_id']), { kind: 'none' })
  })

  test('mapFkLeaves rewrites only the fkLeafPath leaves and keeps every other node verbatim', () => {
    const root = { team_id: 42, title: 'x', items: [{ team_id: 42 }, { team_id: 7 }] }
    const { root: out, truncated } = mapFkLeaves(root, ['team_id'], leaf =>
      String(leaf) === '42' ? 9001 : leaf,
    )
    assert.equal(truncated, false)
    assert.deepEqual(out, { team_id: 9001, title: 'x', items: [{ team_id: 9001 }, { team_id: 7 }] })
  })
})
