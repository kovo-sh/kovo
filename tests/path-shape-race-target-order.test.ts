/**
 * @kernel P0 kernel-r305-psdk2-na-cluster-61d67220ec85-p0-8c03cd8c0b: two short mixed-hex objects of one route fold to
 * one `operationKey`, so the `mixed_op_race` leaf saw one operation and one sequential order covered it. The plan app
 * here lets a customer upgrade and then refuses the downgrade; the other order is legal, and the burst ran in that
 * order. The unmodified host producer arms the round and `kernel.evaluateCausalProof` must refuse it until a twin shows
 * the other order refused as well.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { adaptMixedOpRace } from '../src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type MixedOpRaceCausalRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import {
  buildMixedOpRaceCausalRequest,
  type RaceCausalRound,
} from '../src/server/verify/coding-prove/prove-causal-race-producer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const kernel = createKernel()
const ORIGIN = 'https://app-a.example.test'
const HEX = '0123456789abcdef'
const [UP, DOWN] = ['a1b2c3d4', '9876543a']
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const canary = (seed: number): string =>
  Array.from({ length: 32 }, (_, i) => HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]).join('')
const mintOf = (seed: number): HostDeltaMint => ({
  kind: 'string',
  mintId: `h-${seed}`,
  alphabet: HEX,
  length: 32,
  value: canary(seed),
})

interface Select {
  /** A plan id, or a whole `<target>|<JSON body fields>` request. */
  readonly plan: string
  readonly served: boolean
}
interface Run {
  readonly role: 'parallel' | 'serial'
  readonly selects: readonly [Select, Select]
}
const ok = (plan: string): Select => ({ plan, served: true })
const refused = (plan: string): Select => ({ plan, served: false })
const run = (role: Run['role'], ...selects: Run['selects']): Run => ({ role, selects })

/** The recorded round: each run is a fresh setup, a baseline, two plan selections and a settled readback. */
function roundOf(runs: readonly Run[]): RaceCausalRound {
  const exchanges: RecordedProveExchange[] = []
  const ledger: RawFactExchangeInput[] = []
  const canaryMints = new Map<string, HostDeltaMint>()
  const releases: { releaseTick: number; exchangeIds: string[] }[] = []
  let tick = 0
  const add = (
    x: { method: string; path: string; status: number; role: string; body?: unknown; res: unknown },
    [sentOrder, doneOrder]: readonly [number, number],
    usedHandles: readonly string[] = [],
  ): string => {
    const seq = exchanges.length + 1
    const exchangeId = `ex-${seq}`
    const requestBody = x.body === undefined ? undefined : JSON.stringify(x.body)
    const shared = {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: x.method,
      pathAndQuery: x.path,
      actorPersona: 'customer',
      status: x.status,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        cookie: 'sid=customer',
        ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
      },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(x.res),
    }
    ledger.push({ ...shared, requestBody: requestBody ?? null, sentOrder, doneOrder })
    exchanges.push({
      ...shared,
      path: x.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${x.path}`,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestBody,
      requestJson: x.body ?? null,
      responseJson: x.res,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      roleTag: x.role,
      usedHandles: [...usedHandles],
    })
    return exchangeId
  }
  const next = (): readonly [number, number] => [++tick, ++tick]
  const read = (role: string, notes: readonly string[]) =>
    add(
      {
        method: 'GET',
        path: '/api/account/changes',
        status: 200,
        role,
        res: { changes: notes.map(note => ({ note })) },
      },
      next(),
    )
  for (const [r, { role, selects }] of runs.entries()) {
    const setup = { method: 'POST', path: '/api/accounts', status: 201, role: 'freshState' }
    add({ ...setup, body: { slot: r }, res: { id: 'acct-1' } }, next())
    read('beforeRead', [])
    const release = ++tick
    const spans: readonly (readonly [number, number])[] =
      role === 'parallel'
        ? [
            [tick + 1, tick + 3],
            [tick + 2, tick + 4],
          ]
        : [
            [tick + 1, tick + 2],
            [tick + 3, tick + 4],
          ]
    tick += 4
    const ids = selects.map(({ plan, served }, i) => {
      const mint = mintOf(r * 2 + i + 1)
      canaryMints.set(mint.mintId, mint)
      const [path = '', named = '{}'] = (
        plan.startsWith('/') ? plan : `/api/plans/${plan}/select`
      ).split('|')
      const res = served ? { ok: true } : { error: 'downgrade_not_allowed' }
      const status = served ? 200 : 409
      const arm = {
        method: 'POST',
        path,
        status,
        role,
        body: { note: mint.value, ...(JSON.parse(named) as object) },
        res,
      }
      return add(arm, spans[i]!, [mint.mintId])
    })
    if (role === 'parallel') releases.push({ releaseTick: release, exchangeIds: ids })
    read(
      'afterRead',
      selects.flatMap(({ served }, i) => (served ? [canary(r * 2 + i + 1)] : [])),
    )
  }
  return {
    exchanges,
    ledger,
    canaryMints,
    releases,
    freshStateOf: setup => `fresh:${setup.exchangeId}`,
    batchId: 'run-1:r1:causal-race',
  }
}

function requestOf(...runs: readonly Run[]): MixedOpRaceCausalRequest {
  const arming = buildMixedOpRaceCausalRequest(roundOf(runs))
  assert.ok(arming.kind === 'armed', JSON.stringify(arming))
  return arming.request
}
function assertUncovered(request: MixedOpRaceCausalRequest): void {
  const v = kernel.evaluateCausalProof(request)
  assert.ok(!v.ok, 'confirmed')
  assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
  assert.ok('reason' in v.unsat)
  assert.equal(v.unsat.reason, 'sequential_order_uncovered')
}
function assertConfirmed(request: MixedOpRaceCausalRequest): void {
  const v = kernel.evaluateCausalProof(request)
  assert.ok(v.ok, JSON.stringify(v))
}

/** The race adapter alone on the request's own sealed arms (no other write on the ledger). */
function adapt(request: MixedOpRaceCausalRequest) {
  const graph = buildEvidenceFactGraph({ exchanges: request.ledger })
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const fact = graph.exchangesById.get(id)
    const arm = fact === undefined ? null : p.arm(fact)
    assert.ok(arm, id)
    return arm
  }
  const { burst, sequential } = request.race.invariant
  const reads = [burst, ...sequential].flatMap(r => [r.baseline, r.settled])
  const [first, second, ...rest] = request.racers
  return adaptMixedOpRace(
    {
      family: 'mixed_op_race',
      racers: [armOf(first), armOf(second), ...rest.map(armOf)],
      twins: request.twins.map(ids => ids.map(armOf)),
      race: request.race,
      leafArms: reads.flatMap(r => (r.kind === 'unobserved' ? [] : [armOf(r.id)])),
      ledgerWrites: [],
      premises: [],
    },
    p,
  )
}

/** The burst: both selections served, the downgrade first. */
const BURST = run('parallel', ok(DOWN), ok(UP))
const UP_FIRST = run('serial', ok(UP), refused(DOWN))
const DOWN_FIRST = run('serial', ok(DOWN), refused(UP))

describe('mixed_op_race over two short-hex objects of one route', () => {
  test('the round folds to one operationKey', () => {
    const { burst } = requestOf(BURST, UP_FIRST).race.invariant
    assert.deepEqual(
      burst.slots.map(s => s.operationKey),
      ['POST /api/plans/:id/select', 'POST /api/plans/:id/select'],
    )
  })

  test('FP: a one-way exclusion shown in one order never confirms, however often it is repeated', () => {
    assertUncovered(requestOf(BURST, UP_FIRST))
    assertUncovered(requestOf(BURST, UP_FIRST, UP_FIRST))
  })

  test('FP: the class covers numeric and UUID ids, which fold the same way', () => {
    const uuid = '5f0c2a9e-7b1d-4c3a-8e6f-9b2d1c0a7e4'
    for (const [up, down] of [
      ['7301', '7302'],
      [`${uuid}1`, `${uuid}2`],
    ] as const)
      assertUncovered(
        requestOf(run('parallel', ok(down), ok(up)), run('serial', ok(up), refused(down))),
      )
  })

  test('TP: both orders single-winner, and the burst served both', () => {
    assertConfirmed(requestOf(BURST, UP_FIRST, DOWN_FIRST))
  })

  test('TP: one object per run needs one order, its id fresh in each run', () => {
    assertConfirmed(
      requestOf(run('parallel', ok(UP), ok(UP)), run('serial', ok(DOWN), refused(DOWN))),
    )
  })

  test('TP twin: the race adapter confirms both orders and refuses one of them alone', () => {
    const both = adapt(requestOf(BURST, UP_FIRST, DOWN_FIRST))
    assert.ok(both.ok, JSON.stringify(both))
    const one = adapt(requestOf(BURST, UP_FIRST))
    assert.ok(!one.ok)
    assert.equal(one.rejectCode, 'causal_boundary_uncontrolled')
  })

  test('review: a target named in the query or the body needs both orders too', () => {
    for (const at of [
      (plan: string) => `/api/plan/select?plan=${plan}`,
      (plan: string) => `/api/plan|{"plan":"${plan}"}`,
    ]) {
      const [up, down] = [at('pro'), at('basic')]
      const burst = run('parallel', ok(down), ok(up))
      const upFirst = run('serial', ok(up), refused(down))
      assertUncovered(requestOf(burst, upFirst))
      assertConfirmed(requestOf(burst, upFirst, run('serial', ok(down), refused(up))))
    }
  })

  test('review: two operations on two orders are no race the twins on one order control', () => {
    for (const at of [
      (op: string, id: number) => `/api/orders/${id}/${op}`,
      (op: string, id: number) => `/api/orders/${op}|{"order":${id}}`,
    ]) {
      const [approve, cancel] = [
        (id: number) => at('approve', id),
        (id: number) => at('cancel', id),
      ]
      const twins = (a: number, b: number) => [
        run('serial', ok(approve(a)), refused(cancel(a))),
        run('serial', ok(cancel(b)), refused(approve(b))),
      ]
      const burst = (a: number, c: number) => run('parallel', ok(approve(a)), ok(cancel(c)))
      assertUncovered(requestOf(burst(7301, 7302), ...twins(7301, 7301)))
      assertConfirmed(requestOf(burst(7301, 7301), ...twins(7301, 7301)))
      assertConfirmed(requestOf(burst(7301, 7301), ...twins(7302, 7303)))
    }
  })

  test('both sealer pins of the recorded P0 reach their verdict', () => {
    const file = './parity/corpus/r305-path-shape-one-way-target-order-ee5138ff28b6-fp.json'
    const { causalSealerPins } = JSON.parse(
      readFileSync(new URL(file, import.meta.url), 'utf8'),
    ) as {
      readonly causalSealerPins: readonly {
        readonly side: string
        readonly request: MixedOpRaceCausalRequest
      }[]
    }
    assert.deepEqual(
      causalSealerPins.map(p => p.side),
      ['tp', 'fp'],
    )
    assertConfirmed(causalSealerPins[0]!.request)
    assertUncovered(causalSealerPins[1]!.request)
  })
})
