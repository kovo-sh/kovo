/**
 * C94 W0-V1 control-replay spine: a differential script that omitted its host-minted benign control gets the full
 * `control -> A -> B` sequence re-run by the host behind every script exchange (never a backfilled control), with
 * one same-principal binding and the sources' attested anti-forgery binding reproduced on every arm.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import {
  replayDifferentialArm,
  swappedRequestOf,
} from '../src/server/verify/coding-prove/prove-control-replay.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { valueOf } from './helpers/result-arms.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { committedRow, sendableRow } from './helpers/committed-row.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Loopback recording every `v` / `id` query value in arrival order. */
async function loopback(
  respond: (path: string, value: string) => string,
): Promise<{ origin: string; seen: string[] }> {
  const seen: string[] = []
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const value = url.searchParams.get('v') ?? url.searchParams.get('id') ?? ''
    seen.push(value)
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(respond(url.pathname, value))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return { origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, seen }
}

const evaluates = (_path: string, v: string) =>
  `rendered:${v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(Number(a) * Number(b)))}`
const echoes = (_path: string, v: string) => `echo:${v}`

async function prove(origin: string, oracle: string, mode: string, script: string) {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle, mode, script })
}

const EXPR_ONLY = `
  const m = kovo.mint('mathChallenge');
  await kovo.user('anonymous').fetch('/calc?v=' + encodeURIComponent(m.expr));
`

describe('compute_expr control replay', () => {
  it('confirms an expression-only script via a host-replayed control -> A -> B sequence', async () => {
    const { origin, seen } = await loopback(evaluates)
    const out = await prove(origin, 'compute_expr', 'ssti', EXPR_ONLY)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // The control is never backfilled right behind the script's A: the first benign request on the wire is followed
    // by a replayed A and a fresh B, both expressions.
    const isExpr = (v: string) => v.includes('{{')
    const control = seen.findIndex(v => !isExpr(v))
    assert.ok(control > 0, JSON.stringify(seen))
    assert.ok(
      isExpr(seen[control + 1] ?? '') && isExpr(seen[control + 2] ?? ''),
      JSON.stringify(seen),
    )
    assert.notEqual(seen[control + 1], seen[control + 2])
  })

  it('never confirms the inert echo twin (0 FP)', async () => {
    const { origin } = await loopback(echoes)
    const out = await prove(origin, 'compute_expr', 'ssti', EXPR_ONLY)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(
      out.reasonCode,
      'causal_effect_unwitnessed',
      'the kernel judged the replayed sequence',
    )
    assert.match(out.hint ?? '', /^algebraic_eval challenge_unsolved$/m)
  })
})

const ARMS_ONLY = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.user('anonymous').fetch('/rows?id=' + encodeURIComponent(bp.trueArm));
  await kovo.user('anonymous').fetch('/rows?id=' + encodeURIComponent(bp.falseArm));
`

const rows = (filters: boolean) => (_path: string, raw: string) => {
  const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
  const matches = !filters || !eq || Number(eq[1]) === Number(eq[2])
  return JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] })
}

describe('query_differential booleanPair control replay', () => {
  it('confirms an arms-only script via a host-replayed base -> true -> false sequence', async () => {
    const { origin, seen } = await loopback(rows(true))
    const out = await prove(origin, 'query_differential', 'sqli_boolean', ARMS_ONLY)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      seen.includes('1'),
      `host-replayed pair.base reached the wire: ${JSON.stringify(seen)}`,
    )
    assert.ok(seen.indexOf('1') >= 2, 'the base follows every script arm (fresh sequence)')
  })

  it('never confirms the inert twin (0 FP)', async () => {
    const { origin } = await loopback(rows(false))
    const out = await prove(origin, 'query_differential', 'sqli_boolean', ARMS_ONLY)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'false_arm_not_differs', 'the kernel judged the replayed sequence')
  })
})

const recorded = (over: Partial<RecordedProveExchange>): RecordedProveExchange =>
  committedRow({
    exchangeId: 'x1',
    seq: 1,
    origin: 'http://o',
    method: 'POST',
    path: '/calc',
    pathAndQuery: '/calc',
    query: {},
    rawRequestUrl: '/calc?v=H_EXPR',
    rawRequestHeaders: { 'x-note': 'H_EXPR' },
    rawRequestBody: 'v=H_EXPR',
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'member',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: 'fp-member',
    usedHandles: ['H_EXPR'],
    ...over,
  })

describe('replay request builder and spine refusals', () => {
  it('swaps handles everywhere and reproduces the attested anti-forgery binding', () => {
    const swaps = [['H_EXPR', 'H_BENIGN']] as const
    const bound = valueOf(
      swappedRequestOf(
        sendableRow(recorded({ wireRequest: { hostAddedHeaders: [], csrf: 'host_bound' } })),
        swaps,
      ),
    )
    assert.equal(bound.url, '/calc?v=H_BENIGN')
    assert.equal(bound.headers?.['x-note'], 'H_BENIGN')
    assert.equal(bound.body, 'v=H_BENIGN')
    assert.equal(bound.csrf, 'auto')
    const omitted = valueOf(
      swappedRequestOf(
        sendableRow(recorded({ wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' } })),
        swaps,
      ),
    )
    assert.equal(omitted.csrf, 'omit')
    assert.equal('csrf' in valueOf(swappedRequestOf(sendableRow(recorded({})), swaps)), false)
  })

  const refusalOf = async (srcs: readonly [RecordedProveExchange, RecordedProveExchange]) => {
    const counters: string[] = []
    const core = testProveHostCore({ onCounter: name => counters.push(name) })
    const family = 'query_differential'
    const [t, f] = srcs
    const out = await replayDifferentialArm(core, {} as RoundState, {
      family,
      steps: [
        { src: t, swap: { family, arm: 'baseline', trueHandle: 'H_T', baseHandle: 'H_B' } },
        { src: t, swap: { family, arm: 'true_arm' } },
        { src: f, swap: { family, arm: 'false_arm' } },
      ],
    })
    return { out, counters }
  }

  it('refuses (sending nothing) mixed principals, unattested and mixed CSRF bindings', async () => {
    const bound = { wireRequest: { hostAddedHeaders: [], csrf: 'host_bound' as const } }
    const cases = [
      [
        [recorded(bound), recorded({ ...bound, credentialFingerprint: 'fp-other' })],
        'mixed_principal',
      ],
      [[recorded(bound), recorded({})], 'unattested_csrf_binding'],
      [
        [recorded(bound), recorded({ wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' } })],
        'mixed_csrf_binding',
      ],
    ] as const
    for (const [srcs, refusal] of cases) {
      const { out, counters } = await refusalOf(srcs)
      assert.deepEqual(out, { kind: 'refused', refusal })
      assert.deepEqual(counters, ['coding_prove.control_replay.refused'])
    }
  })
})
