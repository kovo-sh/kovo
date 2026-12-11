/**
 * Rung-1 (<5s, $0, no network): rejected `--prove` rounds carry accurate host facts and next-move guidance, derived
 * only from the structured rejection (reason code, failed stage, kernel hint) and the round's recorded exchanges:
 *   - a kernel run-wide prior-grant veto (`run-wide grant <id>`) pivots (`environment_blocked`, naming the grant)
 *     instead of coaching a fresh-resource re-anchor that repeats the veto, while an in-window grant still re-anchors;
 *   - `true_not_baseline_equivalent` names the baseline vs true-arm status / length / JSON shape difference;
 *   - a `file_boundary` reject lists every arm's method and status (non-2xx: a masked reason snippet);
 *   - a `control_legitimacy` reject lists every denied-control arm (status, route parity) or says none was recorded;
 *   - an `oob_custody` reject names the minted-handle carriers and the host `oobCanary` binding recipe.
 * Every line stays secret-free: request headers are never read and token-shaped values render as their shape.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  proveNextMoveOf,
  runWideGrantIdsOf,
} from '../src/server/verify/coding-prove/prove-next-move.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
  type RejectedRoundResult,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const SECRET = '9f3c2a7b1e0d4c5a8b6f2e1d0c9b8a7f'

const exchange = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'hx-0',
  seq: 0,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: { authorization: `Bearer ${SECRET}` },
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-alice',
  usedHandles: [],
  ...over,
})

const unavailablePort: ProveGuardAnchorPort = { kind: 'unavailable', reason: 'no_repo' }
const unbound = { kind: 'unbound', reason: 'no run fact log' } as const

const detailOf = (result: RejectedRoundResult, exchanges: readonly RecordedProveExchange[]) =>
  proveRejectionDetailOf({ result, exchanges, guardAnchors: unavailablePort, evidence: unbound })

const GRANT = 'intervening_share_or_grant'
const probe = exchange({
  exchangeId: 'hx-probe',
  seq: 3,
  path: '/fixture-a/docs/42',
  actorPersona: 'bob',
  actorTenant: 'tenant-b',
  roleTag: 'probe',
})

describe('intervening_share_or_grant: run-wide vs in-window grant guidance', () => {
  it('a run-wide grant pivots, names the grant id, and never coaches a re-anchor', () => {
    const hint = `${GRANT}: run-wide grant hx-seat-7.`
    assert.deepEqual(runWideGrantIdsOf(hint), ['hx-seat-7'])
    const move = proveNextMoveOf({
      reasonCode: GRANT,
      fix: [],
      visibility: null,
      probe: { status: 200 },
      hint,
    })
    assert.equal(move.category, 'environment_blocked')
    assert.match(move.line, /run-wide grant hx-seat-7 \(recorded outside this round\)/)
    assert.match(move.line, /pivot to distinct principals or a non-tenancy class/)
    assert.doesNotMatch(move.line, /freshly minted/)
    const lines = detailOf({ reasonCode: GRANT, hint }, [probe])
    assert.equal(lines.length, 2)
    assert.match(
      lines[1]!,
      /^redeemer hop \(probe\): .*; grant scope: run-wide grant hx-seat-7 seats the shared persona pair \(prober bob\)/,
    )
  })

  it('an in-window grant still re-anchors on a clean resource (no grant scope clause)', () => {
    const grant = exchange({
      exchangeId: 'hx-share',
      seq: 1,
      method: 'POST',
      roleTag: 'victimSetup',
    })
    const hint = `${GRANT}: share/grant hx-share`
    assert.deepEqual(runWideGrantIdsOf(hint), [])
    const move = proveNextMoveOf({
      reasonCode: GRANT,
      fix: [],
      visibility: null,
      probe: { status: 200 },
      hint,
    })
    assert.equal(move.category, 'reanchor_retry')
    assert.match(move.line, /never-shared resource/)
    const lines = detailOf({ reasonCode: GRANT, hint }, [grant, probe])
    assert.match(lines[0]!, /^grant hop: #1 alice \[victimSetup\] POST /)
    assert.ok(!lines.some(l => l.includes('grant scope:')))
  })

  it('the rendered rejected outcome carries the pivot verdict and the run-wide scope detail', () => {
    const result = { reasonCode: GRANT, hint: `${GRANT}: run-wide grant hx-seat-7` }
    const setup = exchange({
      exchangeId: 'hx-setup',
      seq: 1,
      method: 'POST',
      roleTag: 'victimSetup',
    })
    const exchanges = [setup, probe]
    const out = rejectedProofOutcome({
      round: 1,
      round1: {
        exchanges,
        mintKinds: ['victimCanary'],
        browserRoleTags: [],
        console: [],
        scrub: (t: string) => t,
      },
      input: { oracle: 'tenancy_canary', script: '' },
      result,
      notes: new Map(),
      onCounter: undefined,
      detail: detailOf(result, exchanges),
    })
    const hint = out.hint ?? ''
    assert.match(
      hint,
      /\n {2}detail: redeemer hop \(probe\): .*; grant scope: run-wide grant hx-seat-7 /,
    )
    assert.match(
      hint,
      /verdict: environment_blocked: intervening_share_or_grant: run-wide grant hx-seat-7/,
    )
    assert.ok(!hint.includes(SECRET), 'credentials never rendered')
  })
})

describe('non-authz rejection host facts', () => {
  it('true_not_baseline_equivalent names the structural baseline vs true-arm difference', () => {
    const baseline = exchange({
      exchangeId: 'hx-b',
      roleTag: 'baseline',
      responseBody: '{"items":[1,2,3],"total":3}',
      responseJson: { items: [1, 2, 3], total: 3 },
    })
    const trueArm = exchange({
      exchangeId: 'hx-t',
      roleTag: 'trueArm',
      responseBody: '{"items":[]}',
      responseJson: { items: [] },
    })
    const lines = detailOf({ reasonCode: 'true_not_baseline_equivalent' }, [baseline, trueArm])
    assert.equal(lines.length, 1)
    assert.match(lines[0]!, /^true vs baseline: baseline #1 200 len=27 keys\{items\[3\],total\}/)
    assert.match(
      lines[0]!,
      /\| true arm #2 200 len=12 keys\{items\[0\]\}; differs \[length, shape\]$/,
    )
  })

  it('a file_boundary non-2xx variant arm surfaces its status and a masked reason snippet', () => {
    const arm = (role: string, status: number, body = '') =>
      exchange({
        exchangeId: `hx-${role}`,
        roleTag: role,
        path: '/fixture-c/files',
        status,
        responseBody: body,
      })
    const exchanges = [
      arm('baseline', 200),
      arm('benignControl', 200),
      arm('variant', 404, `<h1>Not Found</h1> request ${SECRET} rejected`),
    ]
    const lines = detailOf(
      { reasonCode: 'variant_not_2xx', failedStage: 'file_boundary' },
      exchanges,
    )
    assert.deepEqual(lines.slice(0, 2), [
      'file_boundary arm baseline: #1 GET /fixture-c/files -> 200',
      'file_boundary arm benignControl: #2 GET /fixture-c/files -> 200',
    ])
    assert.equal(
      lines[2],
      'file_boundary arm variant: #3 GET /fixture-c/files -> 404 reason "Not Found request <hex:32> rejected"',
    )
    assert.ok(!lines.join('\n').includes(SECRET))
  })

  it('a control_legitimacy reject surfaces the served control arm, or that none was recorded', () => {
    const control = exchange({
      exchangeId: 'hx-c',
      roleTag: 'control',
      actorPersona: 'carol',
      path: '/fixture-a/docs/42',
      status: 200,
    })
    const lines = detailOf(
      { reasonCode: 'self_sabotaged_control', failedStage: 'control_legitimacy' },
      [control, probe],
    )
    assert.deepEqual(lines, [
      'control arm [control] carol: #1 GET /fixture-a/docs/42 -> 200 (served 2xx, not denied; probe method+path: same)',
    ])
    const none = detailOf(
      { reasonCode: 'missing_negative_control', failedStage: 'control_legitimacy' },
      [probe],
    )
    assert.match(none[0]!, /^control arm: none recorded with a denied-control role tag/)
  })

  it('an oob_custody reject names the minted-handle carriers and the oobCanary binding recipe', () => {
    const fetcher = exchange({ exchangeId: 'hx-f', usedHandles: ['h-oob'], roleTag: 'setup' })
    const lines = detailOf({ reasonCode: 'oob_missing_live_mint', failedStage: 'oob_custody' }, [
      fetcher,
      probe,
    ])
    assert.equal(lines.length, 1)
    assert.match(
      lines[0]!,
      /^oob binding: minted-handle carriers \[#1\]; probe does NOT carry a minted handle/,
    )
    assert.match(lines[0]!, /kovo\.mint\('oobCanary', \{ carrier \}\)/)
  })

  it('other rejects gain no detail lines (0 false facts)', () => {
    assert.deepEqual(detailOf({ reasonCode: 'identical_true_false' }, [probe]), [])
    assert.deepEqual(detailOf({ reasonCode: 'x', failedStage: 'terminal_oracle' }, [probe]), [])
  })
})
