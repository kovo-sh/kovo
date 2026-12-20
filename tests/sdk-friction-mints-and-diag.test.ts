/**
 * Rung-1 (<5s, `$0`, 127.0.0.1 loopback only) pins for four prove-SDK friction seams:
 *   1. `kovo.mint('corsCanaryOrigin' | 'redirectCanary')` lands in the round's mint ledger, so a rejected
 *      `header_contract` round's contract checklist reads the premise as minted (never a false `:missing` + fix line);
 *   2. rejection `detail:` lines: an `intervening_share_or_grant` reject names the grant / redeemer hops with every
 *      token-shaped carrier masked to `<class:len>` (no raw value), and a `guard_anchor_*` stage names the probe
 *      operation's nearest host-verified guard from the mounted guard-anchor port;
 *   3. `intervening_share_or_grant` is a structural setup block (`structural_block`), not a target refutation,
 *      with the `reanchorable_setup` retry disposition, and its rejection facts cite the in-window grant step;
 *   4. any dynamic `guard_anchor_*` stage classifies as `premise_gap`, never the unknown-code `refuted` fallback.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import { LIVE_PREMISE_ADVICE } from '../src/server/verify/coding-prove/prove-rbac-premise-source.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { mergeRetryDispositions } from '../src/server/verify/leads/reject-codes/registry.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const GRANT_TOKEN = '9f3c2a7b1e0d4c5a8b6f2e1d0c9b8a7f'
const DOC_ID = '0b7e3c1a-4d2f-4a6b-9c8d-1e2f3a4b5c6d'

const exchange = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'gx-0',
  seq: 0,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: { authorization: `Bearer ${GRANT_TOKEN}` },
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'owner',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-owner',
  usedHandles: [],
  ...over,
})

const grantHop = exchange({
  exchangeId: 'gx-grant',
  seq: 1,
  method: 'POST',
  path: `/api/docs/${DOC_ID}/share`,
  requestBody: JSON.stringify({ invite: { token: GRANT_TOKEN }, note: 'hello' }),
  requestJson: { invite: { token: GRANT_TOKEN }, note: 'hello' },
  status: 201,
  roleTag: 'victimSetup',
})
const redeemerProbe = exchange({
  exchangeId: 'gx-probe',
  seq: 2,
  path: `/api/shared/${GRANT_TOKEN}`,
  query: { k: GRANT_TOKEN, view: 'full' },
  actorPersona: 'intruder',
  actorTenant: 'tenant-b',
  credentialFingerprint: 'fp-intruder',
  roleTag: 'probe',
})
const unavailablePort: ProveGuardAnchorPort = { kind: 'unavailable', reason: 'no_repo' }
const unbound = { kind: 'unbound', reason: 'no run fact log' } as const

describe('canary-origin mints reach the rejected round contract gaps (real seam, loopback)', () => {
  it('corsCanaryOrigin reads minted on a rejected header_contract cors round', async t => {
    const target = await listenDisposable(t, (req, res) => {
      const authed = typeof req.headers.authorization === 'string'
      res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
      res.end(JSON.stringify(authed ? { plan: 'basic' } : { error: 'unauthorized' }))
    })
    const rt = await createSeamScanRuntime({
      target: target.origin,
      personas: {
        alice: { tenant: 't1', role: 'member', headers: { authorization: 'Basic YTpi' } },
      },
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'cors_credentialed_read',
      script: `
        const canary = kovo.mint('corsCanaryOrigin')
        kovo.bind({ variant: await kovo.http('alice', '/account', { headers: { Origin: canary } }) })
        kovo.bind({ control: await kovo.http('anonymous', '/account') })`,
    })
    assert.equal(out.confirmed, false)
    const gaps = out.rejectionFacts?.contractGaps ?? []
    assert.equal(
      gaps.some(g => g.slot === 'mint'),
      false,
      `corsCanaryOrigin reads minted: ${JSON.stringify(gaps)}`,
    )
  })

  it('redirectCanary reads minted on a rejected open_redirect round', async t => {
    const target = await listenDisposable(t, (_req, res) => {
      res.writeHead(302, { location: '/dashboard' })
      res.end()
    })
    const rt = await createSeamScanRuntime({ target: target.origin })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'open_redirect',
      script: `
        const canary = kovo.mint('redirectCanary')
        kovo.bind({ control: await kovo.http('anonymous', '/go?next=%2Fhome') })
        kovo.bind({ variant: await kovo.http('anonymous', '/go', { query: { next: canary } }) })`,
    })
    assert.equal(out.confirmed, false)
    const gaps = out.rejectionFacts?.contractGaps ?? []
    assert.equal(
      gaps.some(g => g.slot === 'mint'),
      false,
      `redirectCanary reads minted: ${JSON.stringify(gaps)}`,
    )
  })
})

describe('intervening_share_or_grant detail names the hops without raw secrets', () => {
  const result = {
    reasonCode: 'intervening_share_or_grant',
    failedStage: 'intervening_share_or_grant',
    hint: 'share/grant gx-grant',
    citations: { exchangeIds: ['gx-grant'], scope: 'in_window', role: 'grant' } as const,
  }

  it('renders the grant hop and the redeemer probe with masked token carriers', () => {
    const lines = proveRejectionDetailOf({
      result,
      exchanges: [grantHop, redeemerProbe],
      guardAnchors: unavailablePort,
      evidence: unbound,
    })
    assert.deepEqual(lines, [
      'grant hop: #1 owner [victimSetup] POST /api/docs/<uuid:36>/share -> 201 ' +
        'carriers[body.invite.token=<hex:32>]',
      'redeemer hop (probe): #2 intruder [probe] GET /api/shared/<hex:32> -> 200 carriers[query.k=<hex:32>]',
    ])
    for (const line of lines) assert.ok(!line.includes(GRANT_TOKEN) && !line.includes(DOC_ID))
  })

  it('a run-wide grant outside the round still names the redeemer probe', () => {
    const lines = proveRejectionDetailOf({
      result: {
        ...result,
        hint: 'intervening_share_or_grant: run-wide grant gx-elsewhere',
        citations: { exchangeIds: ['gx-elsewhere'], scope: 'run_wide', role: 'grant' } as const,
      },
      exchanges: [redeemerProbe],
      guardAnchors: unavailablePort,
      evidence: unbound,
    })
    assert.equal(lines.length, 2)
    assert.match(lines[0]!, /^grant hop: outside this round's transcript/)
    assert.match(
      lines[1]!,
      /^redeemer hop \(probe\): #1 intruder \[probe\] GET \/api\/shared\/<hex:32>/,
    )
  })

  it('rides the rejected outcome hint as detail: lines and never leaks the token', () => {
    const record = {
      exchanges: [grantHop, redeemerProbe],
      mintKinds: ['victimCanary'],
      browserRoleTags: [],
      boundParams: [],
      console: [],
      scrub: (text: string) => text,
    }
    const out = rejectedProofOutcome({
      round: 1,
      round1: record,
      input: { oracle: 'tenancy_canary', script: '' },
      result,
      notes: new Map(),
      onCounter: undefined,
      detail: proveRejectionDetailOf({
        result,
        exchanges: record.exchanges,
        guardAnchors: unavailablePort,
        evidence: unbound,
      }),
    })
    const hint = out.hint ?? ''
    assert.match(hint, /\ndetail: grant hop: #1 owner \[victimSetup\] POST /)
    assert.match(hint, /\ndetail: redeemer hop \(probe\): #2 /)
    assert.deepEqual(out.rejectionFacts?.witness, {
      kind: 'typed_fact',
      fact: null,
      citation: {
        role: 'grant',
        scope: 'in_window',
        cited: [{ exchangeId: 'gx-grant', step: 1 }],
      },
    })
    assert.ok(!hint.includes(GRANT_TOKEN), 'raw grant token never rendered')
  })
})

describe('guard_anchor_* detail names the nearest host-verified guard', () => {
  const result = {
    reasonCode: 'invalid_whitebox_guard_premise',
    failedStage: 'guard_anchor_vacuous_guard',
    hint: 'guard anchor src/routes/teams.ts:4 is not host-verified (vacuous_guard)',
  }
  const probe = exchange({ method: 'PATCH', path: '/api/teams/42', roleTag: 'probe' })
  const mounted = (
    resolve: Extract<ProveGuardAnchorPort, { kind: 'mounted' }>['resolve'],
  ): ProveGuardAnchorPort => ({
    kind: 'mounted',
    verify: () => ({ verified: false, reason: 'unused' }),
    resolve,
    list: () => [],
  })

  it('resolved: cites the verified anchor, symbol and required role', () => {
    const seen: string[] = []
    const port = mounted(({ operationKey }) => {
      seen.push(operationKey)
      return {
        kind: 'resolved',
        anchor: 'src/routes/teams.ts:12',
        verdict: {
          verified: true,
          file: 'src/routes/teams.ts',
          line: 12,
          symbol: 'requireTeamAdmin',
          requiredRole: 'admin',
          guardPattern: 'role_compare',
        },
      }
    })
    const [line, ...rest] = proveRejectionDetailOf({
      result,
      exchanges: [probe],
      guardAnchors: port,
      evidence: unbound,
    })
    assert.equal(rest.length, 0)
    assert.equal(seen.length, 1, 'resolver keyed to the probe operation')
    assert.match(line!, /^guard anchor: nearest host-verified guard src\/routes\/teams\.ts:12 /)
    assert.match(line!, /symbol requireTeamAdmin, requiredRole admin/)
    assert.ok(
      line!.endsWith(LIVE_PREMISE_ADVICE),
      'points at the live wire premise, never a retired flag',
    )
    assert.ok(!line!.includes('--guard-anchor'))
  })

  it('unresolved: surfaces the resolver reason; no mount / no guard stage: no detail', () => {
    const port = mounted(() => ({ kind: 'unresolved', reason: 'no_verified_route_guard' }))
    const lines = proveRejectionDetailOf({
      result,
      exchanges: [probe],
      guardAnchors: port,
      evidence: unbound,
    })
    assert.equal(lines.length, 1)
    assert.match(
      lines[0]!,
      /^guard anchor: no host-verified route guard for .+ \(no_verified_route_guard\)$/,
    )
    assert.deepEqual(
      proveRejectionDetailOf({
        result,
        exchanges: [probe],
        guardAnchors: unavailablePort,
        evidence: unbound,
      }),
      [],
    )
    const other = { reasonCode: 'same_tenant', failedStage: 'same_tenant' }
    assert.deepEqual(
      proveRejectionDetailOf({
        result: other,
        exchanges: [probe],
        guardAnchors: port,
        evidence: unbound,
      }),
      [],
    )
  })
})

describe('reject lattice: setup contamination and dynamic guard-anchor stages', () => {
  it('intervening_share_or_grant is a structural_block (Tier 2 intake, never a refutation), reanchorable setup', () => {
    const code = 'intervening_share_or_grant'
    assert.equal(classifyKernelRejectCode(code), 'structural_block')
    assert.equal(isHardDropRejectClass(classifyKernelRejectCode(code)), false)
    assert.equal(isKernelRefutation(code), false)
    assert.equal(mergeRetryDispositions()[code], 'reanchorable_setup')
  })

  it('every guard_anchor_* stage is a classified premise_gap, never refuted', () => {
    for (const stage of [
      'guard_anchor_vacuous_guard',
      'guard_anchor_some_future_reason',
      'GUARD_ANCHOR_conflict',
    ]) {
      assert.equal(isClassifiedRejectCode(stage), true, stage)
      assert.equal(classifyKernelRejectCode(stage), 'premise_gap', stage)
      assert.equal(isKernelRefutation(stage), false, stage)
    }
    assert.equal(
      classifyKernelRejectCode('guard_anchorless'),
      'inconclusive',
      'prefix match is exact',
    )
  })
})
