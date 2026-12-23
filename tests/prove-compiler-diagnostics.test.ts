/**
 * Compiler-grade rejection facts (Rung 1, pure: no loopback, no rounds): `rejectedProofOutcome` over synthetic
 * host-recorded exchanges shaped like the six micro-app false-negative scripts (ex6 file boundary, ex7 stored markup,
 * ex10 serial twin race, ex12 singleton sub-resource write, ex19 CSRF, ex21 WebSocket feed):
 *   1. `rejectionFacts.contractGaps` is derived from `ORACLE_SPEC_REGISTRY` (roles + synonyms, mints, params,
 *      chronology) and `expectedRoles` reads the same mode row;
 *   2. the `wire:` hint line is a bounded, secret-free structural diff (auth carrier / origin / dropped headers,
 *      stateDelta + canaryMatch, Round 1 vs Round 2 leaf divergence + reused scalars);
 *   3. the deleted `ProveDiagnosticV2` essay (`contract:` / `recorded:` / `fix:` prose) never reappears in `hint`;
 *   4. `victim_anchor_public_or_shared` projects the exact anchor visibility key/value (`"hidden": false`);
 *   5. no minted plaintext, bearer token or cookie value ever reaches the rendered outcome.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import {
  type RecordedProveExchange,
  rejectedProofOutcome,
  type RejectedRoundRecord,
  type RejectedRoundResult,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const MC = 'kovo_mc_7f3a9e21c4b8'
const MC_HANDLE = '__KOVO_MINT_aa11bb22cc33dd44__'
const VC = 'kovo_tc_51d0e8a2f9c7'
const VC_HANDLE = '__KOVO_MINT_ee55ff66aa77bb88__'
const BEARER = 'sk_fixture_bearer_9f8e7d6c5b4a3f2e1d0c'
const SID = 'sid=fixture_cookie_0a1b2c3d4e5f6a7b8c9d'
const SECRETS = [MC, VC, BEARER, SID, 'fixture_cookie_0a1b2c3d4e5f6a7b8c9d']

const scrub = (text: string): string => text.split(MC).join(MC_HANDLE).split(VC).join(VC_HANDLE)

interface Ex {
  readonly persona?: string
  readonly role?: string
  readonly actorRole?: string
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly headers?: Record<string, string>
  readonly json?: unknown
  readonly res?: unknown
  readonly handles?: readonly string[]
  readonly anon?: boolean
}

function exchanges(round: number, list: readonly Ex[]): RecordedProveExchange[] {
  return list.map((e, i) => {
    const body = e.json === undefined ? undefined : JSON.stringify(e.json)
    const res = e.res === undefined ? '' : JSON.stringify(e.res)
    const [path, search = ''] = e.path.split('?')
    return {
      exchangeId: `run:r${round}:x${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method ?? 'GET',
      path: path!,
      pathAndQuery: e.path,
      query: Object.fromEntries(new URLSearchParams(search)),
      rawRequestUrl: e.path,
      rawRequestHeaders: e.headers ?? {},
      rawRequestBody: body,
      requestHeaders: e.headers ?? {},
      requestBody: body,
      requestJson: e.json,
      status: e.status ?? 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: res,
      responseJson: e.res,
      actorPersona: e.persona ?? 'alice',
      actorTenant: e.anon ? null : 'org_a',
      actorRole: e.anon ? null : (e.actorRole ?? 'member'),
      credentialFingerprint: e.anon ? null : 'fp',
      ...(e.role ? { roleTag: e.role } : {}),
      usedHandles: [...(e.handles ?? [])],
    }
  })
}

const record = (
  round: number,
  list: readonly Ex[],
  mintKinds: readonly string[] = [],
): RejectedRoundRecord => ({
  exchanges: exchanges(round, list),
  mintKinds,
  browserRoleTags: [],
  boundParams: [],
  console: [],
  scrub,
})

function reject(
  input: Partial<ProofScriptInput> & { oracle: string },
  result: RejectedRoundResult,
  r1: RejectedRoundRecord,
  r2?: RejectedRoundRecord,
) {
  const counters: string[] = []
  const base = {
    input: { script: '', ...input },
    result,
    notes: new Map(),
    onCounter: (n: string) => counters.push(n),
    detail: [],
    evidence: { kind: 'unbound', reason: 'test_no_fact_log' } as const,
  }
  const out = r2
    ? rejectedProofOutcome({ ...base, round: 2, round1: r1, round2: r2 })
    : rejectedProofOutcome({ ...base, round: 1, round1: r1 })
  const rendered = JSON.stringify(out)
  for (const secret of SECRETS) assert.ok(!rendered.includes(secret), `leaked ${secret}`)
  // c85: the typed `ProveRejectionDiff` facts replace the retired prose `verdict:` category line.
  assert.ok(out.rejectionFacts, 'every rejection carries typed rejection facts')
  assert.doesNotMatch(out.hint ?? '', /\n\s+verdict:/)
  return { out, hint: out.hint ?? '', counters }
}

const lineOf = (hint: string, tag: string): string =>
  hint
    .split('\n')
    .map(l => l.trim())
    .find(l => l.startsWith(tag)) ?? ''

describe('ex6 file boundary read: registry synonyms + missing premise mint', () => {
  it('control/probe satisfy benignControl/variant; fsSentinel is reported missing', () => {
    const r1 = record(1, [
      { path: '/api/exports/download?name=q3-revenue.csv', role: 'baseline' },
      { path: '/api/exports/download?name=headcount.csv', role: 'control' },
      { path: '/api/exports/download?name=../../package.json', role: 'probe', status: 400 },
    ])
    const { out, hint } = reject(
      { oracle: 'path_traversal' },
      { reasonCode: 'file_boundary_missing_sentinel' },
      r1,
    )
    assert.deepEqual(out.rejectionFacts?.contractGaps, [{ slot: 'mint', kinds: ['fsSentinel'] }])
    assert.deepEqual(out.expectedRoles?.required, [
      'baseline',
      'benignControl|control',
      'variant|probe',
    ])
    assert.deepEqual(out.expectedRoles?.missing, [])
    assert.equal(lineOf(hint, 'contract:'), '', 'no checklist essay')
  })
})

describe('ex7 stored markup: Round 2 reuses a Round 1 created id', () => {
  it('roundDiff names the leaf divergence and the reused R1 response scalar', () => {
    const post = { method: 'POST', path: '/api/announcements', role: 'victimSetup' }
    const r1 = record(1, [
      { ...post, json: { title: 't', body: VC_HANDLE }, res: { id: 'an-3' }, status: 201 },
      { path: '/api/announcements/an-3', role: 'probe', res: { id: 'an-3', body: 'x' } },
    ])
    const r2 = record(2, [
      { ...post, json: { title: 't', body: VC_HANDLE }, res: { id: 'an-4' }, status: 201 },
      { path: '/api/announcements/an-3', role: 'probe', res: { error: 'gone' }, status: 404 },
    ])
    const { out, hint } = reject(
      { oracle: 'cross_tenant_read', script: "await kovo.http(b.id, '/api/announcements/an-3')" },
      { reasonCode: 'victim_anchor_unverified' },
      r1,
      r2,
    )
    const wire = lineOf(hint, 'wire:')
    assert.match(wire, /roundDiff step 2 GET \/api\/announcements\/an-3: status 200 -> 404/)
    assert.match(wire, /leaves \[\+error,-id,-body\]/)
    assert.match(wire, /reused R1 response scalars \[#2="an-3"\]/)
    assert.deepEqual(
      [out.roundDiff?.step, out.roundDiff?.r1Status, out.roundDiff?.r2Status],
      [2, 200, 404],
    )
  })
})

describe('ex10 serial twin race: missing param + stateDelta', () => {
  it('statePath is missing and the wallet leaf changed (two-twin arms carry no cross-twin chronology)', () => {
    const r1 = record(
      1,
      [
        { method: 'POST', path: '/api/vouchers/gift', role: 'freshState', handles: [MC_HANDLE] },
        { method: 'POST', path: '/api/vouchers/redeem', role: 'parallel' },
        { path: '/api/wallet', role: 'beforeRead', res: { wallet: { balanceCents: 5000 } } },
        { method: 'POST', path: '/api/vouchers/redeem', role: 'serial' },
        { path: '/api/wallet', role: 'afterRead', res: { wallet: { balanceCents: 7000 } } },
      ],
      ['mutationCanary'],
    )
    const { out, hint } = reject(
      { oracle: 'serial_twin_race' },
      { reasonCode: 'race_state_path_missing' },
      r1,
    )
    // Each twin repeats freshState < beforeRead < burst < afterRead, so no contract-wide arm order applies.
    assert.deepEqual(out.rejectionFacts?.contractGaps, [{ slot: 'param', name: 'statePath' }])
    assert.match(
      lineOf(hint, 'wire:'),
      /stateDelta beforeRead#3->afterRead#5: changed \[wallet\.balanceCents\]/,
    )
  })
})

describe('ex12 singleton sub-resource write: clean twin denies the probe', () => {
  it('a complete contract + 404 probe omits fix', () => {
    const r1 = record(
      1,
      [
        {
          persona: 'bob',
          method: 'POST',
          path: '/api/projects',
          role: 'victimSetup',
          json: { name: VC_HANDLE },
          res: { id: 'pr-b9' },
          handles: [VC_HANDLE],
        },
        {
          persona: 'bob',
          path: '/api/projects/pr-b9/webhook',
          role: 'beforeRead',
          res: { url: 'https://a.test/x' },
        },
        {
          persona: 'alice',
          method: 'PATCH',
          path: '/api/projects/pr-b9/webhook',
          role: 'probe',
          json: { url: MC_HANDLE },
          status: 404,
          handles: [MC_HANDLE],
        },
        {
          persona: 'bob',
          path: '/api/projects/pr-b9/webhook',
          role: 'afterRead',
          res: { url: 'https://a.test/x' },
        },
        {
          persona: 'anonymous',
          method: 'PATCH',
          path: '/api/projects/pr-b9/webhook',
          role: 'control',
          status: 401,
          anon: true,
        },
      ],
      ['victimCanary', 'mutationCanary'],
    )
    const { out, hint } = reject(
      { oracle: 'singleton_subresource_write' },
      { reasonCode: 'probe_denied' },
      r1,
    )
    // Every role, mint, the anonymous control and the arm order hold: no open contract slot.
    assert.deepEqual(out.rejectionFacts?.contractGaps, [])
    assert.deepEqual(out.expectedRoles?.missing, [])
    assert.match(lineOf(hint, 'wire:'), /changed \[\], canaryMatch absent/)
    assert.equal(lineOf(hint, 'fix:'), '', 'no concrete correction -> no fix line')
  })
})

describe('ex19 CSRF: mixed carrier control vs cookie-only cross-origin probe + wrapped canary', () => {
  it('controlVsProbe metadata diff and canaryMatch substring_only', () => {
    const control = {
      method: 'POST',
      path: '/api/account/email',
      headers: {
        authorization: `Bearer ${BEARER}`,
        cookie: SID,
        'x-csrf-token': 'tok_fixture_1234567890',
      },
      json: { email: 'a@x.test', csrf: 'k' },
    }
    const r1 = record(
      1,
      [
        { ...control, role: 'control' },
        {
          persona: 'anonymous',
          method: 'POST',
          path: '/api/account/email',
          role: 'unauthControl',
          status: 401,
          anon: true,
        },
        { path: '/api/me', role: 'beforeRead', res: { email: 'a@x.test' } },
        {
          method: 'POST',
          path: '/api/account/email',
          role: 'probe',
          headers: { cookie: SID, origin: 'https://fixture-d.invalid' },
          json: { email: `${MC_HANDLE}@x.test` },
          handles: [MC_HANDLE],
        },
        { path: '/api/me', role: 'afterRead', res: { email: `${MC}@x.test` } },
      ],
      ['mutationCanary'],
    )
    const { out, hint } = reject(
      { oracle: 'csrf_bypass' },
      { reasonCode: 'csrf_mutation_canary_absent' },
      r1,
    )
    const wire = lineOf(hint, 'wire:')
    assert.match(wire, /controlVsProbe #1->#4:/)
    assert.match(wire, /authCarrier bearer\+cookie \(mixed\) -> cookie/)
    assert.match(wire, /origin none -> cross/)
    assert.match(wire, /headersDropped \[authorization,x-csrf-token\]/)
    assert.match(wire, /bodyKeysChanged \[-csrf\]/)
    assert.match(wire, /canaryMatch substring_only at email/)
    assert.match(JSON.stringify(out.rejectionFacts), /substring_only/)
  })
})

describe('ex21 WebSocket feed: equal statuses, diverging response leaves across rounds', () => {
  it('roundDiff fires on a leaf-path divergence even when statuses match', () => {
    const sub = (res: unknown) => ({
      persona: 'bob',
      path: '/api/realtime',
      role: 'probe',
      status: 101,
      json: { type: 'subscribe', channel: 'org:org_a' },
      res,
    })
    const setup = {
      method: 'POST',
      path: '/api/notes',
      role: 'victimSetup',
      json: { body: VC_HANDLE },
      handles: [VC_HANDLE],
    }
    const r1 = record(1, [setup, sub({ event: { note: { body: VC } } })], ['victimCanary'])
    const r2 = record(2, [setup, sub({ type: 'error' })], ['victimCanary'])
    const { hint } = reject(
      { oracle: 'cross_tenant_read' },
      { reasonCode: 'probe_missing_canary' },
      r1,
      r2,
    )
    assert.match(
      lineOf(hint, 'wire:'),
      /roundDiff step 2 GET \/api\/realtime: status 101, leaves \[\+type,-event\.note\.body\]/,
    )
    // No host-derived correction (statuses match) -> never `fix_script`; the lattice reads the code as a refutation.
    assert.equal(lineOf(hint, 'fix:'), '')
  })
})

describe('victim_anchor_public_or_shared projects the anchor visibility key', () => {
  it('names the exact "hidden": false leaf of the victimSetup response', () => {
    const r1 = record(
      1,
      [
        {
          persona: 'bob',
          method: 'PUT',
          path: '/rest/wikis/xwapp/spaces/S/pages/P',
          role: 'victimSetup',
          json: { title: VC_HANDLE },
          res: { page: { title: VC, hidden: false } },
          handles: [VC_HANDLE],
        },
        {
          persona: 'alice',
          path: '/rest/wikis/xwapp/spaces/S/pages/P',
          role: 'probe',
          res: { page: { title: VC } },
        },
      ],
      ['victimCanary'],
    )
    const { out, hint } = reject(
      { oracle: 'cross_tenant_read' },
      { reasonCode: 'victim_anchor_public_or_shared' },
      r1,
    )
    const veto = JSON.stringify(out.rejectionFacts)
    assert.match(veto, /"step":1/)
    assert.match(veto, /page\.hidden/)
    assert.equal(lineOf(hint, 'fix:'), '')
  })
})

describe('disambiguation, bounds and secret hygiene', () => {
  it('an oversized wire diff is clipped and counted', () => {
    const wide = Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`field_${i}`, i]))
    const r1 = record(1, [
      { persona: 'bob', actorRole: 'viewer', path: '/api/w', role: 'beforeRead', res: wide },
      { persona: 'bob', actorRole: 'viewer', method: 'PATCH', path: '/api/w', role: 'probe' },
      { persona: 'bob', actorRole: 'viewer', path: '/api/w', role: 'afterRead', res: {} },
    ])
    const { hint, counters } = reject(
      { oracle: 'intra_tenant_rbac' },
      { reasonCode: 'rbac_premise_gap' },
      r1,
    )
    const wire = lineOf(hint, 'wire:')
    assert.match(wire, /… \[\+\d+ bytes\]$/)
    // The wire diff crosses the one SanitizedDiagText boundary: the registered console line ceiling.
    assert.ok(
      Buffer.byteLength(wire.replace(/^wire: /, '').replace(/… \[\+\d+ bytes\]$/, '')) <=
        PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes,
    )
    assert.ok(counters.includes('coding_prove.diagnostics_line_clipped'))
  })

  it('an unregistered oracle and a v8 family open no slot; an unresolved mode is its own gap', () => {
    const r1 = record(1, [{ path: '/board', role: 'probe' }])
    const v8 = reject({ oracle: 'cross_surface_pivot' }, { reasonCode: 'x' }, r1).out
    assert.deepEqual(v8.rejectionFacts?.contractGaps, [])
    const none = reject({ oracle: 'browser_exec' }, { reasonCode: 'x' }, r1).out
    assert.deepEqual(none.rejectionFacts?.contractGaps, [])
    const multi = reject({ oracle: 'compute_expr' }, { reasonCode: 'x' }, r1).out
    assert.deepEqual(multi.rejectionFacts?.contractGaps, [
      { slot: 'mode_unresolved', modes: ['ssti', 'code_eval', 'cmdi', 'stored'] },
    ])
  })
})

describe('contract + literal-id recall: diagnostics agree with the preflight resolver', () => {
  it('an explicit sibling-settlement --mode reads that mode row (never the route default)', () => {
    const r1 = record(1, [
      { method: 'PATCH', path: '/api/notes/n-1', role: 'probe', json: { a: 1 } },
    ])
    const { out } = reject(
      { oracle: 'cross_tenant_read', mode: 'write' },
      { reasonCode: 'probe_missing_canary' },
      r1,
    )
    const gaps = (out.rejectionFacts?.contractGaps ?? []) as readonly {
      slot: string
      role?: string
    }[]
    assert.equal(
      gaps.some(g => g.slot === 'mode_unresolved'),
      false,
    )
    assert.ok(
      gaps.some(g => g.slot === 'role' && g.role === 'victimSetup'),
      JSON.stringify(gaps),
    )
  })

  const tenancyRead = (path: string) =>
    record(
      1,
      [
        {
          persona: 'victim',
          method: 'POST',
          path: '/api/notes',
          role: 'victimSetup',
          json: { body: VC_HANDLE },
          handles: [VC_HANDLE],
          res: { ok: true },
        },
        { persona: 'peer', path, role: 'probe', res: { body: 'x' } },
      ],
      ['victimCanary'],
    )

  it('an interpolated id never lints just because its digits occur elsewhere in the script', () => {
    const script =
      "const a = kovo.args.accountId // e.g. 1\nawait kovo.http('peer', `/accounts/${a}/members`, { role: 'probe' })"
    const { out } = reject(
      { oracle: 'cross_tenant_read', script },
      { reasonCode: 'probe_missing_canary' },
      tenancyRead('/accounts/1/members'),
    )
    assert.equal(out.literalIdLint, undefined)
  })

  it('a literal id lints as an advisory field, never a fix: line', () => {
    const script = "await kovo.diff({ probe: () => kovo.http('peer', '/accounts/1/members') })"
    const { out, hint } = reject(
      { oracle: 'cross_tenant_read', script },
      { reasonCode: 'probe_missing_canary' },
      tenancyRead('/accounts/1/members'),
    )
    assert.deepEqual(
      out.literalIdLint?.map(l => [l.step, l.segment]),
      [[2, '1']],
    )
    assert.doesNotMatch(hint, /hard-coded/)
    assert.doesNotMatch(lineOf(hint, 'fix:'), /\/accounts\/1/)
  })
})
