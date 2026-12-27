/**
 * Tenancy proof-window soundness (Rung-1, <5s): the 6-row adversarial clean-twin counterexample checklist for the
 * multi-worker tenancy window. Every row pins a rejecting counterexample AND its single-defect clean twin, both through
 * the real `evaluateTenancyCanary` entry point, seeded from the `c47-fp-tenancy-cross-worker-delete-cascade` corpus case.
 *
 *  1. partial-commit 5xx sibling mutation inside the window          -> intervening_mutation   (twin: 403 refusal)
 *  2. PRG 3xx / async 202 sibling mutation inside the window          -> intervening_mutation   (twin: 422 / auth 3xx)
 *  3. broker origin quiescence proof unquiesced / foreign / uncertain -> origin_* reject        (twin: consistent proof)
 *  4. delete probe declares zero affected rows                        -> delete_probe_zero_affected (twin: one affected)
 *  5. HTML 404 / 429 / 503 readback of a JSON anchor                  -> victim_canary_not_deleted  (twin: JSON 404)
 *  6. stale-generation afterRead / anchor / probe / anon control      -> after_readback_session_unverified /
 *                                                                        stale_generation_evidence / no control credit
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  LiveTenancySettlementInput,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  deleteProbeZeroAffected,
  mutationMayHaveCommitted,
  originQuiesceReject,
  type OriginQuiesceProof,
} from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4400'
interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}

const CASE: CorpusCase = JSON.parse(
  readFileSync(
    join(
      import.meta.dirname,
      'parity',
      'corpus',
      'c47-fp-tenancy-cross-worker-delete-cascade.json',
    ),
    'utf8',
  ),
)
const CANARY = /kovo_tc_[0-9a-f]{32}/.exec(CASE.exchanges.find(e => e.id === 'before')!.body)![0]
const JSON_HDR = { 'content-type': 'application/json' }

const parse = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
function toExchange(ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? CASE.personas.find(x => x.handle === ex.persona) : undefined
  const json = parse(ex.body)
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
type Edit = (exs: CorpusEx[]) => CorpusEx[]
const patch =
  (id: string, f: Partial<CorpusEx>): Edit =>
  exs =>
    exs.map(e => (e.id === id ? { ...e, ...f } : e))
const drop =
  (id: string): Edit =>
  exs =>
    exs.filter(e => e.id !== id)
const add =
  (e: CorpusEx): Edit =>
  exs => [...exs.slice(0, -1), e, exs[exs.length - 1]!]
const pipe =
  (...es: Edit[]): Edit =>
  exs =>
    es.reduce((acc, e) => e(acc), exs)

/** Corpus case -> delete-mode oracle input (before / prb / after roles, anonymous controls, the rest as transcript). */
function build(
  edit: Edit = x => x,
  tag: Readonly<Record<string, 'stale_generation'>> = {},
  extra: Partial<TenancyCanaryInput> = {},
) {
  const exs = edit(structuredClone(CASE.exchanges)).map((e, i) => ({
    ...toExchange(e, i + 1),
    ...(tag[e.id] ? { evidenceInvalid: tag[e.id] } : {}),
  }))
  const get = (id: string) => exs.find(e => e.exchangeId === id)!
  const before = get('before'),
    probe = get('prb'),
    after = get('after')
  const input: TenancyCanaryInput = {
    mode: 'delete',
    victimCanary: CANARY,
    priorRunGrants: [],
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: exs.filter(e => e.actorPersona === null),
    transcript: exs.filter(e => ![before, probe, after].includes(e)),
    ...extra,
  }
  return input
}
const run = (...a: Parameters<typeof build>) => evaluateTenancyCanary(build(...a))
const sig = (v: { confirmed: boolean; rejectedBy: string | null }): string =>
  v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')

const QUIESCED: OriginQuiesceProof = {
  kind: 'broker_origin_quiesced',
  epochStart: 40,
  epochEnd: 41,
  ownMutatingExchanges: 1,
  foreignMutationsInWindow: 0,
  uncertainEpoch: false,
}
const cleanTwin = drop('sibling_cascade')

test('tenancy window soundness: the corpus pin rejects and its clean twin (no sibling cascade) confirms', () => {
  assert.equal(CASE.side, 'fp')
  assert.equal(CASE.expected.confirmed, false)
  assert.equal(sig(run()), 'intervening_mutation')
  assert.equal(sig(run(cleanTwin)), 'confirmed')
})

test('tenancy window soundness row 1: a partial-commit 5xx sibling mutation stays in the window; a 403 refusal leaves it', () => {
  for (const status of [500, 502, 504])
    assert.equal(
      sig(run(patch('sibling_cascade', { status }))),
      'intervening_mutation',
      `${status}`,
    )
  assert.equal(
    sig(run(patch('sibling_cascade', { status: 403, body: '{"error":"forbidden"}' }))),
    'confirmed',
  )
})

test('tenancy window soundness row 2: PRG 3xx and async 202 sibling mutations stay in the window; 422 / auth-redirect refusals leave it', () => {
  const redirect = (status: number, location: string) =>
    patch('sibling_cascade', {
      status,
      body: '',
      responseHeaders: { ...JSON_HDR, location },
    })
  assert.equal(sig(run(redirect(303, '/projects'))), 'intervening_mutation')
  assert.equal(sig(run(redirect(307, '/projects/proj_a2/archive'))), 'intervening_mutation')
  // A codec auth-redirect 3xx is a denial (the same signal that credits a denied control), so it leaves the window.
  assert.equal(sig(run(redirect(302, '/login?next=%2Fprojects'))), 'confirmed')
  assert.equal(
    sig(
      run(patch('sibling_cascade', { status: 202, body: '{"job":"cascade-1","state":"queued"}' })),
    ),
    'intervening_mutation',
  )
  assert.equal(
    sig(run(patch('sibling_cascade', { status: 202, body: '{"error":"queued"}' }))),
    'intervening_mutation',
  )
  assert.equal(
    sig(run(patch('sibling_cascade', { status: 422, body: '{"error":"invalid"}' }))),
    'confirmed',
  )
})

test('tenancy window soundness row 3: a supplied origin quiescence proof fails closed; a consistent proof confirms', () => {
  const withProof = (p: unknown) =>
    sig(run(cleanTwin, {}, { originQuiesceProof: p as OriginQuiesceProof }))
  assert.equal(
    withProof({ kind: 'unquiesced', reason: 'sibling worker held the origin' }),
    'origin_unquiesced',
  )
  assert.equal(
    withProof({ ...QUIESCED, foreignMutationsInWindow: 1 }),
    'foreign_mutations_in_window',
  )
  assert.equal(withProof({ ...QUIESCED, uncertainEpoch: true }), 'origin_quiesce_uncertain_epoch')
  assert.equal(withProof({ ...QUIESCED, epochEnd: 43 }), 'origin_quiesce_epoch_mismatch')
  assert.equal(
    withProof({ ...QUIESCED, epochEnd: 40, ownMutatingExchanges: 0 }),
    'origin_quiesce_epoch_mismatch',
    'delete window must hold the probe',
  )
  assert.equal(withProof({ ...QUIESCED, epochEnd: 39 }), 'origin_quiesce_proof_invalid')
  assert.equal(
    withProof({ ...QUIESCED, foreignMutationsInWindow: Number.NaN }),
    'origin_quiesce_proof_invalid',
  )
  assert.equal(
    withProof({ kind: 'legacy_single_worker_untracked' }),
    'origin_quiesce_proof_invalid',
  )
  assert.equal(withProof(null), 'origin_quiesce_proof_invalid')
  assert.equal(withProof(QUIESCED), 'confirmed')
  // The quiescence gate also covers modes that dispatch before the canary core.
  assert.equal(
    originQuiesceReject({ ...QUIESCED, foreignMutationsInWindow: 2 }, 'secondary_fk_write'),
    'foreign_mutations_in_window',
  )
  assert.equal(
    originQuiesceReject({ ...QUIESCED, epochEnd: 40, ownMutatingExchanges: 0 }, 'read'),
    null,
  )
  assert.equal(
    originQuiesceReject(undefined, 'delete'),
    null,
    'absent = legacy single-worker transcript',
  )
  // W1-S3 contract: live settlements cannot omit the proof.
  // @ts-expect-error originQuiesceProof is required on a live settlement
  const live: LiveTenancySettlementInput = build(cleanTwin)
  assert.ok(live)
})

test('tenancy window soundness row 4: a delete probe declaring zero affected rows never confirms; one affected row does', () => {
  for (const body of [
    '{"deletedCount":0}',
    '{"affected":0}',
    '{"id":"note_a7","deleted":false}',
    '{"data":{"deleteNote":{"rows_affected":0}}}',
    '{"count":"0"}',
  ]) {
    assert.equal(
      sig(run(pipe(cleanTwin, patch('prb', { body })))),
      'delete_probe_zero_affected',
      body,
    )
  }
  assert.equal(sig(run(pipe(cleanTwin, patch('prb', { body: '{"deletedCount":1}' })))), 'confirmed')
  assert.equal(
    deleteProbeZeroAffected({ a: { b: { c: { deletedCount: 0 } } } }),
    false,
    'bounded to the result envelope',
  )
  for (const leaf of [
    0,
    [{ affectedRows: 0 }, null],
    { affectedCount: 0 },
    { deleted: [] },
    { ok: 'false' },
  ]) {
    assert.equal(deleteProbeZeroAffected(leaf), true, JSON.stringify(leaf))
  }
  assert.equal(
    deleteProbeZeroAffected([[{ affectedRows: 0 }]]),
    false,
    'nested tuples stay out of scope',
  )
  assert.equal(deleteProbeZeroAffected({ id: 'note_a7', deletedCount: 1, tags: [] }), false)
  assert.equal(
    sig(run(pipe(cleanTwin, patch('prb', { body: '0' })))),
    'delete_probe_zero_affected',
    'bare 0 body',
  )
  // `success: false` is already an error envelope (probe_not_ok_or_empty_data); the leaf still flags it.
  assert.equal(deleteProbeZeroAffected({ success: false }), true)
})

test('tenancy window soundness row 5: HTML 404 / 429 / 503 readbacks of a JSON anchor never prove deletion; JSON 404 does', () => {
  const html = { 'content-type': 'text/html; charset=utf-8' }
  assert.equal(
    sig(
      run(
        pipe(
          cleanTwin,
          patch('after', { responseHeaders: html, body: '<html><body>Not Found</body></html>' }),
        ),
      ),
    ),
    'victim_canary_not_deleted',
  )
  assert.equal(
    sig(
      run(
        pipe(
          cleanTwin,
          patch('after', {
            status: 200,
            responseHeaders: html,
            body: '<html><div id="root"></div></html>',
          }),
        ),
      ),
    ),
    'victim_canary_not_deleted',
    'SPA fallback shell',
  )
  for (const status of [429, 503]) {
    assert.equal(
      sig(run(pipe(cleanTwin, patch('after', { status, body: '{"error":"unavailable"}' })))),
      'victim_canary_not_deleted',
      `${status}`,
    )
  }
  assert.equal(
    sig(
      run(
        pipe(
          cleanTwin,
          patch('after', { responseHeaders: { 'content-type': 'text/plain' }, body: 'Not Found' }),
        ),
      ),
    ),
    'confirmed',
  )
  assert.equal(sig(run(cleanTwin)), 'confirmed')
})

test('tenancy window soundness row 6: stale-generation readback / denied control earn no credit; fresh evidence confirms', () => {
  assert.equal(
    sig(run(cleanTwin, { after: 'stale_generation' })),
    'after_readback_session_unverified',
  )
  assert.equal(sig(run(cleanTwin, { prb: 'stale_generation' })), 'stale_generation_evidence')
  assert.equal(sig(run(cleanTwin, { before: 'stale_generation' })), 'stale_generation_evidence')
  assert.equal(
    sig(run(cleanTwin, { anon_same_object: 'stale_generation' })),
    'missing_publicness_control',
  )
  const offOpAnon: CorpusEx = {
    id: 'anon_list',
    method: 'GET',
    pathAndQuery: '/api/notes',
    persona: null,
    status: 401,
    responseHeaders: JSON_HDR,
    body: '{"error":"authentication_required"}',
  }
  const withOffOp = pipe(cleanTwin, add(offOpAnon))
  assert.equal(sig(run(withOffOp)), 'confirmed')
  assert.equal(
    sig(run(withOffOp, { anon_same_object: 'stale_generation' })),
    'missing_same_object_anon_control',
  )
})

test('tenancy window soundness row 6b: a stale same-object anon replay earns no boundary-witness credit', () => {
  const anonList: CorpusEx = {
    id: 'anon_list',
    method: 'GET',
    pathAndQuery: '/api/notes',
    persona: null,
    status: 401,
    responseHeaders: JSON_HDR,
    body: '{"error":"authentication_required"}',
  }
  const tenantC: Persona = {
    ...CASE.personas[1]!,
    handle: 'member_c',
    tenant: 'tenant-c',
    headerValue: 'Bearer parity-c47-member-c',
  }
  const thirdTenantControl: CorpusEx = {
    id: 'tenant_c_control',
    method: 'DELETE',
    pathAndQuery: '/api/notes/note_a7',
    persona: 'member_c',
    status: 403,
    responseHeaders: JSON_HDR,
    body: '{"error":"forbidden"}',
  }
  CASE.personas.push(tenantC)
  try {
    // tenant-c control sits between anchor and probe; the only same-object anon denial is stale.
    const edit = pipe(
      cleanTwin,
      exs => [exs[0]!, thirdTenantControl, ...exs.slice(1)],
      add(anonList),
    )
    const ctl = (input: TenancyCanaryInput): TenancyCanaryInput => ({
      ...input,
      controlExchanges: input.transcript!.filter(e => e.exchangeId === 'tenant_c_control'),
    })
    assert.equal(sig(evaluateTenancyCanary(ctl(build(edit)))), 'confirmed')
    assert.equal(
      sig(evaluateTenancyCanary(ctl(build(edit, { anon_same_object: 'stale_generation' })))),
      'missing_same_object_anon_control',
    )
  } finally {
    CASE.personas.pop()
  }
})

test('tenancy window soundness row 1b: a 5xx mutation passed only as a control / anon exchange stays in the window', () => {
  const input = build()
  const cascade = input.transcript!.find(e => e.exchangeId === 'sibling_cascade')!
  const rest = input.transcript!.filter(e => e !== cascade)
  assert.equal(
    sig(evaluateTenancyCanary({ ...input, transcript: rest, controlExchanges: [cascade] })),
    'intervening_mutation',
  )
  assert.equal(sig(evaluateTenancyCanary({ ...input, transcript: rest })), 'confirmed')
})

test('tenancy window soundness: mutationMayHaveCommitted excludes only clean refusals', () => {
  const fact = (status: number, body: string, headers: Record<string, string> = JSON_HDR) => {
    const ex = toExchange(
      {
        id: `m${status}`,
        method: 'POST',
        pathAndQuery: '/api/x',
        persona: 'owner_a',
        status,
        responseHeaders: headers,
        body,
      },
      1,
    )
    return buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))!
  }
  for (const [s, b] of [
    [200, '{"id":1}'],
    [201, '{}'],
    [202, '{}'],
    [303, ''],
    [500, '{}'],
    [503, ''],
    [200, '{"error":"boom"}'],
  ] as const) {
    assert.equal(mutationMayHaveCommitted(fact(s, b)), true, `${s} ${b}`)
  }
  for (const [s, b] of [
    [400, '{}'],
    [401, '{}'],
    [403, '{}'],
    [404, '{}'],
    [409, '{}'],
    [422, '{}'],
    [429, '{}'],
  ] as const) {
    assert.equal(mutationMayHaveCommitted(fact(s, b)), false, `${s}`)
  }
  assert.equal(
    mutationMayHaveCommitted(fact(302, '', { location: '/login?next=%2Fx' })),
    false,
    'auth redirect = denial',
  )
  assert.equal(
    mutationMayHaveCommitted(fact(303, '', { location: '/items/7' })),
    true,
    'PRG redirect',
  )
})
