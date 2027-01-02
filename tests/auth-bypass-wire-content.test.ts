/**
 * @kernel AUTH-BYPASS-WIRE-CONTENT: a crossed gate confirms at Tier 1 only on a wire fact of whose data or state it
 * reached (a host canary, an owner-seeded read, a readback change). Without one the round is a Tier 2 lead, and no body
 * shape stands in for the fact. Each rejecting twin differs from a confirming round in the one fact it breaks. The live
 * cases drive the real seam runtime (prove host, broker, sealed facts, kernel, KIS taps, run store).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import {
  settleAuthBypassLedger,
  type AuthBypassRound,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { startJsonFixture } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.example.test'
const NOTE = '/fixture-a/notes/17'
const SEED = 'ledger-7f3a91c2'
const UNPROVEN = 'auth_bypass_content_unproven'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORWARDED = { 'x-forwarded-user': 'qa-reviewer' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
type Over = Partial<RawFactExchangeInput>

/** The verdict (`confirmed`, or its reject code) on the hops in their host order. */
function judge(hops: readonly Hop[], scope: Partial<AuthBypassRound> = {}): string {
  const v = settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    priorRun: [],
    keptAnswers: new Map(),
    keptRequests: new Map(),
    universes: new Map(),
    canaries: [],
    mintedReach: [],
    controls: ['ctl'],
    probes: ['prb'],
    ledger: hops.map((hop, i) => ({
      ...{ seq: i + 1, sentOrder: i * 2 + 1, doneOrder: i * 2 + 2, origin: ORIGIN },
      ...{ method: 'GET', pathAndQuery: NOTE, status: 200, actorPersona: 'anonymous' },
      ...{ requestHeaders: {}, responseHeaders: JSON_TYPE, requestBody: '' },
      responseBody: '{}',
      ...hop,
    })),
    ...scope,
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const as = (persona: string): Over => ({
  actorPersona: persona,
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { ...JSON_TYPE, authorization: `Bearer ${persona}-token-0001` },
})
const note = (text: string) => JSON.stringify({ id: 17, title: text })
const seed = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'seed', method: 'POST', pathAndQuery: '/fixture-a/notes', status: 201 },
  ...{ requestBody: JSON.stringify({ title: SEED }), responseBody: '{"id":17}' },
  ...as('owner-a'),
  ...over,
})
const ownerRead = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'own', responseBody: note(SEED) },
  ...as('owner-a'),
  ...over,
})
const control = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'ctl', status: 401, responseBody: '{"error":"authentication required"}' },
  ...over,
})
const probe = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'prb', requestHeaders: FORWARDED, responseBody: note(SEED) },
  ...over,
})

describe('@kernel owner_read: the probe is served a value its owner wrote', () => {
  test('TP twin: an owner seed, the owner read and the bypass confirm, whichever read came first', () => {
    assert.equal(judge([seed(), ownerRead(), control(), probe()]), 'confirmed')
    assert.equal(judge([seed(), control(), probe(), ownerRead()]), 'confirmed')
  })
  test('TP twin: an exported text confirms on the same seed', () => {
    const csv = {
      responseBody: `id,title\n17,${SEED}`,
      responseHeaders: { 'content-type': 'text/csv' },
    }
    assert.equal(judge([seed(), ownerRead(csv), control(), probe(csv)]), 'confirmed')
  })
  test('TP twin: a seed sent in a multipart form confirms like a JSON one', () => {
    // The host records a multipart body as its parts, never as the raw envelope.
    const { requestHeaders } = as('owner-a')
    const form = seed({
      requestBody: `--part name="title"\r\n${SEED}`,
      requestHeaders: { ...requestHeaders, 'content-type': 'multipart/form-data' },
    })
    assert.equal(judge([form, ownerRead(), control(), probe()]), 'confirmed')
  })
  test('FP: a build id on every page is on both answers, and no owner wrote it', () => {
    const page = { responseBody: '{"status":"ok","build":"web-4c81f0aa29d7"}' }
    assert.equal(judge([seed(), ownerRead(page), control(), probe(page)]), UNPROVEN)
  })
  test('FP: records without any owner evidence prove nothing, whatever they look like', () => {
    const records = { responseBody: '{"records":[{"id":"rec-7f3a91","email":"o@a.example"}]}' }
    assert.equal(judge([control(), probe(records)]), UNPROVEN)
    assert.equal(judge([control(), probe()]), UNPROVEN)
    assert.equal(judge([ownerRead(), control(), probe()]), UNPROVEN)
    assert.equal(judge([seed(), control(), probe()]), UNPROVEN)
  })
  test('FP: a value the probe sent itself is an echo, in any spelling', () => {
    const claim = Buffer.from(JSON.stringify({ sub: SEED })).toString('base64url')
    const raw = { requestHeaders: { 'x-forwarded-user': SEED } }
    // An owner's own answer already showed the raw value, so the control contract refuses it as an issued one first.
    assert.equal(
      judge([seed(), ownerRead(), control(), probe(raw)]),
      'auth_bypass_control_illegitimate',
    )
    for (const identity of [SEED.toUpperCase(), `e30.${claim}.`]) {
      const sent = { requestHeaders: { ...FORWARDED, 'x-identity': identity } }
      assert.equal(judge([seed(), ownerRead(), control(), probe(sent)]), UNPROVEN, identity)
    }
  })
  test('FP: a value a denied or anonymous answer shows is public', () => {
    const wall = control({ responseBody: `{"error":"sign in to ${SEED}"}` })
    assert.equal(judge([seed(), ownerRead(), wall, probe()]), UNPROVEN)
    const open: Hop = { exchangeId: 'open', pathAndQuery: '/fixture-a/about' }
    const shown = { ...open, responseBody: note(SEED) }
    assert.equal(judge([seed(), ownerRead(), shown, control(), probe()]), UNPROVEN)
    assert.equal(judge([seed(), ownerRead(), open, control(), probe()]), 'confirmed')
  })
  test('FP: the seed is another persona’s, refused, a read, or later than the probe', () => {
    for (const broken of [
      seed(as('member-b')),
      seed({ status: 403, responseBody: '{"error":"forbidden"}' }),
      seed({ method: 'GET', pathAndQuery: `/fixture-a/notes?title=${SEED}`, requestBody: '' }),
    ])
      assert.equal(judge([broken, ownerRead(), control(), probe()]), UNPROVEN)
    assert.equal(judge([ownerRead(), control(), probe(), seed()]), UNPROVEN)
  })
  test('FP: a word, a date, a clock or an amount the owner wrote names nothing', () => {
    for (const value of [
      'in_progress_review',
      '2026-12-27',
      '27.12.2026',
      '10:20:30',
      '2026-12-27T10:20:30+02:00',
      '1767225600.250',
    ]) {
      const served = { responseBody: note(value) }
      const wrote = seed({ requestBody: JSON.stringify({ title: value }) })
      assert.equal(judge([wrote, ownerRead(served), control(), probe(served)]), UNPROVEN, value)
    }
  })
  test('FP: the owner read is refused or answers another operation', () => {
    const refused = ownerRead({ status: 403, responseBody: note(SEED) })
    assert.equal(judge([seed(), refused, control(), probe()]), UNPROVEN)
    const elsewhere = ownerRead({ pathAndQuery: '/fixture-a/profile' })
    assert.equal(judge([seed(), elsewhere, control(), probe()]), UNPROVEN)
  })
})

describe('@kernel canary: the probe is served a host mint an authenticated persona planted', () => {
  const CANARY = 'kovo_tc_9fQ2mX7bLr4TzV6cKp1WnD'
  const plant = (over: Over = {}) =>
    seed({ requestBody: JSON.stringify({ title: CANARY }), ...over })
  const leak = (over: Over = {}) => probe({ responseBody: note(CANARY), ...over })
  const canaries = [{ value: CANARY, persona: 'owner-a', mintExchangeId: 'seed' }]
  test('TP twin: the planted mint alone confirms', () => {
    assert.equal(judge([plant(), control(), leak()], { canaries }), 'confirmed')
  })
  test('FP: a mint no host ledger attests, or a body without it', () => {
    assert.equal(judge([plant(), control(), leak()]), UNPROVEN)
    assert.equal(judge([plant(), control(), probe()], { canaries }), UNPROVEN)
  })
  test('FP: an anonymous plant, one after the probe, or a mint the probe sent', () => {
    const anon = plant({ actorPersona: 'anonymous', attestedAuthHeaders: null, requestHeaders: {} })
    assert.equal(judge([anon, control(), leak()], { canaries }), UNPROVEN)
    assert.equal(judge([control(), leak(), plant()], { canaries }), UNPROVEN)
    const echo = leak({ requestHeaders: { ...FORWARDED, 'x-note': CANARY } })
    assert.equal(judge([plant(), control(), echo], { canaries }), UNPROVEN)
  })
})

describe('@kernel state_delta: the probe’s write shows in an authenticated read', () => {
  const VALUE = 'banner-52c9d0e1'
  const write = (over: Over): Over => ({
    ...{ method: 'POST', pathAndQuery: '/fixture-a/banner' },
    ...{ requestBody: JSON.stringify({ text: VALUE }), responseBody: '{"ok":true}' },
    ...over,
  })
  const denied = control(
    write({ requestHeaders: JSON_TYPE, status: 401, responseBody: '{"error":"no"}' }),
  )
  const crossing = probe(write({ requestHeaders: { ...JSON_TYPE, ...FORWARDED } }))
  const read = (id: string, text: string, over: Over = {}): Hop => ({
    ...{ exchangeId: id, pathAndQuery: '/fixture-a/banner', responseBody: `{"text":"${text}"}` },
    ...as('owner-a'),
    ...over,
  })
  test('TP twin: absent before and present after confirms past a bare acknowledgement', () => {
    const [before, after] = [read('r1', 'welcome'), read('r2', VALUE)]
    assert.equal(judge([before, denied, crossing, after]), 'confirmed')
    assert.equal(judge([denied, before, crossing, after]), 'confirmed')
    const wall = { status: 302, responseBody: '', responseHeaders: { location: '/login' } }
    assert.equal(judge([before, { ...denied, ...wall }, crossing, after]), 'confirmed')
  })
  test('FP: no readback, a value already there, or one that never landed', () => {
    assert.equal(judge([denied, crossing]), UNPROVEN)
    assert.equal(judge([denied, crossing, read('r2', VALUE)]), UNPROVEN)
    assert.equal(judge([read('r1', VALUE), denied, crossing, read('r2', VALUE)]), UNPROVEN)
    assert.equal(judge([read('r1', 'welcome'), denied, crossing, read('r2', 'welcome')]), UNPROVEN)
  })
  test('a bare acknowledgement leaves the premise of a write open, and only of a write', () => {
    const json = { requestHeaders: { ...JSON_TYPE, ...FORWARDED } }
    const text = { responseHeaders: { 'content-type': 'text/plain' }, responseBody: 'saved' }
    for (const ack of [{ status: 204, responseBody: '' }, { responseBody: '{"ok":true}' }, text])
      assert.equal(judge([denied, probe(write({ ...json, ...ack }))]), UNPROVEN)
    for (const responseBody of ['', '{"ok":true}'])
      assert.equal(judge([control(), probe({ responseBody })]), 'auth_bypass_body_trivial')
  })
  test('a write answered by the denial, a page or a cut body stays a hard drop', () => {
    const answered = (over: Over): string =>
      judge([denied, probe(write({ requestHeaders: { ...JSON_TYPE, ...FORWARDED }, ...over }))])
    const same = '{"notice":"nothing to see here"}'
    const wall = { ...denied, responseBody: same }
    const echo = probe(
      write({ requestHeaders: { ...JSON_TYPE, ...FORWARDED }, responseBody: same }),
    )
    assert.equal(judge([wall, echo]), 'auth_bypass_body_matches_denial')
    const html = { responseHeaders: { 'content-type': 'text/html' } }
    assert.equal(
      answered({ ...html, responseBody: '<!doctype html><html><body>app</body></html>' }),
      'auth_bypass_html_document',
    )
    const cut = { responseHeaders: { ...JSON_TYPE, 'x-kovo-truncated': '1' } }
    assert.equal(answered(cut), 'auth_bypass_body_unread')
    assert.equal(answered({ responseBody: null }), 'auth_bypass_body_unread')
  })
  test('FP: the two reads are not one persona’s same read', () => {
    const before = read('r1', 'welcome')
    const other = read('r2', VALUE, as('member-b'))
    const paged = read('r2', VALUE, { pathAndQuery: '/fixture-a/banner?page=2' })
    const { requestHeaders } = as('owner-a')
    const elsewhere = read('r2', VALUE, {
      requestHeaders: { ...requestHeaders, 'x-org-id': 'org-2' },
    })
    for (const after of [other, paged, elsewhere])
      assert.equal(judge([before, denied, crossing, after]), UNPROVEN)
  })
  test('FP: another accepted write between the reads explains the change', () => {
    const owner: Hop = { exchangeId: 'own', ...write(as('owner-a')) }
    const [before, after] = [read('r1', 'welcome'), read('r2', VALUE)]
    assert.notEqual(judge([before, denied, crossing, owner, after]), 'confirmed')
  })
})

describe('@kernel one access policy: no accepted write between the denied control and the probe', () => {
  const POLICY = 'auth_bypass_control_illegitimate'
  const grant = (over: Over = {}): Hop => ({
    ...{ exchangeId: 'grant', method: 'PUT', pathAndQuery: '/fixture-a/settings' },
    ...{ requestBody: '{"open_to":"everyone"}', responseBody: '{"ok":true}' },
    ...as('owner-a'),
    ...over,
  })
  test('FP: a grant between the arms explains the crossing, in either arm order and by any answer', () => {
    assert.equal(judge([seed(), ownerRead(), control(), grant(), probe()]), POLICY)
    assert.equal(judge([seed(), ownerRead(), probe(), grant(), control()]), POLICY)
    const saved = { status: 303, responseBody: '', responseHeaders: { location: '/settings' } }
    for (const over of [saved, { status: 204, responseBody: '' }, { status: 502 }])
      assert.equal(judge([seed(), ownerRead(), control(), grant(over), probe()]), POLICY)
  })
  test('FP: an error inside a 2xx envelope never clears a write that may have landed beside it', () => {
    const forbidden = { message: 'Forbidden', path: ['audit'], extensions: { code: 'FORBIDDEN' } }
    const mutation = grant({
      ...{ method: 'POST', pathAndQuery: '/graphql' },
      requestBody: '{"query":"mutation { openNotes { ok } audit { id } }"}',
      responseBody: JSON.stringify({ data: { openNotes: { ok: true } }, errors: [forbidden] }),
    })
    const batch = grant({
      ...{ method: 'POST', pathAndQuery: '/rpc' },
      requestBody:
        '[{"jsonrpc":"2.0","id":1,"method":"open"},{"jsonrpc":"2.0","id":2,"method":"audit"}]',
      responseBody:
        '[{"jsonrpc":"2.0","id":1,"result":true},{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"no"}}]',
    })
    const record = grant({ responseBody: '{"ok":true,"errors":[{"code":"FORBIDDEN"}]}' })
    for (const write of [mutation, batch, record])
      assert.equal(judge([seed(), ownerRead(), control(), write, probe()]), POLICY)
  })
  test('FP: a grant still in flight when the probe is sent is not ordered before or after it', () => {
    const hops = [seed(), ownerRead(), control(), grant({ sentOrder: 7, doneOrder: 10 })]
    assert.equal(judge([...hops, probe({ sentOrder: 9, doneOrder: 12 })]), POLICY)
  })
  test('TP twin: a grant outside the arms, a refused one, a read, or a control sent again after it', () => {
    const [own, read] = [seed(), ownerRead()]
    assert.equal(judge([own, read, grant(), control(), probe()]), 'confirmed')
    assert.equal(judge([own, read, control(), probe(), grant()]), 'confirmed')
    const refused = grant({ status: 403, responseBody: '{"error":"forbidden"}' })
    assert.equal(judge([own, read, control(), refused, probe()]), 'confirmed')
    assert.equal(judge([own, control(), read, probe()]), 'confirmed')
    const again = control({ exchangeId: 'ctl2' })
    const controls = ['ctl', 'ctl2']
    assert.equal(judge([own, read, control(), grant(), again, probe()], { controls }), 'confirmed')
  })
})

// ---- Live rounds. ----

const OWNER = { tenant: 'tenant-a', headers: { authorization: 'Bearer owner-a' } }
type Notes = Map<string, string>
/** Whom the note page serves: any forwarded identity (vulnerable), or a page without the note (clean twin). */
type Gate = 'trusts_forwarded_identity' | 'serves_generic_page' | 'refuses'

/** One proof round against a notes app behind `gate`, with the leads its stored capsules open. */
async function proveOn(
  t: TestContext,
  gate: Gate,
  script: string,
  withOwner = true,
  oracle: 'auth_bypass' | 'auth_state_machine' = 'auth_bypass',
) {
  const notes: Notes = new Map()
  let banner = 'welcome'
  let isOpen = false
  const target = await startJsonFixture(t, [], ({ method, url, headers, json }) => {
    const isOwner = headers.authorization === 'Bearer owner-a'
    const isForwarded = headers['x-forwarded-user'] === 'qa-reviewer' && gate !== 'refuses'
    if (isOwner && url.pathname === '/access') {
      isOpen = json.open === true
      return [200, { ok: true }]
    }
    if (!isOwner && !isForwarded && !isOpen) return [401, { error: 'authentication required' }]
    if (!isOwner && gate === 'serves_generic_page')
      return [200, { status: 'ok', build: 'web-4c81f0aa29d7', region: 'north' }]
    if (url.pathname === '/banner') {
      if (method === 'POST') banner = String(json.text)
      return [200, method === 'POST' ? { ok: true } : { text: banner }]
    }
    if (method === 'POST') {
      const id = String(notes.size + 1)
      notes.set(id, String(json.title))
      return [201, { id }]
    }
    const title = notes.get(url.pathname.split('/').at(-1) ?? '') ?? 'Quarterly plan of the team'
    return [200, { id: 1, title, build: 'web-4c81f0aa29d7' }]
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: withOwner ? { owner: OWNER } : {} },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const mode = oracle === 'auth_bypass' ? { mode: 'client_supplied_identity' } : {}
  const outcome = await rt.kernel.runProofScript({ oracle, ...mode, script })
  const reader = host.storage.createKisExchangeReader(rt.cell.run.id)
  const rows = host.storage.listKernelInputSnapshots(rt.cell.run.id).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok, 'the stored capsule reads back')
    return { id: row.id, snapshot: read.snapshot }
  })
  reader.dispose()
  const { leads, drops } = selectWireLeads({ rows, confirmed: [] })
  const byId = new Map(rows.map(r => [r.id, r.snapshot]))
  const reviews = selectUnifiedReviewCandidates(
    {
      leads: leads.map(l => storedLeadOf('run', l)),
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, byId.get(lead.kisSnapshotId!)!)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  return { outcome, leads, reviews, drops: Object.fromEntries(drops) }
}
const CROSS = `
  await kovo.control(() => anon.fetch('/notes/' + id))
  await kovo.probe(() => anon.fetch('/notes/' + id, { headers: { 'x-forwarded-user': 'qa-reviewer' } }))`
const seeded = (title: string, reads = '') => `
  const { owner, anon } = kovo.users
  const { id } = await kovo.setup(async () =>
    (await owner.fetch('/notes', { method: 'POST', json: { title: ${title} } })).json())
  ${reads}
  ${CROSS}`

describe('live rounds: Tier 1 on the wire fact, Tier 2 without it', () => {
  test('TP: a planted host canary served past the gate confirms; the generic page does not', async t => {
    const script = seeded(`kovo.mint('victimCanary')`)
    const { outcome } = await proveOn(t, 'trusts_forwarded_identity', script)
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
    const twin = await proveOn(t, 'serves_generic_page', script)
    assert.equal(twin.outcome.reasonCode, UNPROVEN, JSON.stringify(twin.outcome))
  })
  test('TP: an owner-seeded value the owner read back confirms; the generic page does not', async t => {
    const script = seeded(`'${SEED}'`, `await owner.fetch('/notes/' + id)`)
    const { outcome } = await proveOn(t, 'trusts_forwarded_identity', script)
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
    const twin = await proveOn(t, 'serves_generic_page', script)
    assert.equal(twin.outcome.reasonCode, UNPROVEN, JSON.stringify(twin.outcome))
  })
  test('TP: a write past the gate confirms on the owner’s readback; the refusing twin does not', async t => {
    const script = `
      const { owner, anon } = kovo.users
      const json = { text: 'banner-' + kovo.mint('mutationCanary') }
      await owner.fetch('/banner')
      await kovo.control(() => anon.fetch('/banner', { method: 'POST', json }))
      await kovo.probe(() => anon.fetch('/banner',
        { method: 'POST', json, headers: { 'x-forwarded-user': 'qa-reviewer' } }))
      await owner.fetch('/banner')`
    const { outcome } = await proveOn(t, 'trusts_forwarded_identity', script)
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
    const twin = await proveOn(t, 'refuses', script)
    assert.equal(twin.outcome.confirmed, false)
    assert.equal(twin.leads.length, 0)
  })
  test('FP: a write the owner opened to everyone after the denied control is no bypass', async t => {
    const round = (steps: readonly string[]) => `
      const { owner, anon } = kovo.users
      const json = { text: 'banner-' + kovo.mint('mutationCanary') }
      await owner.fetch('/access', { method: 'PUT', json: { open: false } })
      await owner.fetch('/banner')
      ${steps.join('\n')}
      await kovo.probe(() => anon.fetch('/banner',
        { method: 'POST', json, headers: { 'x-forwarded-user': 'qa-reviewer' } }))
      await owner.fetch('/banner')`
    const denied = `await kovo.control(() => anon.fetch('/banner', { method: 'POST', json }))`
    const open = `await owner.fetch('/access', { method: 'PUT', json: { open: true } })`
    const { outcome } = await proveOn(t, 'refuses', round([denied, open]))
    assert.equal(outcome.reasonCode, 'auth_bypass_control_illegitimate', JSON.stringify(outcome))
    const tp = await proveOn(t, 'trusts_forwarded_identity', round([denied]))
    assert.equal(tp.outcome.confirmed, true, JSON.stringify(tp.outcome))
  })
  test('a zero-account bypass is no Tier 1 finding but one reviewed Tier 2 lead; the refusing twin opens none', async t => {
    const script = `const { anon } = kovo.users; const id = 1; ${CROSS}`
    const { outcome, leads, reviews, drops } = await proveOn(
      t,
      'trusts_forwarded_identity',
      script,
      false,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, UNPROVEN, JSON.stringify(outcome))
    assert.equal(classifyKernelRejectCode(UNPROVEN), 'premise_gap')
    assert.deepEqual(
      leads.map(l => [l.oracle, l.admitClass, l.reasonCode]),
      [['auth_bypass', 'premise_gap', UNPROVEN]],
      JSON.stringify(drops),
    )
    assert.deepEqual(
      reviews.map(r => (r.kind === 'excluded' ? r.reason : r.kind)),
      ['review'],
    )
    const twin = await proveOn(t, 'refuses', script, false)
    assert.equal(twin.outcome.confirmed, false)
    assert.equal(twin.leads.length, 0)
  })
  // Both routes of the claim: its own causal settlement, and the receipt rule a single-hop state-machine round takes.
  for (const oracle of ['auth_bypass', 'auth_state_machine'] as const)
    test(`a write past the gate answered {"ok":true} is one Tier 2 lead through ${oracle}; the refusing twin none`, async t => {
      const script = `
        const { anon } = kovo.users
        const json = { text: 'spring notice' }
        await kovo.control(() => anon.fetch('/banner', { method: 'POST', json }))
        await kovo.probe(() => anon.fetch('/banner',
          { method: 'POST', json, headers: { 'x-forwarded-user': 'qa-reviewer' } }))`
      const { outcome, leads, drops } = await proveOn(
        t,
        'trusts_forwarded_identity',
        script,
        false,
        oracle,
      )
      assert.equal(outcome.confirmed, false)
      assert.equal(outcome.reasonCode, UNPROVEN, JSON.stringify(outcome))
      assert.deepEqual(
        leads.map(l => [l.oracle, l.admitClass, l.reasonCode]),
        [['auth_bypass', 'premise_gap', UNPROVEN]],
        JSON.stringify(drops),
      )
      const twin = await proveOn(t, 'refuses', script, false, oracle)
      assert.equal(twin.outcome.confirmed, false)
      assert.equal(twin.leads.length, 0)
    })
})
