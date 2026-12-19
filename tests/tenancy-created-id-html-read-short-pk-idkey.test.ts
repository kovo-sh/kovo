/**
 * @kernel `foreignSightingOnSurface` (compound `tenant_ref` + parent-container swap, `plantedRowPk` read) keeps the id-key
 * planes of a short planted pk on every named non-owner page, not only on template mates.
 *
 * FP pins (strict 0 FP): a prober page served before the compound-swap probe that names the short pk `1` under an id key
 * (a JSON listing `"id": 1`, an id-named header, a `data-id="1"` / `project_id=1` markup or query pair) is a foreign
 * sighting, so the binding stays unbound, exactly as the same transcript with a long pk is vetoed.
 * Clean twin: unrelated `="1"` value / `tabindex` chrome on a non-mate page still confirms.
 * The prober's boundary 404 is pk-free: a refusal whose page names the pk is a control, never veto-exempt (R3-05).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4472'
const MARKER = 'kovo_tc_6e2a9c4f1b7d3e5a8c0f2b4d6e8a1c3f'
const UNBOUND = 'victim_object_binding_missing'
const OWNER = { persona: 'owner_a', tenant: 'cpsa' }
const PROBER = { persona: 'member_b', tenant: 'cpsb' }
const page = (t: string): string =>
  `<!doctype html><html><body><nav><a tabindex="1" href="/help">Help</a></nav><main>${t}</main></body></html>`

interface Spec {
  readonly id: string
  readonly seq: number
  readonly who: typeof OWNER | null
  readonly path: string
  readonly status?: number
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
}
const ex = (s: Spec): TenancyCanaryExchange => ({
  exchangeId: s.id,
  seq: s.seq,
  origin: ORIGIN,
  method: 'GET',
  path: s.path,
  requestHeaders: s.who ? { cookie: `sessionid=${s.who.persona}` } : {},
  status: s.status ?? 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
  responseBody: s.body ?? '',
  actorPersona: s.who?.persona ?? null,
  actorTenant: s.who?.tenant ?? null,
  actorRole: s.who ? 'member' : null,
  credentialFingerprint: s.who ? `fp-${s.who.persona}` : null,
})

function compoundRead(pk: string, extra: readonly Spec[]): string {
  const own = `/cpsa/projects/77/notes/${pk}/view`
  const prb = `/cpsb/projects/55/notes/${pk}/view`
  const setup = ex({ id: 'owner_read', seq: 1, who: OWNER, path: own, body: page(MARKER) })
  const probe = ex({ id: 'prb', seq: 20, who: PROBER, path: prb, body: page(MARKER) })
  const anon = ex({ id: 'anon', seq: 21, who: null, path: prb, status: 401, body: 'login' })
  // a pk-free 404 (no `tabindex="1"` chrome): a prober refusal naming the pk is never veto-exempt (R3-05)
  const deny = {
    id: 'denied',
    seq: 10,
    who: PROBER,
    path: own,
    status: 404,
    body: '<main><p>Not found</p></main>',
  }
  const mint: HostCanaryMintRecord = {
    canary: MARKER,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed',
    mintedInExchangeId: setup.exchangeId,
    plantedRow: { table: 'notes', pk },
  }
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: MARKER,
    hostMintLedger: [mint],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...[deny, ...extra].map(ex), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

/** The prober's own canary-free project listing (no template mate, no `/notes/<pk>` URL), served before the probe. */
const listing = (pk: string, over: Partial<Spec> = {}): Spec => ({
  id: 'listing',
  seq: 5,
  who: PROBER,
  path: '/cpsb/api/projects',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ projects: [{ id: Number(pk), name: 'Roadmap' }], count: 3 }),
  ...over,
})

describe('foreignSightingOnSurface: short pk id-key sighting on a non-mate page vetoes (0 FP)', () => {
  it('clean twin: no sighting, or unrelated `="1"` chrome on a non-mate page, confirms', () => {
    assert.equal(compoundRead('1', []), 'confirmed')
    const chrome = { ...listing('1'), headers: {}, body: page('<input name="q" value="1">') }
    assert.equal(compoundRead('1', [chrome]), 'confirmed')
  })
  it('a JSON listing naming the short pk under an id key vetoes, as it does for a long pk', () => {
    assert.equal(compoundRead('1', [listing('1')]), UNBOUND)
    assert.equal(compoundRead('5203', [listing('5203')]), UNBOUND)
  })
  it('an id-named header, a data-id attribute or an id-keyed query pair vetoes', () => {
    const header = listing('1', { headers: { 'x-project-id': '1' }, body: page('Projects') })
    assert.equal(compoundRead('1', [header]), UNBOUND)
    const markup = listing('1', { headers: {}, body: page('<li data-id="1">Roadmap</li>') })
    assert.equal(compoundRead('1', [markup]), UNBOUND)
    const query = listing('1', { path: '/cpsb/search?project_id=1', headers: {}, body: page('') })
    assert.equal(compoundRead('1', [query]), UNBOUND)
  })
  it('the same listing served after the probe is no prior sighting', () => {
    assert.equal(compoundRead('1', [listing('1', { seq: 30 })]), 'confirmed')
  })
})
