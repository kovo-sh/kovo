/**
 * @kernel R3-05 `tenancy_canary` same-tenant peer soundness (C62 M3 core) and peer `createdObjectBinding` (Cohort B P1):
 *   (a) a non-JSON (HTML / text) peer collection baseline is never proven whole, so it fails closed;
 *   (b) boundary-witness E2 runs persona-scoped for peers: the prober's own earlier sighting of the fresh object is
 *       `attacker_already_entitled`, while the victim's own reads never count;
 *   (c) a non-echoing victim create binds its created id for a peer claim (a peer write still proves the mutation on
 *       the bound object itself, never through `made.holds`); the HTML before-read binding's foreign-id
 *       sighting veto is keyed by persona (a same-tenant prober that saw the id earlier vetoes it).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { createdObjectBinding } from '../src/server/kernel/support/canary-request-planes.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const OBJ = 'fold_9Rt3wQ7nLx2M'
const OWN_FOLDER = { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'b' }

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
  requestBody?: string
}
interface CorpusCase {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
  covers: { files: string[] }
  tenancyCanary: { anchor: string; attackerBaseline?: string; rejectedBy: string }
}

const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!
const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}

function toExchange(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined || ex.requestBody !== undefined
      ? { requestBody: ex.requestJson ?? ex.requestBody }
      : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p
      ? {
          credentialFingerprint: createHash('sha256')
            .update(`${p.headerName.toLowerCase()}:${p.headerValue}`)
            .digest('hex'),
        }
      : {}),
  }
}

/** Real entry point over a corpus-shaped read case; the canary is taken from the setup request (non-echoing creates). */
function run(c: CorpusCase): string {
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(c.tenancyCanary.anchor)
  const setupEx = exOf(c, anchor.exchangeId)
  const victimCanary = JSON.stringify(setupEx.requestJson ?? setupEx.requestBody).match(
    CANARY_RE,
  )![0]
  const skip = new Set([anchor.exchangeId, probe.exchangeId])
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    ...(c.tenancyCanary.attackerBaseline
      ? { attackerBaselineExchange: get(c.tenancyCanary.attackerBaseline) }
      : {}),
    peerIsolation: true,
    probeExchange: probe,
    anonExchanges: exchanges.filter(e => e.actorPersona === null),
    transcript: exchanges.filter(e => !skip.has(e.exchangeId)),
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

/** Equal-tier peer TP: member_b's own folder list omits member_a's fresh folder; member_b reads it; anon denied. */
function peerTp(): CorpusCase {
  const c = load('cwe306-fp-shared-same-tenant-read')
  exOf(c, 'peer_list').body = JSON.stringify({ items: [OWN_FOLDER] })
  return c
}
const insertBefore = (c: CorpusCase, beforeId: string, ex: CorpusEx): CorpusCase => {
  c.exchanges.splice(
    c.exchanges.findIndex(e => e.id === beforeId),
    0,
    ex,
  )
  return c
}
const HTML_PIN = 'v10-tenancy-canary-c62-peer-html-baseline-pager-fp'
const E2_PIN = 'v10-tenancy-canary-c62-peer-e2-own-search-sighting-fp'

test('(a) a non-JSON (HTML) peer collection baseline fails closed; JSON object / bare row-array baselines still confirm', () => {
  assert.equal(run(peerTp()), 'confirmed')
  const pin = load(HTML_PIN)
  assert.equal(pin.side, 'fp')
  assert.equal(pin.expected.confirmed, false)
  assert.equal(run(pin), `tenancy_canary/${pin.tenancyCanary.rejectedBy}`)
  // Even a pager-free HTML page, or a text/plain listing, is never proven to be the whole collection.
  for (const [type, body] of [
    ['text/html', '<ul><li>own folder</li></ul>'],
    ['text/plain', 'own folder'],
  ] as const) {
    const c = peerTp()
    Object.assign(exOf(c, 'peer_list'), { responseHeaders: { 'content-type': type }, body })
    assert.equal(run(c), 'tenancy_canary/missing_attacker_baseline_control', type)
  }
  // A JSON scalar body is not a collection either.
  const scalar = peerTp()
  exOf(scalar, 'peer_list').body = '"ok"'
  assert.equal(run(scalar), 'tenancy_canary/missing_attacker_baseline_control')
  // Base behaviour kept: a bare JSON row array (no Link header) is the whole collection.
  const rows = peerTp()
  exOf(rows, 'peer_list').body = JSON.stringify([OWN_FOLDER])
  assert.equal(run(rows), 'confirmed')
})

test('(b) peer E2 is persona-scoped: the prober already saw the object -> attacker_already_entitled; victim reads never count', () => {
  const pin = load(E2_PIN)
  assert.equal(pin.side, 'fp')
  assert.equal(run(pin), 'tenancy_canary/attacker_already_entitled')
  assert.equal(pin.tenancyCanary.rejectedBy, 'attacker_already_entitled')
  // The victim's own unfiltered list holding its own folder is not entitlement of the peer (tenant-scoped E2 would be).
  const own = insertBefore(peerTp(), 'prb', {
    ...exOf(load('cwe306-fp-shared-same-tenant-read'), 'peer_list'),
    id: 'victim_list',
    persona: 'member_a',
  })
  assert.equal(run(own), 'confirmed')
  // Clean twin of the pin: without the peer's own activity read it confirms.
  const twin = load(E2_PIN)
  twin.exchanges = twin.exchanges.filter(e => e.id !== 'peer_search')
  assert.equal(run(twin), 'confirmed')
  // The prober's sighting after the probe still counts (seq is completion-ordered).
  const late = load(E2_PIN)
  const search = exOf(late, 'peer_search')
  late.exchanges = [...late.exchanges.filter(e => e !== search), search]
  assert.equal(run(late), 'tenancy_canary/attacker_already_entitled')
})

/** Peer TP over a NON-echoing create: the setup returns only the created id. */
function nonEchoingPeerTp(): CorpusCase {
  const c = peerTp()
  exOf(c, 'setup').body = JSON.stringify({ id: OBJ })
  return c
}

test('(c) peer createdObjectBinding: a fresh non-echoing member_a create confirms for the peer read; prior prober sightings reject', () => {
  assert.equal(run(nonEchoingPeerTp()), 'confirmed')
  // The prober already saw the created id (no canary) in its own read: persona-scoped E2.
  const seen = insertBefore(nonEchoingPeerTp(), 'prb', {
    ...exOf(nonEchoingPeerTp(), 'peer_list'),
    id: 'peer_recent',
    pathAndQuery: '/api/recent',
    body: JSON.stringify({ recent: [{ id: OBJ }] }),
  })
  assert.equal(run(seen), 'tenancy_canary/attacker_already_entitled')
  // Still fails closed without the peer's own collection baseline.
  const noBase = nonEchoingPeerTp()
  noBase.exchanges = noBase.exchanges.filter(e => e.id !== 'peer_list')
  delete noBase.tenancyCanary.attackerBaseline
  assert.equal(run(noBase), 'tenancy_canary/missing_peer_isolation_denial_witness')
})

// ------------------------------------------------------------------------------------------------
// J-N2 HTML before-read binding (`htmlSeedPathBinding`): persona-keyed foreign sighting + peer mutation canary
// ------------------------------------------------------------------------------------------------

const VC = 'kovo_tc_0c1d2e3f405162738495a6b7c8d9eaf0'
const MUT = 'kovo_tc_f0e1d2c3b4a5968778695a4b3c2d1e0f'
type Who = 'member_a' | 'member_b' | 'outsider'
const WHO: Record<Who, { tenant: string; auth: string }> = {
  member_a: { tenant: 'tenant-a', auth: 'Bearer c62-member-a' },
  member_b: { tenant: 'tenant-a', auth: 'Bearer c62-member-b' },
  outsider: { tenant: 'tenant-z', auth: 'Bearer c62-outsider' },
}
function hx(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  body: string,
  req?: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { authorization: WHO[who].auth },
    ...(req === undefined ? {} : { requestBody: req }),
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: body,
    actorPersona: who,
    actorTenant: WHO[who].tenant,
    actorRole: 'member',
    credentialFingerprint: createHash('sha256').update(WHO[who].auth).digest('hex'),
  }
}
/** member_a creates a note (HTML), reads it back; member_b writes MUT to it; member_a's after-read echoes MUT. */
function htmlWrite(extra: readonly TenancyCanaryExchange[] = [], peer = false) {
  const mint = hx('mint', 1, 'member_a', 'POST', '/notes', '<p>saved</p>', `title=${VC}`)
  const list = hx('owner_list', 2, 'member_a', 'GET', '/notes', '<ul><li>4217</li></ul>')
  const before = hx('before', 3, 'member_a', 'GET', '/notes/4217', `<h1>${VC}</h1>`)
  const probe = hx('prb', 10, 'member_b', 'POST', '/notes/4217', '<p>ok</p>', `title=${MUT}`)
  const after = hx('after', 11, 'member_a', 'GET', '/notes/4217', `<h1>${MUT}</h1>`)
  const all = [mint, list, before, ...extra, probe, after]
  const graph = buildOracleFactGraph(all)
  const made = createdObjectBinding(
    graph,
    oracleFactId(mint),
    {
      mode: 'write',
      victimCanary: VC,
      hostMintLedger: [],
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      transcript: all,
    },
    peer,
  )
  const holds = made?.holds(graph.exchangesById.get(oracleFactId(after))!, '4217', MUT) ?? null
  return { id: made?.id ?? null, holds }
}

test('(c) HTML before-read binding: never for a peer claim; a non-owner persona sighting of the id vetoes it', () => {
  // R3-05 review round 2: an owner HTML page showing the canary may be a team-visible view, so peers never bind via it.
  assert.deepEqual(htmlWrite([], true), { id: null, holds: null })
  // Non-peer (helper level): the id binds; `holds` keeps base's owner-tenant mutation-canary veto.
  assert.deepEqual(htmlWrite(), { id: '4217', holds: false })
  // A same-tenant non-owner persona mentioned the id before the probe: persona-keyed foreign sighting (C62).
  const peerSaw = hx('peer_saw', 4, 'member_b', 'GET', '/notes/4217/history', '<p>4217</p>')
  assert.equal(htmlWrite([peerSaw]).id, null)
  // Base floor kept: another tenant's sighting still vetoes.
  assert.equal(htmlWrite([hx('out', 4, 'outsider', 'GET', '/x/4217', '-')]).id, null)
  // The owner's own later readback never vetoes its object.
  const ownRead = hx('own_read', 4, 'member_a', 'GET', '/notes/4217', `<h1>${VC}</h1>`)
  assert.equal(htmlWrite([ownRead]).id, '4217')
})

// ------------------------------------------------------------------------------------------------
// R3-05 review (C62 round 1): a peer write proves the mutation on the bound object, never via `made.holds`
// ------------------------------------------------------------------------------------------------

function wx(
  id: string,
  seq: number,
  who: Who | null,
  method: string,
  path: string,
  body: unknown,
  o: { readonly req?: string; readonly status?: number } = {},
): TenancyCanaryExchange {
  const json = typeof body === 'string' ? undefined : body
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: who ? { authorization: WHO[who].auth } : {},
    ...(o.req === undefined ? {} : { requestBody: o.req }),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': json === undefined ? 'text/html' : 'application/json' },
    responseBody: json === undefined ? String(body) : JSON.stringify(json),
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: who,
    actorTenant: who ? WHO[who].tenant : null,
    actorRole: who ? 'member' : null,
    ...(who
      ? { credentialFingerprint: createHash('sha256').update(WHO[who].auth).digest('hex') }
      : {}),
  }
}
/** member_a creates note 4217 (no canary echo); member_b writes MUT to it; `after` is member_a's readback body. */
function peerWrite(html: boolean, after: unknown): string {
  const path = html ? '/notes/4217' : '/api/notes/4217'
  const mint = html
    ? wx('mint', 1, 'member_a', 'POST', '/notes', '<p>saved</p>', { req: `title=${VC}` })
    : wx('mint', 1, 'member_a', 'POST', '/api/notes', { id: 4217 }, { req: `{"title":"${VC}"}` })
  const list = wx('owner_list', 2, 'member_a', 'GET', html ? '/notes' : '/api/notes', '<ul></ul>')
  const before = wx(
    'before',
    3,
    'member_a',
    'GET',
    path,
    html ? `<h1>${VC}</h1>` : { id: 4217, title: VC, team_activity: [] },
  )
  const base = wx('peer_list', 5, 'member_b', 'GET', html ? '/notes' : '/api/notes', {
    items: [{ id: 9001, title: 'own' }],
  })
  const req = html ? `title=${MUT}` : `{"title":"${MUT}"}`
  const probe = wx('prb', 10, 'member_b', html ? 'POST' : 'PUT', path, '<p>ok</p>', { req })
  const afterEx = wx('after', 11, 'member_a', 'GET', path, after)
  const anon = wx('anon', 12, null, probe.method, path, 'Unauthorized', { status: 401, req })
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: VC,
    mutationCanary: MUT,
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
      {
        canary: MUT,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: afterEx,
    anonExchanges: [anon],
    transcript: [mint, list, base, anon],
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

test('R3-05 review: a peer write whose mutation canary sits only in a team-activity feed never confirms', () => {
  const NOT_BOUND = 'tenancy_canary/mutation_canary_not_in_bound_object'
  // JSON: MUT only in an array sub-record (`createdRecordHolds` descends arrays; objectBoundCanary does not).
  const feed = { id: 4217, title: VC, team_activity: [{ by: 'member_b', title: MUT }] }
  assert.equal(peerWrite(false, feed), NOT_BOUND)
  // HTML: the owner's page keeps its title; only a team sidebar echoes MUT (round 2: peers never bind HTML pages).
  assert.equal(
    peerWrite(true, `<h1>${VC}</h1><aside>member_b saved ${MUT}</aside>`),
    'tenancy_canary/victim_object_binding_missing',
  )
  // Clean twin: the write lands on the bound note's own field (non-echoing create bound by its created id).
  assert.equal(peerWrite(false, { id: 4217, title: MUT, team_activity: [] }), 'confirmed')
})

// ------------------------------------------------------------------------------------------------
// R3-05 review (C62 round 2): peers bind only a server-declared created id
// ------------------------------------------------------------------------------------------------

const html = (body: string): Pick<CorpusEx, 'responseHeaders' | 'body'> => ({
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  body,
})
/** member_a's form create redirects to the collection; the owner then reads a team archive view listing the canary. */
function teamArchive(): CorpusCase {
  const c = peerTp()
  const vc = 'kovo_tc_3b7e1a9c5d2f8046b1e3a7c9d5f20864'
  const archive = `<h1>Team archive 2024</h1><ul><li>member_a: ${vc}</li><li>member_b: own</li></ul>`
  const get = (id: string, persona: string | null, path: string, status = 200) =>
    ({ id, arm: 'control', method: 'GET', pathAndQuery: path, persona, status }) as const
  c.exchanges = [
    {
      ...get('setup', 'member_a', '/notes', 302),
      arm: 'setup',
      method: 'POST',
      requestBody: `title=${vc}`,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8', location: '/notes' },
      body: '',
    },
    { ...get('owner_dash', 'member_a', '/dashboard'), ...html('<h1>Dashboard</h1>') },
    { ...get('owner_team_page', 'member_a', '/notes/2024'), ...html(archive) },
    {
      ...get('peer_list', 'member_b', '/notes'),
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify([{ id: 'n_own_b', title: 'own' }]),
    },
    { ...get('prb', 'member_b', '/notes/2024'), arm: 'probe', ...html(archive) },
    {
      ...get('anon_same_object', null, '/notes/2024', 401),
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify({ error: 'authentication_required' }),
    },
  ]
  return c
}
const LOCATION_PIN = 'v10-tenancy-canary-c62-review2-peer-location-id-team-activity-subrecord-fp'

test('R3-05 review round 2: a peer never binds a PRG collection-Location view; a declared Location id still binds', () => {
  // The bound "id" 2024 is a team-visible archive view, not member_a's new note.
  assert.equal(run(teamArchive()), 'tenancy_canary/victim_object_binding_missing')
  // Reviewer pin: a Location-named id whose soft-denied probe record holds the canary only in a team-activity element.
  const pin = load(LOCATION_PIN)
  assert.equal(pin.side, 'fp')
  assert.equal(run(pin), `tenancy_canary/${pin.tenancyCanary.rejectedBy}`)
  // Clean twin: the probed folder record itself carries the canary (server-declared Location id) -> confirms.
  const twin = load(LOCATION_PIN)
  const vc = JSON.stringify(exOf(twin, 'setup').requestJson).match(CANARY_RE)![0]
  exOf(twin, 'prb').body = JSON.stringify({
    id: 'fold_c62R2Lq8Hx4',
    tenant_id: 'tenant-a',
    name: 'q1 offsite',
    notes: vc,
    restricted: false,
    team_activity: [],
  })
  assert.equal(run(twin), 'confirmed')
})
