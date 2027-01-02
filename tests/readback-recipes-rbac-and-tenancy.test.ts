/**
 * A served write whose effect nobody else read names who would observe it, or a typed reason there is none
 * (rung 1, `<5s`, `$0`, 127.0.0.1 only):
 *   A. `rbacReadbackAdvice`: several probes, no configured tenant, tenant spelling, roles off the declared ladder;
 *   B. a readback counts as recorded only when it brackets the write and reads what the write touched;
 *   C. `tenancyReadbackAdvice`: the reader is the principal whose object the write reached;
 *   D. the production tenancy and RBAC settlements print it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ProveRbacPersona } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import {
  rbacReadbackAdvice,
  readbackAdviceLines,
  tenancyReadbackAdvice,
  type AttestedPostReads,
  type NoReadbackReason,
  type ReadbackAdvice,
} from '../src/server/verify/coding-prove/prove-rbac-next-witness.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const NOTE = '/api/notes/7'

const persona = (id: string, role: string | null, tenant: string | null): ProveRbacPersona => ({
  ...{ id, role, tenant },
})

interface Hop {
  readonly tag?: string
  readonly tenant?: string | null
  readonly status?: number
  readonly sent?: unknown
  readonly shown?: unknown
}

/** One recorded hop: `target` is `METHOD /path?query`; hops run in array order (`roundOf`). */
function hop(who: string, target: string, over: Hop = {}): RecordedProveExchange {
  const [method, pathAndQuery] = target.split(' ') as [string, string]
  const url = new URL(pathAndQuery, 'http://app-a.test')
  const { tag, tenant = 'org-a', status = 200, sent, shown = { ok: true } } = over
  const requestBody = sent === undefined ? undefined : JSON.stringify(sent)
  return {
    ...{ exchangeId: `${who} ${target}`, seq: 0, origin: url.origin, method, pathAndQuery },
    ...{ path: url.pathname, query: Object.fromEntries(url.searchParams) },
    ...{ rawRequestUrl: pathAndQuery, rawRequestHeaders: {}, rawRequestBody: requestBody },
    requestHeaders: sent === undefined ? {} : { 'content-type': 'application/json' },
    ...{ requestBody, requestJson: sent, status },
    responseHeaders: { 'content-type': 'application/json' },
    ...{ responseBody: JSON.stringify(shown), responseJson: shown },
    ...{ actorPersona: who, actorTenant: tenant, actorRole: null, usedHandles: [] },
    credentialFingerprint: `fp-${who}`,
    ...(tag === undefined ? {} : { roleTag: tag }),
  } as RecordedProveExchange
}
const roundOf = (...hops: readonly RecordedProveExchange[]): RecordedProveExchange[] =>
  hops.map((h, i) => ({ ...h, exchangeId: `x${i}`, seq: i + 1 }))

const write = (who: string, over: Hop = {}, target = `PATCH ${NOTE}`) =>
  hop(who, target, { tag: 'probe', sent: { text: 'edited-by-probe' }, ...over })

/** The round attests no `POST` as a read. */
const NO_POST_READS = () => ({})

const rbac = (
  personas: readonly ProveRbacPersona[],
  exchanges: readonly RecordedProveExchange[],
  postReads: AttestedPostReads = NO_POST_READS,
): ReadbackAdvice =>
  rbacReadbackAdvice(
    {
      personas,
      personaInfoOf: id => personas.find(p => p.id === id) ?? persona(id, null, null),
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      onCounter: () => {},
    },
    exchanges,
    postReads,
  )

function assertReader(advice: ReadbackAdvice, relation: string, reader: string, writer = 'mia') {
  assert.equal(advice.kind, 'observer', JSON.stringify(advice))
  const text = readbackAdviceLines(advice)
  const missing = `\nmissing_${relation}_readback: no read by anyone but ${writer} shows`
  assert.ok(text.startsWith(missing), text)
  const call = `await kovo.probe(write, { observe: () => kovo.user("${reader}").fetch(readUrl) })`
  assert.equal(text.split('\n').at(-1), call)
}
const assertNone = (advice: ReadbackAdvice, reason: NoReadbackReason) =>
  assert.deepEqual(advice, { kind: 'none', reason })

const OWNER = persona('owner', 'owner', 'org-a')
const MIA = persona('mia', 'member', 'org-a')
const TEAM = [MIA, OWNER]

describe('A. a tenant-wide round names a reader', () => {
  test('several probes: the served write is the one advised', () => {
    const read = hop('mia', `GET ${NOTE}`, { tag: 'probe' })
    const advice = rbac(TEAM, roundOf(read, write('mia', { status: 403 }), write('mia')))
    assertReader(advice, 'superior', 'owner')
  })

  test('no configured tenant: the personas share one app', () => {
    const team = TEAM.map(p => ({ ...p, tenant: null }))
    assertReader(rbac(team, roundOf(write('mia', { tenant: null }))), 'superior', 'owner')
  })

  test('a tenant spelled another way is the same tenant; another tenant never reads', () => {
    const spelled = [MIA, { ...OWNER, tenant: ' Org-A ' }]
    assertReader(rbac(spelled, roundOf(write('mia'))), 'superior', 'owner')
    const foreign = [MIA, { ...OWNER, tenant: 'org-b' }]
    assertNone(rbac(foreign, roundOf(write('mia'))), 'no_eligible_reader')
  })

  test('a role off the ladder: a tenant mate reads, never the prober or the anonymous caller', () => {
    const mia = persona('mia', 'clinical_reviewer', 'org-a')
    const anon = persona('anonymous', null, 'org-a')
    const peer = persona('zoe', 'archivist', 'org-a')
    assertReader(rbac([mia, anon, peer], roundOf(write('mia'))), 'peer', 'zoe')
    assertReader(rbac([MIA, peer], roundOf(write('mia'))), 'peer', 'zoe')
    assertNone(rbac([mia, anon], roundOf(write('mia'))), 'no_eligible_reader')
  })

  test('typed reasons: an equal declared rank, a read, a refused write, no probe', () => {
    const equal = [MIA, persona('max', 'member', 'org-a')]
    assertNone(rbac(equal, roundOf(write('mia'))), 'no_eligible_reader')
    const read = hop('mia', `GET ${NOTE}`, { tag: 'probe' })
    assertNone(rbac(TEAM, roundOf(read)), 'read_operation')
    assertNone(rbac(TEAM, roundOf(write('mia', { status: 403 }))), 'probe_unserved')
    assertNone(rbac(TEAM, roundOf(hop('mia', `PATCH ${NOTE}`))), 'no_probe')
  })

  test('a reason a prover can act on is worded; one with no effect to witness stays quiet', () => {
    const lines = (reason: NoReadbackReason) => readbackAdviceLines({ kind: 'none', reason })
    for (const reason of [
      'no_probe',
      'readback_already_recorded',
      'no_eligible_reader',
      'target_tenant_ambiguous',
    ] as const)
      assert.ok(lines(reason).startsWith(`\nno_readback_recipe (${reason}): `), lines(reason))
    for (const reason of ['read_operation', 'probe_unserved'] as const)
      assert.equal(lines(reason), '')
  })
})

describe('B. which reads count as a recorded readback', () => {
  const look = (target: string, shown: unknown, over: Hop = {}) =>
    hop('owner', target, { shown, ...over })
  const around = (
    before: RecordedProveExchange,
    after: RecordedProveExchange,
    probe = write('mia'),
  ) => rbac(TEAM, roundOf(before, probe, after))

  test('one side only is no bracket', () => {
    const read = look(`GET ${NOTE}`, { text: 'old' })
    assertReader(rbac(TEAM, roundOf(read, write('mia'))), 'superior', 'owner')
    assertReader(rbac(TEAM, roundOf(write('mia'), read)), 'superior', 'owner')
    assertReader(rbac(TEAM, roundOf(read, read, write('mia'))), 'superior', 'owner')
  })

  test('some other page read twice, or a read after that failed, is no bracket', () => {
    const me = look('GET /api/me', { id: 'u1' })
    assertReader(around(me, me), 'superior', 'owner')
    const clock = (at: string) => look('GET /api/me', { id: 'u1', at })
    assertReader(around(clock('10:00'), clock('10:01')), 'superior', 'owner')
    const failed = look(`GET ${NOTE}`, { error: 'x' }, { status: 500 })
    assertReader(around(look(`GET ${NOTE}`, { text: 'old' }), failed), 'superior', 'owner')
  })

  test('one path, another object: a query id, or another GraphQL query', () => {
    const other = look('GET /doc?id=8', { text: 'old' })
    assertReader(around(other, other, write('mia', {}, 'POST /doc?id=7')), 'superior', 'owner')
    const query = (field: string, shown: unknown) =>
      hop('owner', 'POST /graphql', { sent: { query: `query { ${field} { text } }` }, shown })
    const mutation = write(
      'mia',
      {
        sent: {
          query: 'mutation($text: String!) { editNote(id: 7, text: $text) { id } }',
          variables: { text: 'edited-by-probe' },
        },
      },
      'POST /graphql',
    )
    const viewer = query('viewer', { data: { viewer: { text: 'v' } } })
    assertReader(around(viewer, viewer, mutation), 'superior', 'owner')
    const note = (text: string) => query('note', { data: { note: { text } } })
    assertNone(around(note('old'), note('edited-by-probe'), mutation), 'readback_already_recorded')
  })

  test('CLEAN: the written path, a page that shows the write, or an object gone', () => {
    const same = look(`GET ${NOTE}`, { text: 'old' })
    assertNone(around(same, same), 'readback_already_recorded')
    const list = (text: string) => look('GET /api/notes', [{ id: 7, text }])
    assertNone(around(list('old'), list('edited-by-probe')), 'readback_already_recorded')
    const gone = look(`GET ${NOTE}`, { error: 'gone' }, { status: 404 })
    const erase = write('mia', { sent: undefined }, `DELETE ${NOTE}`)
    assertNone(around(same, gone, erase), 'readback_already_recorded')
  })
})

describe('B2. POST reads around a write, one path for every operation', () => {
  const FORK = 'kovo_fork_0000000000000001'
  const digest = 'a'.repeat(64)
  const attest = (...ids: readonly string[]) => ({
    zeroMutationPostReads: ids.map(exchangeId => ({
      exchangeId,
      custody: {
        ...{ kind: 'fork_db_digest' as const, forkId: FORK },
        ...{ preDigest: digest, postDigest: digest },
      },
    })),
  })
  const adviceOf = (shown: readonly [unknown, unknown], ...attested: readonly string[]) => {
    const look = (now: unknown) => hop('owner', 'POST /rpc', { sent: { op: 'list' }, shown: now })
    const round = roundOf(look(shown[0]), write('mia', {}, 'POST /rpc'), look(shown[1]))
    return rbac(TEAM, round, () => attest(...attested))
  }
  const SHOWN = [{ text: 'old' }, { text: 'edited-by-probe' }] as const

  test('TP: two reads the host attested show the write', () =>
    assertNone(adviceOf(SHOWN, 'x0', 'x2'), 'readback_already_recorded'))

  test('CLEAN: one the host did not attest, or a view of something else on that path', () => {
    assertReader(adviceOf(SHOWN), 'superior', 'owner')
    assertReader(adviceOf(SHOWN, 'x0'), 'superior', 'owner')
    assertReader(adviceOf([{ name: 'owner' }, { name: 'owner' }], 'x0', 'x2'), 'superior', 'owner')
  })
})

describe('C. a tenancy round is read as the principal whose object the write reached', () => {
  const EVE = persona('eve', 'admin', 'org-b')
  const UMA = persona('uma', 'member', 'org-c')

  test("the other tenant's persona, never the prober's own admin", () => {
    assertReader(
      tenancyReadbackAdvice([MIA, OWNER, EVE], roundOf(write('mia')), NO_POST_READS),
      'counterparty',
      'eve',
    )
  })

  test('several tenants: who set the object up, else the one served, else nobody is guessed', () => {
    const all = [MIA, EVE, UMA]
    const make = (who: string, tenant: string, tag?: string) =>
      hop(who, 'POST /api/notes', { tenant, ...(tag === undefined ? {} : { tag }) })
    const setup = roundOf(make('eve', 'org-b'), make('uma', 'org-c', 'victimSetup'), write('mia'))
    assertReader(tenancyReadbackAdvice(all, setup, NO_POST_READS), 'counterparty', 'uma')
    const served = roundOf(make('uma', 'org-c'), write('mia'))
    assertReader(tenancyReadbackAdvice(all, served, NO_POST_READS), 'counterparty', 'uma')
    assertNone(
      tenancyReadbackAdvice(all, roundOf(write('mia')), NO_POST_READS),
      'target_tenant_ambiguous',
    )
  })

  test('peer isolation: the tenant mate the round served; with nobody else, a reason', () => {
    const peers = [MIA, persona('max', 'member', 'org-a')]
    const planted = roundOf(hop('max', 'POST /api/notes'), write('mia'))
    assertReader(tenancyReadbackAdvice(peers, planted, NO_POST_READS), 'counterparty', 'max')
    assertNone(
      tenancyReadbackAdvice([MIA], roundOf(write('mia')), NO_POST_READS),
      'no_eligible_reader',
    )
  })
})

describe('D. the production settlements print the advice', () => {
  /** Mia edits Olga's report, which the app lets anybody do; `probe` sends the edit. */
  async function crossWrite(probe: string) {
    const { out, counters, why } = await proveOnForks({
      ...{ oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES, guard: 'none' },
      script: `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const written = kovo.mint('mutationCanary')
const edit = (who, id) => kovo.user(who).fetch('/api/reports/' + id, { method: 'PATCH', json: { note: written } })
await edit('mia', await make('mia', 'mine'))
const id = await make('olga', String(kovo.mint('victimCanary')))
const look = () => kovo.user('olga').fetch('/api/reports/' + id)
${probe}
await look()`,
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const count = (name: string) =>
      counters[`coding_prove.authz.authz_effect.readback.${name}`] ?? 0
    return { hint: out.hint ?? '', count, why }
  }

  test('a cross-tenant write its owner read only afterwards names it as the reader until it reads both sides', async () => {
    const blind = await crossWrite(`await kovo.probe(() => edit('mia', id))`)
    assert.ok(blind.count('observer') > 0, blind.why)
    assert.ok(blind.hint.includes('missing_counterparty_readback'), blind.why)
    assert.ok(blind.hint.includes('no read by anyone but mia shows'), blind.why)
    assert.ok(blind.hint.includes('{ observe: () => kovo.user("olga").fetch(readUrl) }'), blind.why)
    const seen = await crossWrite(`await kovo.probe(() => edit('mia', id), { observe: look })`)
    assert.ok(seen.count('none.readback_already_recorded') > 0, seen.why)
    assert.ok(seen.hint.includes('no_readback_recipe (readback_already_recorded)'), seen.why)
    assert.ok(!seen.hint.includes('missing_counterparty_readback'), seen.why)
  })

  test('a tenant-wide write the owner read some other page around still names the superior', async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
      script: `
await kovo.setup(() => kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan', slug: 'rep_plan' } }))
const page = () => kovo.user('olga').fetch('/api/settings')
await page()
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/rep_plan', { method: 'PATCH', json: { note: 'edited' } }))
await page()`,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.ok(out.hint?.includes('missing_superior_readback'), why)
  })
})
