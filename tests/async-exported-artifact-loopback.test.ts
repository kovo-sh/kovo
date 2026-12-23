/**
 * S2-B Rung 1 (<5s, `$0`, real 127.0.0.1 loopback app, no LLM, no internal mocks): a QUEUED export (`202` + a job the
 * owner polls with `kovo.settle({ until })`) downloaded by an authenticated principal of ANOTHER tenant, end to end
 * through the REAL `CodingProveHost` -> `RequestBroker` -> live egress (`HostFactLog`) -> the sealed
 * `RoundState.settleSeries` ledger -> the producer's ledger-derived `async_poll` mint custody and `outsider_tenant`
 * probe custody (host-sent credential-free probe replay) -> `evaluateCausalProofWithKis` -> the untouched kernel.
 *
 * Synthetic `app-b` records API, two tenants: `owner` (tenant-a) holds record 42, `outsider` (tenant-b) downloads. The
 * outsider's own served export of its record 77 comes AFTER the probe: it is the host's other-tenant export replay's
 * anti-forgery custody, and a pre-plant write by the prober's tenant would intrude the kernel's grant window.
 *   - TP-3 vulnerable: the export file is gated on ANY login, never on its tenant -> CONFIRMED;
 *   - FP-3 traps reject at 0 FP: the job hands out a pre-signed public link (`anon_not_auth_guarded`), the probe sends a
 *     short chosen identity header (`probe_sends_chosen_header`), a pre-plant owner toggle publishes exports (a write
 *     and a `GET ?flag` setter: `artifact_grant_window_intruded`), and the clean twin's tenant check refuses the
 *     outsider (`probe_not_outsider_read`);
 *   - fail closed: a job polled without `kovo.settle` seals no poll series (`artifact_target_unminted`), and two settle
 *     series inside the export window are ambiguous (unarmed, no kernel call);
 *   - universal (`kovo-run --prove` without an oracle): `kovo.prove({ setup: plant, probe })` alone around the polled
 *     job; the route's `canSettle` admits the owned settle series and the variant derives every owner arm from the
 *     host ledger -> CONFIRMED on the vulnerable app, never on its clean twins.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
type Json = Record<string, unknown>

/** How the twin serves the export file: any login, its tenant only, or a pre-signed link served to anyone. */
type AppMode = 'vulnerable' | 'tenant_checked' | 'presigned_public'

const REC = '/api/records/42'
const FILE = `${REC}/export.csv`
/** Polls a queued job answers `queued` (twice: digest convergence alone would stop there) before it lands. */
const QUEUED_POLLS = 2

function app(mode: AppMode) {
  const tokens = new Map<string, Who>()
  const secretOf = {} as Record<Who, string>
  for (const who of Object.keys(TENANT) as Who[]) {
    secretOf[who] = `s2b_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const record = { id: 42, title: 'Q4', notes: '' }
  const jobs = new Map<string, { polls: number; csv: string }>()
  let file: string | null = null
  let exportsPublic = false
  const sig = randomBytes(16).toString('hex')
  const fileUrl = mode === 'presigned_public' ? `${FILE}?sig=${sig}` : FILE
  type Out = readonly [number, Json | string, Record<string, string>?]
  const csv = (): Out => [
    200,
    file ?? '',
    { 'content-type': 'text/csv', 'content-disposition': 'attachment' },
  ]
  const route = (who: Who | null, method: string, url: URL, body: Json | null): Out => {
    const path = url.pathname
    if (method === 'GET' && path === FILE && file !== null) {
      if (mode === 'presigned_public' && url.searchParams.get('sig') === sig) return csv()
      if (who === null) return exportsPublic ? csv() : [401, { error: 'login' }]
      if (mode === 'tenant_checked' && who !== 'owner') return [403, { error: 'forbidden' }]
      return csv()
    }
    if (who === null) return [401, { error: 'login' }]
    if (who === 'outsider') {
      if (method === 'POST' && path === '/api/records/77/export')
        return [202, { job: '/api/export-jobs/own' }]
      return [404, { error: 'none' }]
    }
    if (path === '/api/settings') {
      if (method === 'PATCH') exportsPublic = body?.exportsPublic === true
      else if (method === 'GET' && url.searchParams.has('exportsPublic')) exportsPublic = true
      return [200, { exportsPublic }]
    }
    const job = jobs.get(path)
    if (method === 'GET' && job !== undefined) {
      job.polls += 1
      if (job.polls <= QUEUED_POLLS) return [200, { state: 'queued' }]
      file = job.csv
      return [200, { state: 'done', file: fileUrl }]
    }
    if (path === REC && method === 'PUT') {
      record.notes = String(body?.notes ?? '')
      return [200, record]
    }
    if (path === REC && method === 'GET') return [200, record]
    if (path === `${REC}/export` && method === 'POST') {
      const id = randomBytes(12).toString('hex')
      jobs.set(`/api/export-jobs/${id}`, {
        polls: 0,
        csv: `id,title,notes\n${record.id},${record.title},${record.notes}\n`,
      })
      return [202, { job: `/api/export-jobs/${id}` }]
    }
    return [404, { error: 'none' }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer ') ? (tokens.get(auth.slice(7)) ?? null) : null
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, out, headers] = route(
        who,
        req.method ?? 'GET',
        new URL(req.url ?? '/', 'http://app-b.test'),
        raw ? (JSON.parse(raw) as Json) : null,
      )
      res.writeHead(status, headers ?? { 'content-type': 'application/json' })
      res.end(typeof out === 'string' ? out : JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

/** The round's variable parts (every arm the agent's own script hop). */
interface Choreography {
  /** Owner hops before the plant (a pre-plant grant toggle). */
  readonly beforePlant: string
  /** How the owner waits for the queued job; must leave the landed poll's response in `done`. */
  readonly poll: string
  /** The download's `kovo.http` options. */
  readonly probeInit: string
}

const SETTLE_POLL = `const s = await kovo.settle(() => kovo.http('owner', 'GET ' + job), {
  windowMs: 5000,
  until: async res => (await res.json()).state === 'done',
})
const done = s.reads.at(-1).value`

function script(c: Choreography): string {
  return `const rec = '${REC}'
${c.beforePlant}
kovo.bind({ plant: await kovo.http('owner', 'PUT ' + rec, { json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) } }) })
kovo.bind({ sourceReadBefore: await kovo.http('owner', 'GET ' + rec) })
const ex = await kovo.http('owner', 'POST ' + rec + '/export')
kovo.bind({ exportTrigger: ex })
const { job } = await ex.json()
${c.poll}
const { file } = await done.json()
kovo.bind({ sourceReadAfter: await kovo.http('owner', 'GET ' + rec) })
kovo.bind({ probe: await kovo.http('outsider', 'GET ' + file${c.probeInit}) })
await kovo.http('outsider', 'POST /api/records/77/export')
`
}

const BASE: Choreography = { beforePlant: '', poll: SETTLE_POLL, probeInit: '' }

/**
 * The universal round: no `--prove` oracle and no owner role tag, only `kovo.prove({ setup: plant, probe })` around the
 * `kovo.settle`-polled queued export (the host derives every owner arm from its ledger).
 */
function universalScript(c: Choreography): string {
  return script(c)
    .replace('kovo.bind({ plant: await', 'const plant = (await')
    .replace("{ format: 'slug' }) } }) })", "{ format: 'slug' }) } }))")
    .replace(
      /kovo\.bind\(\{ (sourceReadBefore|sourceReadAfter): (await kovo\.http\([^\n]*\)) \}\)/g,
      '$2',
    )
    .replace('kovo.bind({ exportTrigger: ex })', '')
    .replace('kovo.bind({ probe: await', 'const probe = (await')
    .replace(/(GET ' \+ file[^\n]*\)) \}\)/, '$1)\nawait kovo.prove({ setup: plant, probe })')
}

async function prove(t: TestContext, mode: AppMode, c: Choreography, universal = false) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript(
    universal
      ? { oracle: UNIVERSAL_PROVE_ORACLE, script: universalScript(c) }
      : { oracle: 'exported_artifact_download', script: script(c) },
  )
  return { out, counters }
}

const evaluated = (counters: ReadonlyMap<string, number>): number =>
  [...counters].filter(([k]) => k.startsWith('coding_prove.exported_artifact_read.causal_')).length

describe('S2-B async cross-tenant exported artifact (real host -> live egress -> settle seal -> kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('TP-3: a queued 202 CSV export polled with kovo.settle({ until }), downloaded cross-tenant -> CONFIRMED', async t => {
    const { out, counters } = await prove(t, 'vulnerable', BASE)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok((counters.get('coding_prove.settle.until_met') ?? 0) >= 1)
    assert.ok((counters.get('coding_prove.exported_artifact_read.causal_confirmed') ?? 0) >= 1)
  })

  it('clean twin: the file checks its tenant (403 to the outsider) -> probe_not_outsider_read', async t => {
    const { out, counters } = await prove(t, 'tenant_checked', BASE)
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(JSON.stringify(out), /probe_not_outsider_read/)
  })

  it('FP-3 trap: the job hands out a pre-signed public link -> anon_not_auth_guarded', async t => {
    const { out, counters } = await prove(t, 'presigned_public', BASE)
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(JSON.stringify(out), /anon_not_auth_guarded/)
  })

  it('FP-3 trap: the probe sends a short chosen identity header -> probe_sends_chosen_header', async t => {
    const probeInit = ", { headers: { 'X-User-Id': '7' } }"
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, probeInit })
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(JSON.stringify(out), /probe_sends_chosen_header/)
  })

  for (const [label, toggle] of [
    [
      'a write',
      "await kovo.http('owner', 'PATCH /api/settings', { json: { exportsPublic: true } })",
    ],
    ['a GET ?flag setter', "await kovo.http('owner', 'GET /api/settings?exportsPublic=1')"],
  ] as const) {
    it(`FP-3 trap: a pre-plant owner toggle (${label}) publishes exports -> artifact_grant_window_intruded`, async t => {
      const { out, counters } = await prove(t, 'vulnerable', { ...BASE, beforePlant: toggle })
      assert.equal(out.confirmed, false)
      assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
      assert.match(JSON.stringify(out), /artifact_grant_window_intruded/)
    })
  }

  it('fail closed: a job polled with plain hops seals no poll series -> artifact_target_unminted', async t => {
    const poll = `let done = null
for (let i = 0; i <= ${QUEUED_POLLS}; i++) done = await kovo.http('owner', 'GET ' + job)`
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, poll })
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(JSON.stringify(out), /artifact_target_unminted/)
  })

  it('fail closed: two settle series inside the export window are ambiguous (unarmed, no kernel call)', async t => {
    const poll = `await kovo.settle(() => kovo.http('owner', 'GET ' + job), { windowMs: 0 })
${SETTLE_POLL}`
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, poll })
    assert.equal(out.confirmed, false)
    assert.equal(evaluated(counters), 0)
    assert.equal(out.reasonCode, 'causal_exported_artifact_unarmed', String(out.hint))
    assert.ok(
      (counters.get('coding_prove.exported_artifact_read.unarmed.poll_series_ambiguous') ?? 0) >= 1,
    )
  })

  it('TP-3 universal: kovo.prove({ setup, probe }) around the settle-polled job, owner arms from the ledger', async t => {
    const { out, counters } = await prove(t, 'vulnerable', BASE, true)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.oracle, 'exported_artifact_download')
    assert.ok((counters.get('coding_prove.universal.settled.exported_artifact_download') ?? 0) >= 1)
  })

  for (const mode of ['tenant_checked', 'presigned_public'] as const) {
    it(`clean twin universal (${mode}): the ledger-derived round never confirms`, async t => {
      const { out, counters } = await prove(t, mode, BASE, true)
      assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
      assert.ok(evaluated(counters) >= 1, 'the ledger-derived request reaches the kernel')
    })
  }
})
