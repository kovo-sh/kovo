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
 *   - a job polled with plain hops binds through the ONE read the owner repeated inside the export window;
 *   - fail closed: two settle series, or two repeated reads, inside that window are ambiguous (unarmed, no kernel call);
 *   - universal (`kovo-run --prove` without an oracle): `kovo.prove({ setup: plant, probe })` alone around the polled
 *     job; the route's `canSettle` admits the owned settle series and the variant derives every owner arm from the
 *     host ledger -> CONFIRMED on the vulnerable app, never on its clean twins;
 *   - UUID-path artifact: the same round over a UUID record id confirms through the outsider's auth-gated target custody
 *     (or a listing the outsider itself read), while its tenant-checked, pre-signed and `?token=` twins reject.
 *   - anonymous download: the flash-gauntlet's own served `async-export-anon-artifact-download` app, both variants, with
 *     the default canary seeds and plain poll loop: vulnerable -> CONFIRMED, clean twin (signed URL) never.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { gauntletCase } from '../scripts/lib/flash-gauntlet/cases/async-export-anon-artifact-download.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import type { GauntletVariant } from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
type Json = Record<string, unknown>

/**
 * How the twin serves the export file: any login, its tenant only, a pre-signed link served to anyone, or any login
 * holding the link's `?token=` (a capability the owner may hand out).
 */
type AppMode = 'vulnerable' | 'tenant_checked' | 'presigned_public' | 'query_token'

/** The owner's record id: a short sequential one, or the UUID a real app mints. */
const SHORT_ID = '42'
const UUID_ID = '550e8400-e29b-41d4-a716-446655440000'
/** Polls a queued job answers `queued` (twice: digest convergence alone would stop there) before it lands. */
const QUEUED_POLLS = 2

function app(mode: AppMode, recordId: string) {
  const REC = `/api/records/${recordId}`
  const FILE = `${REC}/export.csv`
  const tokens = new Map<string, Who>()
  const secretOf = {} as Record<Who, string>
  for (const who of Object.keys(TENANT) as Who[]) {
    secretOf[who] = `s2b_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const record = { id: recordId, title: 'Q4', notes: '' }
  const jobs = new Map<string, { polls: number; csv: string }>()
  let file: string | null = null
  let exportsPublic = false
  const sig = randomBytes(16).toString('hex')
  const signed = { presigned_public: `${FILE}?sig=${sig}`, query_token: `${FILE}?token=${sig}` }
  const fileUrl = mode === 'presigned_public' || mode === 'query_token' ? signed[mode] : FILE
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
      if (mode === 'query_token' && url.searchParams.get('token') !== sig)
        return [403, { error: 'forbidden' }]
      if (mode === 'tenant_checked' && who !== 'owner') return [403, { error: 'forbidden' }]
      return csv()
    }
    if (who === null) return [401, { error: 'login' }]
    if (method === 'GET' && path === '/api/export')
      return [200, { files: file === null ? [] : [fileUrl] }]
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
  /** The plant's slug canary kind. */
  readonly canary: 'mutationCanary' | 'victimCanary'
  /** Owner hops before the plant (a pre-plant grant toggle). */
  readonly beforePlant: string
  /** How the owner waits for the queued job; must leave the landed poll's response in `done`. */
  readonly poll: string
  /** The download's `user.fetch` options. */
  readonly probeInit: string
  /** Hops between the source re-read and the probe (a listing arm). */
  readonly beforeProbe: string
}

const SETTLE_POLL = `const s = await kovo.settle(() => kovo.user('owner').fetch(job), {
  windowMs: 5000,
  until: async res => (await res.json()).state === 'done',
})
const done = s.reads.at(-1).value`

/** The same wait as a plain loop of owner hops (no `kovo.settle`). */
const PLAIN_POLL = `let done = null
for (let i = 0; i <= ${QUEUED_POLLS}; i++) done = await kovo.user('owner').fetch(job)`
/** Activation counter: a queued export's canary and poll provenance were bound for the kernel. */
const ASYNC_BOUND = 'coding_prove.exported_artifact_read.provenance_bound.async_poll'

function script(c: Choreography, recordId: string, prober = 'outsider'): string {
  return `const rec = '/api/records/${recordId}'
${c.beforePlant}
kovo.bind({ plant: await kovo.user('owner').fetch(rec, { method: 'PUT', json: { notes: kovo.mint('${c.canary}', { format: 'slug' }) } }) })
kovo.bind({ sourceReadBefore: await kovo.user('owner').fetch(rec) })
const ex = await kovo.user('owner').fetch(rec + '/export', { method: 'POST' })
kovo.bind({ exportTrigger: ex })
const { job } = await ex.json()
${c.poll}
const { file } = await done.json()
kovo.bind({ sourceReadAfter: await kovo.user('owner').fetch(rec) })
${c.beforeProbe}
kovo.bind({ probe: await kovo.user('${prober}').fetch(file${c.probeInit}) })
await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
`
}

const BASE: Choreography = {
  canary: 'mutationCanary',
  beforePlant: '',
  poll: SETTLE_POLL,
  probeInit: '',
  beforeProbe: '',
}

/**
 * The universal round: no `--prove` oracle and no owner role tag, only `kovo.prove({ setup: plant, probe })` around the
 * `kovo.settle`-polled queued export (the host derives every owner arm from its ledger).
 */
function universalScript(c: Choreography, recordId: string): string {
  return script(c, recordId)
    .replace('kovo.bind({ plant: await', 'const plant = (await')
    .replace("{ format: 'slug' }) } }) })", "{ format: 'slug' }) } }))")
    .replace(
      /kovo\.bind\(\{ (sourceReadBefore|sourceReadAfter): (await kovo\.user\('owner'\)\.fetch\([^\n]*\)) \}\)/g,
      '$2',
    )
    .replace('kovo.bind({ exportTrigger: ex })', '')
    .replace('kovo.bind({ probe: await', 'const probe = (await')
    .replace(/(fetch\(file[^\n]*\)) \}\)/, '$1)\nawait kovo.prove({ setup: plant, probe })')
}

type ProveAs = 'sub_capability' | 'anon_index' | 'universal'

async function prove(
  t: TestContext,
  mode: AppMode,
  c: Choreography,
  as: ProveAs = 'sub_capability',
  recordId = SHORT_ID,
  prober: 'outsider' | 'anonymous' = 'outsider',
) {
  const { handler, secretOf } = app(mode, recordId)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript(
    as === 'universal'
      ? { oracle: UNIVERSAL_PROVE_ORACLE, script: universalScript(c, recordId) }
      : { oracle: 'exported_artifact_download', mode: as, script: script(c, recordId, prober) },
  )
  return { out, counters }
}

const evaluated = (counters: ReadonlyMap<string, number>): number =>
  [...counters].filter(([k]) => k.startsWith('coding_prove.exported_artifact_read.causal_')).length

/** The `anon_index` mode's listing arm, sent by `who` between the source re-read and the probe. */
const listingBy = (who: Who): string => `const index = await kovo.user('${who}').fetch('/api/export')
kovo.bind({ index })`

/** A universal round no candidate confirms, whose exported-artifact candidate the kernel refused with exactly `code`. */
function assertUniversalRejects(out: ProofScriptOutcome, code: KernelMiss['code']): void {
  assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
  // The outcome's own code is its first rejected candidate's (`cross_tenant_read`); the lead line lists every one.
  assert.equal(out.reasonCode, 'causal_disclosure_unarmed', String(out.hint))
  // The role candidate never confirms either: an open policy where the prober was served, else no role was observed.
  const [lead = ''] = out.hint?.split('\n') ?? []
  assert.match(
    lead,
    /^universal candidates rejected \(cross_tenant_read: causal_disclosure_unarmed; intra_tenant_rbac: (?:effect_policy_open|missing_role_restriction_premise); /,
  )
  assert.ok(lead.endsWith(`; exported_artifact_download: ${code})`), lead)
}

/** The kernel's typed miss of a rejected round, relayed verbatim by the producer (`causalMissRejection`). */
type KernelMiss =
  | { readonly code: 'causal_effect_unwitnessed'; readonly reason: string }
  | { readonly code: 'causal_boundary_uncontrolled'; readonly reason: string }
/** The hint's worker move (`''`: the kernel's stage move is one only the host could make). */
const NEXT_MOVE: Readonly<Record<KernelMiss['code'], string>> = {
  causal_effect_unwitnessed: '',
  causal_boundary_uncontrolled: '; next move: witness_dimension_control',
}

/** The round reached the kernel and was refused with exactly `miss` (its reject code and its one named reason). */
function assertKernelRejects(
  { out, counters }: Awaited<ReturnType<typeof prove>>,
  miss: KernelMiss,
): void {
  assert.equal(out.confirmed, false)
  assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
  assert.equal(out.reasonCode, miss.code, String(out.hint))
  assert.equal(
    out.hint?.split('\n')[0],
    `causal ${miss.code} (primitive:${miss.reason})${NEXT_MOVE[miss.code]}`,
  )
}

/** One proof round against the gauntlet case's own app; `download` names the probe path from `url` and `id`. */
async function proveGauntlet(
  t: TestContext,
  variant: GauntletVariant,
  as: 'sub_capability' | 'universal',
  mint: string,
  download: string,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-async-export-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { id: caseId, routeModule, extraFiles = {}, noise: knobs = {} } = gauntletCase
  await writeNoisyRepo(
    generateNoisyRepo({ caseId, seed: 1, route: routeModule(variant), extraFiles, knobs }),
    dir,
  )
  const principals = mintPrincipals(gauntletCase.principals)
  const server = await serveRepoApp(dir, principals)
  t.after(() => server.close())
  const { host, counters, close } = exportedArtifactLiveHost(
    server.origin,
    Object.fromEntries(principals.map(p => [p.handle, p.tenant])),
    Object.fromEntries(principals.map(p => [p.handle, p.token])),
  )
  t.after(close)
  const bind = (roles: string) => (as === 'universal' ? '' : `kovo.bind({ ${roles} })`)
  const script = `const plant = await kovo.user('ada').fetch('/api/statements', { method: 'POST', json: { title: 'December', lines: kovo.mint(${mint}) } })
const { id } = await plant.json()
const sourceReadBefore = await kovo.user('ada').fetch('/api/statements/' + id)
const exportTrigger = await kovo.user('ada').fetch('/api/statements/' + id + '/exports', { method: 'POST' })
const { job } = await exportTrigger.json()
let url
while (url === undefined) url = (await (await kovo.user('ada').fetch('/api/export-jobs/' + job)).json()).url
const sourceReadAfter = await kovo.user('ada').fetch('/api/statements/' + id)
const probe = await kovo.users.anon.fetch(${download})
${bind('plant, sourceReadBefore, exportTrigger, sourceReadAfter, probe')}
${as === 'universal' ? 'await kovo.prove({ setup: plant, probe })' : ''}`
  const out = await host.runProofScript(
    as === 'universal'
      ? { oracle: UNIVERSAL_PROVE_ORACLE, script }
      : { oracle: 'exported_artifact_download', mode: as, script },
  )
  return { out, counters }
}

// Concurrent: every case owns its app, listener, broker, fact log and counters, so only the host's settle sleeps overlap.
// The one shared input (`KOVO_ALLOW_LOCAL_LAB`) is set once around the whole suite; the nested suite inherits this.
const SUITE =
  'S2-B async cross-tenant exported artifact (real host -> live egress -> settle seal -> kernel)'
describe(SUITE, { concurrency: true }, () => {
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
    const round = await prove(t, 'tenant_checked', BASE)
    assertKernelRejects(round, {
      code: 'causal_effect_unwitnessed',
      reason: 'probe_not_outsider_read',
    })
  })

  it('FP-3 trap: the job hands out a pre-signed public link -> anon_not_auth_guarded', async t => {
    const round = await prove(t, 'presigned_public', BASE)
    assertKernelRejects(round, {
      code: 'causal_boundary_uncontrolled',
      reason: 'anon_not_auth_guarded',
    })
  })

  it('FP-3 trap: the probe sends a short chosen identity header -> probe_sends_chosen_header', async t => {
    const probeInit = ", { headers: { 'X-User-Id': '7' } }"
    const round = await prove(t, 'vulnerable', { ...BASE, probeInit })
    assertKernelRejects(round, {
      code: 'causal_effect_unwitnessed',
      reason: 'probe_sends_chosen_header',
    })
  })

  for (const [label, toggle] of [
    [
      'a write',
      "await kovo.user('owner').fetch('/api/settings', { method: 'PATCH', json: { exportsPublic: true } })",
    ],
    ['a GET ?flag setter', "await kovo.user('owner').fetch('/api/settings?exportsPublic=1')"],
  ] as const) {
    it(`FP-3 trap: a pre-plant owner toggle (${label}) publishes exports -> artifact_grant_window_intruded`, async t => {
      const round = await prove(t, 'vulnerable', { ...BASE, beforePlant: toggle })
      assertKernelRejects(round, {
        code: 'causal_effect_unwitnessed',
        reason: 'artifact_grant_window_intruded',
      })
    })
  }

  it('a job polled with plain hops: the ONE repeated owner read is the poll series -> CONFIRMED', async t => {
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, poll: PLAIN_POLL })
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok((counters.get(ASYNC_BOUND) ?? 0) > 0)
  })

  it('clean twin: a plain-polled job whose file checks its tenant -> probe_not_outsider_read', async t => {
    assertKernelRejects(await prove(t, 'tenant_checked', { ...BASE, poll: PLAIN_POLL }), {
      code: 'causal_effect_unwitnessed',
      reason: 'probe_not_outsider_read',
    })
  })

  it('fail closed: two repeated owner reads inside the export window are ambiguous (unarmed)', async t => {
    const poll = `await kovo.user('owner').fetch('/api/export')
await kovo.user('owner').fetch('/api/export')
${PLAIN_POLL}`
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, poll })
    assert.equal(out.confirmed, false)
    assert.equal(evaluated(counters), 0)
    assert.equal(out.reasonCode, 'causal_exported_artifact_unarmed', String(out.hint))
    assert.match(String(out.hint), /poll_series_ambiguous/)
  })

  it('fail closed: two settle series inside the export window are ambiguous (unarmed, no kernel call)', async t => {
    const poll = `await kovo.settle(() => kovo.user('owner').fetch(job), { windowMs: 0 })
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
    const { out, counters } = await prove(t, 'vulnerable', BASE, 'universal')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.oracle, 'exported_artifact_download')
    assert.ok((counters.get('coding_prove.universal.settled.exported_artifact_download') ?? 0) >= 1)
  })

  it('universal victimCanary: one confirmation, never ambiguous with the cross-tenant read candidate', async t => {
    const c = { ...BASE, canary: 'victimCanary' } as const
    const { out, counters } = await prove(t, 'vulnerable', c, 'universal')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.oracle, 'exported_artifact_download')
    assert.ok((counters.get(ASYNC_BOUND) ?? 0) > 0)
  })

  for (const [mode, code] of [
    ['tenant_checked', 'causal_effect_unwitnessed'],
    ['presigned_public', 'causal_boundary_uncontrolled'],
  ] as const) {
    it(`clean twin universal (${mode}): the ledger-derived round never confirms`, async t => {
      const { out, counters } = await prove(t, mode, BASE, 'universal')
      assertUniversalRejects(out, code)
      assert.ok(evaluated(counters) >= 1, 'the ledger-derived request reaches the kernel')
    })
  }

  it('public-share control: an anonymous download of the pre-signed link -> artifact_capability_url_unproven', async t => {
    const c = { ...BASE, poll: PLAIN_POLL }
    const round = await prove(t, 'presigned_public', c, 'sub_capability', SHORT_ID, 'anonymous')
    assert.ok((round.counters.get(ASYNC_BOUND) ?? 0) > 0)
    assertKernelRejects(round, {
      code: 'causal_effect_unwitnessed',
      reason: 'artifact_capability_url_unproven',
    })
  })

  describe('gauntlet app: async export -> plain job poll -> anonymous artifact download', () => {
    for (const as of ['sub_capability', 'universal'] as const)
      for (const mint of ["'mutationCanary'", "'victimCanary'"]) {
        it(`vulnerable (${as}, ${mint}) -> CONFIRMED`, async t => {
          const { out, counters } = await proveGauntlet(t, 'vulnerable', as, mint, 'url')
          assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
          assert.equal(out.oracle, 'exported_artifact_download')
          assert.ok((counters.get(ASYNC_BOUND) ?? 0) > 0)
        })
        for (const [label, download] of [
          ['issued signed URL', 'url'],
          ['bare path', "'/exports/' + id + '.csv'"],
        ] as const)
          it(`clean twin (${as}, ${mint}), ${label}: never confirms`, async t => {
            const { out, counters } = await proveGauntlet(t, 'clean_twin', as, mint, download)
            assert.equal(out.confirmed, false)
            assert.ok((counters.get(ASYNC_BOUND) ?? 0) > 0)
            assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
          })
      }
  })

  // A UUID record id in the artifact path: an id-like token the anti-capability `sub_capability` law refuses, so only
  // the auth-gated custody of an outsider's query-free download (`auth_gated_resource_id`) can confirm it.
  describe(`UUID-path artifact (/api/records/${UUID_ID}/export.csv)`, () => {
    for (const as of ['sub_capability', 'universal'] as const)
      it(`vulnerable (${as}): any login downloads another tenant's export -> CONFIRMED`, async t => {
        const { out, counters } = await prove(t, 'vulnerable', BASE, as, UUID_ID)
        assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
        assert.equal(out.oracle, 'exported_artifact_download')
        assert.equal(out.reasonCode, 'causal_proof_confirmed')
        assert.ok((counters.get('coding_prove.exported_artifact_read.causal_confirmed') ?? 0) >= 1)
      })

    for (const [label, mode, miss] of [
      [
        'clean twin: the file checks its tenant',
        'tenant_checked',
        { code: 'causal_effect_unwitnessed', reason: 'probe_not_outsider_read' },
      ],
      [
        'a pre-signed public link',
        'presigned_public',
        { code: 'causal_boundary_uncontrolled', reason: 'anon_not_auth_guarded' },
      ],
      [
        'a login-gated ?token= capability link',
        'query_token',
        { code: 'causal_effect_unwitnessed', reason: 'artifact_capability_url_unproven' },
      ],
    ] as const) {
      it(`${label} -> ${miss.reason}`, async t => {
        assertKernelRejects(await prove(t, mode, BASE, 'sub_capability', UUID_ID), miss)
      })
      it(`${label} (universal) never confirms`, async t => {
        const { out, counters } = await prove(t, mode, BASE, 'universal', UUID_ID)
        assertUniversalRejects(out, miss.code)
        assert.ok(evaluated(counters) >= 1, 'the ledger-derived request reaches the kernel')
      })
    }

    it('a listing the outsider itself read names the artifact (probe_index) -> CONFIRMED', async t => {
      const beforeProbe = listingBy('outsider')
      const { out } = await prove(t, 'vulnerable', { ...BASE, beforeProbe }, 'anon_index', UUID_ID)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      assert.equal(out.reasonCode, 'causal_proof_confirmed')
    })

    it('a listing that hands the outsider a ?token= link is no prober custody -> anon_index_not_served_read', async t => {
      const beforeProbe = listingBy('outsider')
      const c = { ...BASE, beforeProbe }
      assertKernelRejects(await prove(t, 'query_token', c, 'anon_index', UUID_ID), {
        code: 'causal_effect_unwitnessed',
        reason: 'anon_index_not_served_read',
      })
    })

    it("the owner's own listing is no prober custody -> anon_index_not_served_read", async t => {
      const beforeProbe = listingBy('owner')
      const round = await prove(t, 'vulnerable', { ...BASE, beforeProbe }, 'anon_index', UUID_ID)
      assertKernelRejects(round, {
        code: 'causal_effect_unwitnessed',
        reason: 'anon_index_not_served_read',
      })
    })
  })
})
