/**
 * P81-1b Rung 1 (<5s, `$0`, real 127.0.0.1 app -> real prove host -> live egress -> untouched kernel): the host is the ONE
 * sender of the plant's credential-free replay in an `exported_artifact_download` round.
 *  - a script's own anonymous send of the plant's route is never cited, so the host's replay is never left uncited to
 *    trip the kernel's canary custody: the vulnerable app CONFIRMS, its clean twins still reject;
 *  - a script send that carries the canary stays an echo (fail closed), and the rejection names that exchange;
 *  - every other slot still cites a served sibling over the host's own refusal (fail closed);
 *  - a missing denial names its exact branch in `failedStage`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

type Who = 'owner' | 'outsider'
/**
 * `leaky`: the export file is served to anyone, every other anonymous request bounces to `/login`. The clean twins differ
 * in one thing: `guarded` bounces the download too, `anon_writes` serves the anonymous write, and `export_once` serves the
 * first anonymous export and refuses the next.
 */
type AppMode = 'leaky' | 'guarded' | 'anon_writes' | 'export_once'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
const REC = '/api/records/42'
const FILE = `${REC}/export.csv`

function app(mode: AppMode) {
  const secretOf: Readonly<Record<Who, string>> = {
    owner: `p81_owner_${randomBytes(12).toString('hex')}`,
    outsider: `p81_outsider_${randomBytes(12).toString('hex')}`,
  }
  let notes = ''
  /** Every credential-free `METHOD path`, in arrival order. */
  const anonOps: string[] = []
  /** The owner's plants: one per round (a confirmation re-runs the script once). */
  const plants: string[] = []
  const route = (who: Who | null, op: string, body: string): readonly [number, unknown] => {
    if (who === null) {
      anonOps.push(op)
      if (op === `GET ${FILE}` && mode !== 'guarded') return [200, `id,notes\n42,${notes}\n`]
      if (op === `PUT ${REC}` && mode === 'anon_writes') return [200, { id: 42 }]
      const exports = anonOps.filter(o => o === `POST ${REC}/export`).length
      if (op === `POST ${REC}/export` && mode === 'export_once' && exports === 1)
        return [200, { ok: true }]
      return [302, { error: 'login' }]
    }
    if (who === 'outsider')
      return op === 'POST /api/records/77/export'
        ? [200, { url: '/api/records/77/export.csv' }]
        : [404, { error: 'none' }]
    if (op === `PUT ${REC}`) {
      notes = String((JSON.parse(body) as { notes?: unknown }).notes ?? '')
      plants.push(notes)
    }
    return op === `POST ${REC}/export` ? [200, { url: FILE }] : [200, { id: 42, notes }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who = (Object.keys(TENANT) as Who[]).find(w => auth === `Bearer ${secretOf[w]}`) ?? null
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, out] = route(who, `${req.method} ${req.url}`, raw)
      const csv = typeof out === 'string'
      res.writeHead(status, {
        'content-type': csv ? 'text/csv' : 'application/json',
        ...(csv ? { 'content-disposition': 'attachment' } : {}),
        ...(status === 302 ? { location: '/login' } : {}),
      })
      res.end(csv ? out : JSON.stringify(out))
    })
  }
  return { handler, secretOf, anonOps, plants }
}

/** The round, then the script's own extra sends after its probe. */
const script = (extra: string, trigger = `'${REC}/export', { method: 'POST' }`): string =>
  `await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => owner.fetch('${REC}', { method: 'PUT', json: { notes } }))
await kovo.control('sourceReadBefore', () => owner.fetch('${REC}'))
await kovo.control('exportTrigger', () => owner.fetch(${trigger}))
await kovo.control('sourceReadAfter', () => owner.fetch('${REC}'))
await kovo.probe(() => kovo.users.anon.fetch('${FILE}'))
${extra}
`

const anonPut = (json: string): string =>
  `await kovo.control('anonControl', () => kovo.users.anon.fetch('${REC}', { method: 'PUT', json: ${json} }))`
const PLAIN_REPLAY = anonPut("{ notes: 'x' }")
const CANARY_REPLAY = anonPut('{ notes }')

async function prove(t: TestContext, mode: AppMode, source: string) {
  const { handler, secretOf, anonOps, plants } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript({ oracle: 'exported_artifact_download', script: source })
  const count = (name: string) => counters.get(`coding_prove.exported_artifact_read.${name}`) ?? 0
  const anonPlants = anonOps.filter(op => op === `PUT ${REC}`).length
  return { out, count, anonPlantsPerRound: anonPlants / plants.length }
}

describe('P81-1b: the host is the sole sender of the anonymous plant control', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  for (const [name, extra, sends] of [
    ['no script replay', '', 1],
    ['a script replay of the plant route', PLAIN_REPLAY, 2],
    ['two script replays', `${PLAIN_REPLAY}\n${PLAIN_REPLAY}`, 3],
  ] as const)
    it(`TP twin: ${name}, the leak -> CONFIRMED on the host's own replay`, async t => {
      const { out, count, anonPlantsPerRound } = await prove(t, 'leaky', script(extra))
      assert.equal(anonPlantsPerRound, sends, 'the host replays the plant once per round')
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      assert.ok(count('causal_confirmed') >= 1)
    })

  it('clean twin: a guarded download still rejects', async t => {
    const { out } = await prove(t, 'guarded', script(PLAIN_REPLAY))
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /probe_not_anonymous_read/)
  })

  it('clean twin: an app that serves the anonymous write -> anon_not_auth_guarded, never an echo', async t => {
    const { out } = await prove(t, 'anon_writes', script(PLAIN_REPLAY))
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /anon_not_auth_guarded/)
  })

  it('fail closed: an uncited anonymous write before the probe still intrudes the grant window', async t => {
    const early = script('').replace('await kovo.probe', `${PLAIN_REPLAY}\nawait kovo.probe`)
    const { out } = await prove(t, 'leaky', early)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /artifact_grant_window_intruded/)
  })

  it('fail closed: a served script send still voids the export slot the host saw refused', async t => {
    const anonExport = `await kovo.control('anonControl', () => kovo.users.anon.fetch('${REC}/export', { method: 'POST' }))`
    const served = await prove(t, 'export_once', script(anonExport))
    assert.equal(served.out.confirmed, false)
    assert.match(served.out.hint ?? '', /anon_not_auth_guarded/)
  })

  it('a script send of the canary stays an echo, and the rejection names that exchange', async t => {
    const { out } = await prove(t, 'leaky', script(CANARY_REPLAY))
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /canary_echoed/)
    const { witness } = out.rejectionFacts as ProveRejectionFacts
    assert.ok(witness?.kind === 'primitive', JSON.stringify(witness))
    assert.ok(witness.fact?.kind === 'canary_echo_exchanges', JSON.stringify(witness))
    const sent = (out.timeline ?? []).filter(e => e.method === 'PUT' && e.persona !== 'owner')
    assert.deepEqual(
      witness.fact.echoes.map(e => [e.exchangeId, e.method, e.path]),
      [[sent[0]?.exchangeId, 'PUT', REC]],
      JSON.stringify(out.timeline),
    )
  })

  it('a missing denial names its exact branch', async t => {
    const { out, count } = await prove(t, 'leaky', script('', `'${FILE}'`))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_witness_role', String(out.hint))
    assert.equal(
      out.failedStage,
      'causal_exported_artifact_unarmed.anon_denial_missing.exportTrigger',
    )
    assert.equal(count('unarmed.anon_denial_missing'), 1)
  })
})
