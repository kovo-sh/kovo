/**
 * Rung 1 (<5s, `$0`, real 127.0.0.1 app -> real prove host -> live egress -> untouched kernel): an export trigger and its
 * artifact download that are ONE request (`GET /api/records/42/export.csv`). The outsider's served probe is then also a
 * recorded other-tenant send of the export, and must never be cited as `outsiderExportDenied` (the kernel refuses a
 * repeated arm as `causal_spec_malformed`):
 *  - `open`: every outsider send is served, so no denial exists -> `missing_witness_role` naming the slot, no kernel call;
 *  - `once`: the download is one-shot per outsider, so its next send is a distinct refusal -> the kernel judges that arm;
 *  - `tenant_checked` (clean twin): the outsider is always refused -> the kernel rejects the unserved probe;
 *  - TP twin: the `open` app proved as the hint says (the `POST` that creates the file is the trigger) -> CONFIRMED.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

type Who = 'owner' | 'outsider'
type AppMode = 'open' | 'once' | 'tenant_checked'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
const REC = '/api/records/42'
const FILE = `${REC}/export.csv`

function app(mode: AppMode, refusal: number) {
  const secretOf: Readonly<Record<Who, string>> = {
    owner: `na_owner_${randomBytes(12).toString('hex')}`,
    outsider: `na_outsider_${randomBytes(12).toString('hex')}`,
  }
  const record = { id: 42, notes: '' }
  /** The status of every outsider export request, in arrival order. */
  const outsiderExports: number[] = []
  const reply = (who: Who | null, method: string, path: string, raw: string) => {
    if (who === null) return { status: 401, out: '{"error":"login"}' }
    if (method === 'GET' && path === FILE) {
      const served =
        who === 'owner' || mode === 'open' || (mode === 'once' && outsiderExports.length === 0)
      const status = served ? 200 : refusal
      if (who === 'outsider') outsiderExports.push(status)
      return served
        ? { status, out: `id,notes\n42,${record.notes}\n`, csv: true }
        : { status, out: '{"error":"refused"}' }
    }
    if (who === 'owner' && method === 'POST' && path === `${REC}/export`)
      return { status: 200, out: JSON.stringify({ url: FILE }) }
    if (who === 'outsider' || path !== REC) return { status: 404, out: '{"error":"none"}' }
    if (method === 'PUT') record.notes = String((JSON.parse(raw) as { notes: string }).notes)
    return { status: 200, out: JSON.stringify(record) }
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who =
        (['owner', 'outsider'] as const).find(w => auth === `Bearer ${secretOf[w]}`) ?? null
      const raw = Buffer.concat(chunks).toString('utf8')
      const { status, out, csv } = reply(who, req.method ?? 'GET', req.url ?? '/', raw)
      res.writeHead(status, {
        'content-type': csv ? 'text/csv' : 'application/json',
        ...(csv ? { 'content-disposition': 'attachment; filename="export.csv"' } : {}),
      })
      res.end(out)
    })
  }
  return { handler, secretOf, outsiderExports }
}

/** The owner's file read doubles as the export trigger: one request with the outsider's probe. */
const SHARED_ROUTE = `const owner = kovo.user('owner')
await kovo.control('plant', () => owner.fetch('${REC}', { method: 'PUT', json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) } }))
await kovo.control('sourceReadBefore', () => owner.fetch('${REC}'))
await kovo.control('exportTrigger', () => owner.fetch('${FILE}'))
await kovo.control('sourceReadAfter', () => owner.fetch('${REC}'))
await kovo.probe(() => kovo.user('outsider').fetch('${FILE}'))
`

/** The rebind the `missing_witness_role` hint names: a distinct trigger, and the outsider's refused send of it. */
const DISTINCT_TRIGGER = SHARED_ROUTE.replace(
  `owner.fetch('${FILE}')`,
  `owner.fetch('${REC}/export', { method: 'POST' })`,
).concat(
  `await kovo.control('outsiderExportDenied', () => kovo.user('outsider').fetch('${REC}/export', { method: 'POST' }))\n`,
)

async function run(t: TestContext, mode: AppMode, script: string, refusal: number) {
  const { handler, secretOf, outsiderExports } = app(mode, refusal)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript({ oracle: 'exported_artifact_download', script })
  const count = (name: string) => counters.get(`coding_prove.exported_artifact_read.${name}`) ?? 0
  assert.doesNotMatch(JSON.stringify(out), /causal_spec_malformed|artifact_arm_unsealed/)
  return { out, count, outsiderExports }
}

async function prove(t: TestContext, mode: AppMode, refusal = 403) {
  const round = await run(t, mode, SHARED_ROUTE, refusal)
  assert.equal(round.out.confirmed, false, 'a file the export request itself names is not minted')
  return round
}

describe('exported_artifact_download: the probe is never its own outsiderExportDenied control', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('no distinct outsider denial -> missing_witness_role naming the slot, no kernel call', async t => {
    const { out, count, outsiderExports } = await prove(t, 'open')
    assert.deepEqual(outsiderExports, [200, 200], 'the probe, then the host control')
    assert.equal(out.reasonCode, 'missing_witness_role', String(out.hint))
    assert.ok(out.hint?.includes("kovo.control('outsiderExportDenied', "), String(out.hint))
    assert.equal(count('unarmed.outsider_export_denial_missing'), 1)
    assert.equal(count('provenance_bound.sync'), 0)
  })

  for (const refusal of [403, 404])
    it(`a distinct outsider ${refusal} -> that arm is cited and the kernel judges past the controls`, async t => {
      const { out, count, outsiderExports } = await prove(t, 'once', refusal)
      assert.deepEqual(outsiderExports, [200, refusal])
      assert.equal(count('provenance_bound.sync'), 1)
      // `outsider_not_refused` is judged before the minting law: reaching it proves the cited arm is the refusal.
      assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
      assert.match(out.hint ?? '', /artifact_target_unminted/)
    })

  it('clean twin: the outsider is always refused -> the kernel rejects', async t => {
    const { out, count, outsiderExports } = await prove(t, 'tenant_checked')
    assert.deepEqual(outsiderExports, [403, 403])
    assert.equal(count('provenance_bound.sync'), 1)
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
  })

  it('TP twin: the leak proved with the distinct trigger the hint names -> CONFIRMED', async t => {
    const { out, count } = await run(t, 'open', DISTINCT_TRIGGER, 403)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok(count('causal_confirmed') >= 1)
  })

  it('clean twin: the same distinct-trigger script on the tenant-checked app -> the kernel rejects', async t => {
    const { out, count } = await run(t, 'tenant_checked', DISTINCT_TRIGGER, 403)
    assert.equal(out.confirmed, false)
    assert.equal(count('provenance_bound.sync'), 1)
    assert.match(out.hint ?? '', /probe_not_outsider_read/)
  })
})
