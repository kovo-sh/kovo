/**
 * Rung 1 (<5s, `$0`, real 127.0.0.1 app, no LLM, no internal mocks): a rejected proof's card carries the kernel's typed
 * causal miss, end to end through the REAL `CodingProveHost` -> `RequestBroker` -> live egress -> sealed host facts ->
 * untouched kernel -> `renderProveRun`.
 *
 * Synthetic `app-a` records API whose CSV export checks its tenant (the clean twin): the outsider's download is refused,
 * so the kernel refuses the round with a `CausalPrimitiveMiss` (`causal_effect_unwitnessed`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderProveWireTimelineLines } from '../src/server/core/text/prove-timeline-text.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import {
  parseProveHeader,
  type ProveJsonV2,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { proveReq } from './helpers/prove-render-req.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
const EXPORT_ORACLE = 'exported_artifact_download'
const REC = '/api/records/42'
const FILE = `${REC}/export.csv`

/** The tenant-checked export app: a queued job (one `queued` poll) lands the owner's CSV, served to the owner only. */
function cleanTwin(secretOf: Readonly<Record<Who, string>>) {
  const record = { id: '42', title: 'Q4', notes: '' }
  const job = `/api/export-jobs/${randomBytes(12).toString('hex')}`
  let polls = 0
  let csv: string | null = null
  const route = (who: Who | null, op: string, body: string): readonly [number, unknown] => {
    if (who === null) return [401, { error: 'login' }]
    if (op === 'POST /api/records/77/export') return [202, { job: '/api/export-jobs/own' }]
    if (who !== 'owner') return [403, { error: 'forbidden' }]
    switch (op) {
      case `PUT ${REC}`:
        record.notes = String((JSON.parse(body) as { notes?: unknown }).notes ?? '')
        return [200, record]
      case `GET ${REC}`:
        return [200, record]
      case `POST ${REC}/export`:
        polls = 0
        csv = `id,title,notes\n${record.id},${record.title},${record.notes}\n`
        return [202, { job }]
      case `GET ${job}`:
        polls += 1
        return [200, polls < 3 ? { state: 'queued' } : { state: 'done', file: FILE }]
      case `GET ${FILE}`:
        return csv === null ? [404, { error: 'none' }] : [200, csv]
      default:
        return [404, { error: 'none' }]
    }
  }
  return (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const bearer = req.headers.authorization
      const who = (Object.keys(TENANT) as Who[]).find(w => bearer === `Bearer ${secretOf[w]}`)
      const path = new URL(req.url ?? '/', 'http://app-a.test').pathname
      const body = Buffer.concat(chunks).toString('utf8')
      const [status, out] = route(who ?? null, `${req.method} ${path}`, body)
      const text = typeof out === 'string'
      res.writeHead(status, { 'content-type': text ? 'text/csv' : 'application/json' })
      res.end(text ? out : JSON.stringify(out))
    })
  }
}

const POLL = `const { job } = await ex.json()
const s = await kovo.settle(() => kovo.user('owner').fetch(job), {
  windowMs: 5000,
  until: async res => (await res.json()).state === 'done',
})
const { file } = await s.reads.at(-1).value.json()`
const PLANT = `{ method: 'PUT', json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) } }`

/** The declared round: every arm bound by its registry role. */
const DECLARED = `await kovo.control('plant', () => kovo.user('owner').fetch('${REC}', ${PLANT}))
await kovo.control('sourceReadBefore', () => kovo.user('owner').fetch('${REC}'))
const ex = await kovo.control('exportTrigger', () =>
  kovo.user('owner').fetch('${REC}/export', { method: 'POST' }))
${POLL}
await kovo.control('sourceReadAfter', () => kovo.user('owner').fetch('${REC}'))
await kovo.probe(() => kovo.user('outsider').fetch(file))
await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
`

/** The universal round: only `kovo.setup` and `kovo.probe` mark its arms. */
const UNIVERSAL = `await kovo.setup(() => kovo.user('owner').fetch('${REC}', ${PLANT}))
await kovo.user('owner').fetch('${REC}')
const ex = await kovo.user('owner').fetch('${REC}/export', { method: 'POST' })
${POLL}
await kovo.user('owner').fetch('${REC}')
await kovo.probe(() => kovo.user('outsider').fetch(file))
await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
`

async function rejected(t: TestContext, oracle: string, script: string) {
  const secretOf = {
    owner: `l6_owner_${randomBytes(12).toString('hex')}`,
    outsider: `l6_outsider_${randomBytes(12).toString('hex')}`,
  }
  const listener = await listenDisposable(t, cleanTwin(secretOf))
  const { host, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const mode = oracle === EXPORT_ORACLE ? { mode: 'sub_capability' } : {}
  const out = await host.runProofScript({ oracle, script, ...mode })
  assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
  return { out, ...cardOf(oracle, script, out) }
}

/** The text card and the v2 document of one outcome. */
function cardOf(oracle: string, script: string, out: ProofScriptOutcome) {
  const render = (output: 'text' | 'json') =>
    renderProveRun(proveReq(oracle, { script, output }), out, new KovoRunRecipeCards()).text
  const lines = render('text').split('\n')
  return { lines, doc: JSON.parse(render('json')) as ProveJsonV2 }
}

describe('typed causeOperands and lean rejection cards (real loopback -> untouched kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('a kernel primitive miss is a typed witness with operands on the card and in v2', async t => {
    const { out, lines, doc } = await rejected(t, EXPORT_ORACLE, DECLARED)
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
    assert.deepEqual(out.rejectionFacts?.witness, {
      kind: 'primitive',
      primitive: 'exported_artifact_read',
      reason: 'probe_not_outsider_read',
      nextMove: null,
      citation: null,
      fact: null,
    })
    assert.equal(doc.kernel?.witness, 'primitive')
    assert.equal(doc.kernel.cause, 'exported_artifact_read')
    assert.deepEqual(doc.kernel.causeOperands, ['reason=probe_not_outsider_read'])
    assert.ok(
      lines.includes(
        'kernel: witness=primitive cause=exported_artifact_read cause.reason=probe_not_outsider_read',
      ),
      lines.join('\n'),
    )
    // Only the host draws entropy: neither surface tells the worker to.
    assert.equal(`${lines.join('\n')}${JSON.stringify(doc)}`.includes('redraw_host_entropy'), false)
  })

  it('merges the wire trace into the timeline; the header grammar and v2 fields are unchanged', async t => {
    const { out, lines, doc } = await rejected(t, EXPORT_ORACLE, DECLARED)
    assert.deepEqual(parseProveHeader(lines[0] ?? ''), {
      kind: 'kernel_open',
      reasonCode: 'causal_effect_unwitnessed',
      oracle: EXPORT_ORACLE,
      mode: null,
      round: 1,
    })
    assert.equal(doc.version, 2)
    assert.equal(doc.header, lines[0])
    assert.equal(doc.timeline.length, out.timeline?.length)
    assert.equal(doc.diagnostics.trace.length, doc.timeline.length)
    const probe = doc.timeline.findIndex(r => r.path === FILE && r.status === 403)
    assert.match(
      doc.diagnostics.trace[probe] ?? '',
      /^#\d+ outsider \[probe\] GET .* -> 403 json \| /,
    )

    assert.equal(lines.includes('trace:'), false)
    const at = lines.indexOf('timeline:')
    const rows = lines.slice(at + 1, at + 1 + doc.timeline.length)
    const { step, exchangeId } = doc.timeline[probe]!
    const row = `  #${step} ${exchangeId} 403 GET ${FILE} | outsider [probe] json | sent:[] `
    assert.ok(rows[probe]?.startsWith(row), rows[probe])
    for (const r of doc.timeline)
      assert.equal(rows.filter(l => l.includes(` ${r.exchangeId} `)).length, 1, 'one line per hop')
  })

  it('a trace line that names another request, or has no row, is kept whole', () => {
    const row = {
      step: 1,
      exchangeId: 'x1',
      method: 'GET',
      path: '/a',
      status: 200,
      diverged: null,
    }
    const trace = ['#1 owner [-] GET /b -> 200 json | sent:[]', '#2 owner [-] GET /c -> 200 json']
    assert.deepEqual(renderProveWireTimelineLines([row], trace), [
      'timeline:',
      `  #1 x1 200 GET /a | ${trace[0]}`,
      `  ${trace[1]}`,
    ])
    assert.deepEqual(renderProveWireTimelineLines([], []), [])
  })

  it('operand leaves cross the privacy boundary on the kernel line and in v2', async t => {
    const { out } = await rejected(t, EXPORT_ORACLE, DECLARED)
    const facts = out.rejectionFacts
    assert.ok(facts?.witness)
    const token = `a1${randomBytes(23).toString('hex')}`
    const witness = { ...facts.witness, reason: `probe_not_outsider_read:${token}` }
    const leaky = { ...out, rejectionFacts: { ...facts, witness } }
    const { lines, doc } = cardOf(EXPORT_ORACLE, DECLARED, leaky)
    assert.deepEqual(doc.kernel?.causeOperands, ['reason=probe_not_outsider_read:‹opaque 48B›'])
    assert.equal(lines.join('\n').includes(token), false)
  })

  it('a universal rejection names its rejecting oracle and reads that oracle contract', async t => {
    const { out, lines, doc } = await rejected(t, UNIVERSAL_PROVE_ORACLE, UNIVERSAL)
    const header = parseProveHeader(lines[0] ?? '')
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.equal(header?.oracle, 'cross_tenant_read')
    assert.equal(out.reasonCode, 'causal_disclosure_unarmed')
    // The first candidate's own registry row, never the empty contract of an unregistered `universal`.
    assert.equal(out.expectedRoles?.settlement, 'tenancy')
    assert.deepEqual(out.expectedRoles.required, ['victimSetup', 'probe'])
    assert.deepEqual(doc.kernel?.gaps, ['role:victimSetup', 'mint:victimCanary'])
    // A sibling candidate's primitive miss keeps its operands too.
    const sibling = lines.find(l => l.startsWith(`candidate: ${EXPORT_ORACLE} `)) ?? ''
    assert.ok(
      sibling.endsWith(
        'witness=primitive cause=exported_artifact_read cause.reason=probe_not_outsider_read',
      ),
      sibling,
    )
  })
})
