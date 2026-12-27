/**
 * Rung-1 (<5s, real loopback wire, untouched kernel): deferred / async settlement custody.
 *   - stored `compute_expr` over a deferred render worker (`202` pending on the first read, the render on the next):
 *     every read of a step's `kovo.settle` series rides to the kernel (`pendingReads` + the settled eval read), so the
 *     evaluating twin confirms while the never-evaluating clean twin (pending, then the literal) rejects (0 FP);
 *   - async `file_boundary` `out_of_root_read`: `afterRead` readbacks of the export surface ride as the kernel's
 *     `asyncReadback` series, so an out-of-root read surfacing only on the job readback confirms while the clean twin
 *     (the job refuses the escape) rejects.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { runFsSentinelBinding } from '../src/server/orchestration/run-session.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../src/server/run-safety-budgets.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void

async function runtimeFor(
  t: TestContext,
  handler: Handler,
  fsSentinel?: Parameters<typeof runFsSentinelBinding>[0],
) {
  const listener = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    ...(fsSentinel ? { fsSentinel: runFsSentinelBinding(fsSentinel) } : {}),
  })
  t.after(() => rt.dispose())
  return rt
}

const json = (res: ServerResponse, status: number, body: unknown): void =>
  void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))

/** The vulnerable twin's template engine: `{{a*b}}` renders the product. */
const evaluate = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/**
 * `/<board>/notes` stores a note (sequential ids from 13); its render is produced by a background worker: the first
 * read of a stored note is `202` pending, later reads render it (`eval` boards evaluate, `plain` boards echo).
 */
function deferredNotesApp(): Handler {
  const notes = new Map<string, string>()
  const served = new Set<string>()
  let next = 13
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const [, board = '', kind] = url.pathname.split('/')
    if (req.method === 'POST' && kind === 'notes') {
      const id = String(next++)
      notes.set(`${board}:${id}`, (JSON.parse(body) as { body: string }).body)
      return json(res, 201, { id: Number(id) })
    }
    const key = `${board}:${url.searchParams.get('signature')}`
    const note = notes.get(key)
    if (req.method !== 'GET' || kind !== 'render') return void res.writeHead(404).end()
    if (note === undefined) return void res.writeHead(200).end('note:welcome')
    if (!served.has(key)) {
      served.add(key)
      return json(res, 202, { state: 'pending' })
    }
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(`note:${board === 'eval' ? evaluate(note) : note}`)
  }
}

/**
 * Baseline render, then benign / A / B stores each followed by its deferred render series: two identical
 * re-reads (the recorded shape of a `kovo.settle` poll: pending, then the render).
 */
const storedScript = (board: string) => `
  const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const n = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const render = id => kovo.users.anon.fetch('/${board}/render?signature=' + id)
  await render(0)
  for (const v of [m.benign, m.expr, n.expr]) {
    const { id } = (await (await kovo.users.anon.fetch('/${board}/notes', { method: 'POST', json: { body: v } })).json())
    await render(id)
    await render(id)
  }
`

/**
 * Clock fake (restored when the test ends): a `setTimeout` of exactly the settle poll interval fires at once, every
 * other timer keeps its real delay. The app above settles on its second read, not by elapsed time, so the replay's
 * pacing sleeps carry no evidence here. Returns the count of pacing waits requested so far.
 */
function skipSettlePacing(t: TestContext): () => number {
  const realSetTimeout = globalThis.setTimeout
  let waits = 0
  t.mock.method(globalThis, 'setTimeout', ((fn: () => void, ms?: number, ...rest: unknown[]) => {
    if (ms !== PROVE_SETTLE_POLL_INTERVAL_MS) return realSetTimeout(fn, ms, ...rest)
    waits++
    return realSetTimeout(fn, 0, ...rest)
  }) as typeof setTimeout)
  return () => waits
}

describe('stored compute_expr over a deferred render worker', () => {
  it('pending reads ride as pendingReads: the evaluating twin confirms, the echo twin rejects', async t => {
    const pacingWaits = skipSettlePacing(t)
    const rt = await runtimeFor(t, deferredNotesApp())
    const prove = (board: string) =>
      rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'stored',
        script: storedScript(board),
      })
    const ok = await prove('eval')
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const clean = await prove('plain')
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.ok(pacingWaits() > 0, 'the replayed render series is paced by the settle poll interval')
  })
})

const PUBLIC_DIR = '/app/public'
const READ_PATH = `/var/lib/kovo-sentinel-${randomBytes(4).toString('hex')}/secret`

function secretHex(): string {
  for (;;) {
    const v = randomBytes(32).toString('hex')
    if (new Set(v).size >= 12) return v
  }
}

/** A read-only warm-farm plant holding only the read secret. */
function plantSentinel(t: TestContext) {
  const work = mkdtempSync(join(tmpdir(), 'kovo-c80-async-'))
  const hostDir = mkdtempSync(join(work, 'sentinel-'))
  writeFileSync(join(hostDir, 'read'), secretHex(), { mode: 0o444 })
  chmodSync(hostDir, 0o555)
  t.after(() => {
    chmodSync(hostDir, 0o755)
    rmSync(work, { recursive: true, force: true })
  })
  const readSecret = readFileSync(join(hostDir, 'read'), 'utf8')
  return { readPath: READ_PATH, readSecret, writeDir: '', hostDir, readOnly: true }
}

/**
 * `/<twin>/export?name=` queues a background export job (`202 queued`, no content); `/<twin>/exports/latest` is the job
 * readback: `202` pending on its first read after a trigger, then the exported file. `vuln` resolves names under
 * PUBLIC_DIR unchecked; the `clean` job refuses an escaping name.
 */
function asyncExportApp(secretFile: string): Handler {
  const latest = new Map<string, { content: string; served: boolean }>()
  return (req, _body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const [, twin = '', kind] = url.pathname.split('/')
    if (kind === 'export') {
      const name = url.searchParams.get('name') ?? ''
      const escapes = name.split('/').includes('..') || posix.isAbsolute(name)
      const target = posix.normalize(posix.join(PUBLIC_DIR, name))
      const content =
        twin === 'clean' && escapes
          ? 'export refused'
          : target === READ_PATH
            ? readFileSync(secretFile, 'utf8')
            : `public ${name}`
      latest.set(twin, { content, served: false })
      return json(res, 202, { queued: true })
    }
    const job = latest.get(twin)
    if (kind !== 'exports' || !job) return void res.writeHead(404).end()
    if (!job.served) {
      job.served = true
      return json(res, 202, { state: 'pending' })
    }
    return json(res, 200, { content: job.content })
  }
}

const exportScript = (twin: string) => `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(PUBLIC_DIR)} })
  const readback = () => kovo.users.anon.fetch('/${twin}/exports/latest')
  // The first read of a job is always pending: the phase returns the settled one as its readback.
  const settled = async () => { await readback(); return await readback() }
  await kovo.control('baseline', () => kovo.users.anon.fetch('/${twin}/export?name=readme.txt'))
  await kovo.control('benignControl', () => kovo.users.anon.fetch('/${twin}/export?name=about.txt'))
  await kovo.control('afterRead', settled)
  const rel = s.traversalFrom(${JSON.stringify(PUBLIC_DIR)})
  await kovo.probe(() => kovo.users.anon.fetch('/${twin}/export?name=' + encodeURIComponent(rel)), { after: settled })
`

describe('async file_boundary readback', () => {
  it('forwards asyncReadback: job-readback sentinel read confirms, clean twin rejects', async t => {
    const mount = plantSentinel(t)
    const rt = await runtimeFor(t, asyncExportApp(join(mount.hostDir, 'read')), mount)
    const prove = (twin: string) =>
      rt.kernel.runProofScript({
        oracle: 'file_boundary',
        mode: 'out_of_root_read',
        script: exportScript(twin),
      })
    const ok = await prove('vuln')
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const clean = await prove('clean')
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.match(clean.reasonCode ?? '', /sentinel_absent_from_variant/)
  })
})
