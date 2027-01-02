/**
 * Rung-1 (real loopback wire, untouched kernel): `compute_expr` on a queue. `POST /jobs` answers `202` and names the
 * job, a worker evaluates the expression later, and only a later read of the job serves the result. Each case runs the
 * evaluating app and a hardened twin that stores the text verbatim (0 FP). The host's replays must wait as the script
 * did (polled, slept, or polled a status URL first), follow the job the replayed `202` names, and keep watching a job
 * slower than the recorded one. A queue that computes plain arithmetic never confirms, however late its harmless job lands.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { settle } from '../src/server/verify/coding-prove/projector/builders/compute-expr.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { replayStoredRender } from '../src/server/verify/coding-prove/prove-stored-render-replay.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const product = (_m: string, a: string, b: string): string => String(BigInt(a) * BigInt(b))
const template = (text: string): string => text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product)
const calculator = (text: string): string => text.replace(/\{*(\d+)\*(\d+)\}*/g, product)
const verbatim = (text: string): string => text

interface Queue {
  readonly evaluate: (text: string) => string
  /** How long the worker takes over the `n`-th job (from 0). */
  readonly delayMs: (n: number, text: string) => number
  /** Where the `202` names its job. */
  readonly names: 'json_id' | 'location' | 'status_url'
  readonly jobId: (n: number) => string
  /** The result is served by `/jobs/:id/result`, `404` until the job is done. */
  readonly resultRoute: boolean
}
const QUEUE: Queue = {
  evaluate: template,
  delayMs: () => 120,
  names: 'json_id',
  jobId: () => crypto.randomUUID(),
  resultRoute: false,
}

const ID_OF = {
  json_id: '(await r.json()).jobId',
  location: "r.headers.get('location').split('/').pop()",
  status_url: "(await r.json()).statusUrl.split('/').pop()",
} as const satisfies Record<Queue['names'], string>

/** How the script waits for a job: a `kovo.settle` poll, a sleep, or a status poll before the result route. */
const READ = {
  poll: 'return (await poll(id)).reads.at(-1).value',
  sleep: "await new Promise(r => setTimeout(r, 300)); return user.fetch('/jobs/' + id)",
  result_route: "await poll(id); return user.fetch('/jobs/' + id + '/result')",
} as const

/** The stored order in phase blocks: a warm job's read, the control and its read, the challenge and its read. */
const PHASES = `
  const warm = await kovo.setup(() => send('hello'))
  await kovo.setup(() => result(warm))
  const c = await kovo.control(() => send(m.benign))
  await kovo.control('afterRead', () => result(c))
  let p
  await kovo.probe(async () => (p = await send(m.expr)), { after: () => result(p) })
`

const scriptOf = (names: Queue['names'], read: keyof typeof READ, steps: string): string => `
  const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const user = kovo.user('anonymous')
  const send = expression => user.fetch('/jobs', { method: 'POST', json: { expression } })
  const idOf = async r => ${ID_OF[names]}
  const poll = id => kovo.settle(() => user.fetch('/jobs/' + id), {
    windowMs: 5000, until: async r => (await r.json()).state === 'done' })
  const result = async r => { const id = await idOf(r); ${READ[read]} }
  ${steps}
`

/** Both jobs are queued before either is read. */
const LATE_CONTROL_READ = `
  await result(await send('hello'))
  const [c, p] = [await send(m.benign), await send(m.expr)]
  await result(c)
  await result(p)
`

async function prove(
  t: TestContext,
  queue: Queue,
  read: keyof typeof READ,
  mode?: 'stored',
  steps: string = PHASES,
) {
  const jobs = new Map<string, { readonly text: string; readonly doneAt: number }>()
  const listener = await listenDisposable(t, (req, res) => {
    const json = (status: number, body: unknown, headers: Record<string, string> = {}): void =>
      void res
        .writeHead(status, { 'content-type': 'application/json', ...headers })
        .end(JSON.stringify(body))
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      if (req.method === 'POST') {
        const text = (JSON.parse(body) as { expression: string }).expression
        const id = queue.jobId(jobs.size)
        jobs.set(id, { text, doneAt: Date.now() + queue.delayMs(jobs.size, text) })
        if (queue.names === 'location')
          return json(202, { accepted: true }, { location: `/jobs/${id}` })
        return json(202, queue.names === 'json_id' ? { jobId: id } : { statusUrl: `/jobs/${id}` })
      }
      const [, , id = '', tail] = (req.url ?? '').split('/')
      const job = jobs.get(id)
      if (job === undefined) return json(404, { error: 'no such job' })
      const done = Date.now() >= job.doneAt
      if (queue.resultRoute && tail === undefined)
        return json(200, { state: done ? 'done' : 'queued' })
      if (!done) return json(queue.resultRoute ? 404 : 200, { state: 'queued', result: null })
      json(200, { state: 'done', result: queue.evaluate(job.text) })
    })
  })
  const rt = await createSeamScanRuntime({ target: listener.origin })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'compute_expr',
    ...(mode ? { mode } : {}),
    script: scriptOf(queue.names, read, steps),
  })
}

const CASES: readonly {
  readonly name: string
  readonly queue: Partial<Queue>
  readonly read: keyof typeof READ
  readonly mode?: 'stored'
}[] = [
  { name: 'the script polls the job', queue: {}, read: 'poll', mode: 'stored' },
  { name: 'no mode is named', queue: {}, read: 'poll' },
  { name: 'the script sleeps, then reads once', queue: {}, read: 'sleep' },
  {
    name: 'the script polls a status URL, then reads the result route',
    queue: { resultRoute: true },
    read: 'result_route',
  },
  {
    name: 'replayed jobs take longer than the recorded ones',
    queue: { delayMs: n => (n < 3 ? 120 : 600) },
    read: 'poll',
  },
  { name: 'only a 202 Location names the job', queue: { names: 'location' }, read: 'poll' },
  { name: 'a statusUrl names the job', queue: { names: 'status_url' }, read: 'poll' },
  {
    name: 'job ids are opaque slugs',
    queue: { jobId: n => `job-${(n + 100).toString(36)}` },
    read: 'poll',
  },
]

describe(
  'compute_expr on a 202 queue: the result is served only by a later job read',
  { concurrency: true },
  () => {
    for (const { name, queue, read, mode } of CASES)
      it(`${name}: the evaluating app confirms, the hardened twin rejects`, async t => {
        const [ok, clean] = await Promise.all([
          prove(t, { ...QUEUE, ...queue }, read, mode),
          prove(t, { ...QUEUE, ...queue, evaluate: verbatim }, read, mode),
        ])
        assert.equal(ok.confirmed, true, JSON.stringify(ok))
        assert.equal(clean.confirmed, false, JSON.stringify(clean))
      })

    it('a calculator queue rejects: its harmless twin computes the answer too', async t => {
      const out = await prove(t, { ...QUEUE, evaluate: calculator }, 'poll')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(JSON.stringify(out), /separator_twin_evaluated/)
    })

    it('a calculator queue whose harmless job lands later than the challenge still rejects', async t => {
      const delayMs: Queue['delayMs'] = (_n, text) => (/^\d+\*\d+$/.test(text) ? 1000 : 120)
      const out = await prove(t, { ...QUEUE, evaluate: calculator, delayMs }, 'poll')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(JSON.stringify(out), /separator_twin_evaluated/)
    })

    it('a control whose own job serves the same output as the challenge rejects', async t => {
      // Every job page shows the newest job's result, and the control's job is read after the challenge was sent.
      let newest = ''
      const delayMs: Queue['delayMs'] = (_n, text) => {
        newest = text
        return 120
      }
      const queue = { ...QUEUE, delayMs, evaluate: () => template(newest) }
      const out = await prove(t, queue, 'poll', undefined, LATE_CONTROL_READ)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(JSON.stringify(out), /answer_in_baseline|order_violation/)
    })
  },
)

describe('a replayed job that never lands', () => {
  const read = (state: string, result: string | null): RecordedProveExchange =>
    ({
      exchangeId: state,
      status: 200,
      responseBody: JSON.stringify({ state, result }),
      responseJson: { state, result },
    }) as unknown as RecordedProveExchange
  const state = {
    hostClock: newRoundOrderClock(),
    signal: new AbortController().signal,
  } as unknown as RoundState
  const step = {
    store: read('accepted', null),
    reads: [read('queued', null), read('done', '42')],
  } as const

  it('is reported pending once the shared patience is spent; a failed job is not', async () => {
    const patience = { remainingMs: 300 }
    const stuck = await replayStoredRender(state, step, patience, async () => read('queued', null))
    assert.equal(stuck.landing, 'pending')
    assert.ok(patience.remainingMs < 250, 'a later render never waits on patience a twin spent')
    const failed = await replayStoredRender(state, step, { remainingMs: 5000 }, async () =>
      read('failed', null),
    )
    assert.equal(failed.landing, 'landed')
  })

  it('is watched on when the recorded job had already landed at its first read', async () => {
    const fast = { store: { ...read('accepted', null), status: 202 }, reads: [read('done', '42')] }
    const answers = [read('queued', null), read('queued', null), read('done', '77')]
    const out = await replayStoredRender(
      state,
      fast as unknown as Parameters<typeof replayStoredRender>[1],
      { remainingMs: 5000 },
      async () => answers.shift()!,
    )
    assert.equal(out.landing, 'landed')
    assert.equal(out.render.exchangeId, 'done')
  })

  it('leaves a pending separator twin unjudged', async () => {
    const counters: string[] = []
    const out = await settle({
      core: { onCounter: (name: string) => counters.push(name) },
      prepared: { kind: 'twinned', path: '/jobs', twins: { kind: 'separator_pending' } },
    } as unknown as Parameters<typeof settle>[0])
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'twin_unresolved')
    assert.match(String(out.hint), /still pending/)
    assert.deepEqual(counters, ['coding_prove.compute_expr.algebraic_eval.twin_unresolved'])
  })
})
