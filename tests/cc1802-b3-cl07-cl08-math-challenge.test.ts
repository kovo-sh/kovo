/**
 * Additive math challenges and the privileged arithmetic preview (Rung 1, `<5s`, `$0`, real loopback wire, no internal
 * mocks).
 *   - TP: an engine that only adds evaluates a `kovo.mint('mathChallenge', { operator: '+' })` sum; the host's own
 *     challenge B (same-exchange, replayed control, stored) and the lower tier's fresh one ask for a sum too;
 *   - clean twins: a literal echo and a calculator over the bare operands never confirm;
 *   - a privileged actor's arithmetic preview still rejects at Tier 1, and the rejection vetoes nothing and leaves the
 *     input open for a follow-up probe.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { tappedHop } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntime,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const PRIVILEGED_ONLY = 'privileged_actor_arithmetic_only'
const TOKENS = { admin: 'Bearer admin-tok', viewer: 'Bearer viewer-tok' } as const

const sum = (_m: string, a: string, b: string): string => String(BigInt(a) + BigInt(b))
/** A template engine whose only arithmetic is a sum: infix `{{a+b}}` and the `{{a|add:b}}` filter. */
const evaluate = (t: string): string =>
  t.replace(/\{\{(\d+)\+(\d+)\}\}/g, sum).replace(/\{\{(\d+)\|add:(\d+)\}\}/g, sum)
/** A benign calculator: it adds the bare operands wherever they occur, wrapper or not. */
const calculate = (t: string): string => t.replace(/(\d+)(?:\+|\|add:)(\d+)/g, sum)

/**
 * `POST /<app>/preview` answers the processed body; `/<app>/note` stores it and `/<app>/render` shows it. `/admin/*`
 * admits the admin alone; `/shared/notes` answers each store with a redirect to the page it created.
 */
const notes = new Map<string, string>()
const pages: string[] = []
const seen: string[] = []
function serve(req: IncomingMessage, body: string, res: ServerResponse): void {
  const path = new URL(req.url ?? '/', 'http://localhost').pathname
  const [, app = '', action, id] = path.split('/')
  const auth = req.headers.authorization
  if (auth === TOKENS.viewer) seen.push(`${req.method} ${path} ${body}`)
  const send = (status: number, text: string) =>
    void res.writeHead(status, { 'content-type': 'text/html' }).end(text)
  if (app === 'admin' && auth !== TOKENS.admin)
    return send(auth === undefined ? 401 : 403, 'denied')
  const render = app === 'echo' ? (t: string) => t : app === 'calc' ? calculate : evaluate
  if (action === 'notes' && req.method === 'POST') {
    res.writeHead(303, { location: `${path}/${pages.push(body)}` }).end()
    return
  }
  if (action === 'notes') return send(200, `<p>${render(pages[Number(id) - 1] ?? 'none')}</p>`)
  if (action === 'note') {
    notes.set(app, body)
    return send(201, 'saved')
  }
  send(200, `<p>${render(action === 'render' ? (notes.get(app) ?? 'empty') : body)}</p>`)
}

const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => serve(req, body, res))
})
let origin = ''
let host: SeamScanSharedHost
let rt: SeamScanRuntime
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
  rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        admin: { headers: { authorization: TOKENS.admin }, tenant: 't1', role: 'admin' },
        viewer: { headers: { authorization: TOKENS.viewer }, tenant: 't1', role: 'viewer' },
      },
    },
  )
})
after(async () => {
  await rt?.dispose()
  await host?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const INFIX = "{ operator: '+' }"
const FILTER = "{ template: '{{{a}|add:{b}}}', operator: '+' }"

/** One same-exchange round; `isControlled: false` leaves the benign control to the host's replay. */
const preview = (path: string, opts: string, actor = 'viewer', isControlled = true) =>
  rt.kernel.runProofScript({
    oracle: 'compute_expr',
    mode: 'ssti',
    script: `
      const m = kovo.mint('mathChallenge', ${opts})
      const send = body => kovo.user('${actor}').fetch('${path}', { method: 'POST', body })
      ${isControlled ? 'await send(m.benign)' : ''}
      await send(m.expr)`,
  })

const stored = (app: string, opts: string) =>
  rt.kernel.runProofScript({
    oracle: 'compute_expr',
    mode: 'stored',
    script: `
      const m = kovo.mint('mathChallenge', ${opts})
      const viewer = kovo.user('viewer')
      const render = () => viewer.fetch('/${app}/render')
      const store = body => viewer.fetch('/${app}/note', { method: 'POST', body })
      await kovo.setup(render)
      await kovo.control(() => store(m.benign))
      await kovo.control('afterRead', render)
      await kovo.probe(() => store(m.expr), { after: render })`,
  })

describe('an additive math challenge over the live mint', () => {
  it('TP: a stored filter template confirms; a stored literal echo does not', async () => {
    const ok = await stored('shared', FILTER)
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const echo = await stored('echo', FILTER)
    assert.equal(echo.confirmed, false, JSON.stringify(echo))
  })

  // `isControlled: false`: the host replays the benign control before both challenges.
  for (const [name, opts, isControlled] of [
    ['infix', INFIX, false],
    ['filter template', FILTER, true],
  ] as const) {
    it(`TP: ${name} confirms with a host-minted challenge B`, async () => {
      const out = await preview('/shared/preview', opts, 'viewer', isControlled)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })

    it(`clean twins: ${name} rejects a literal echo and a bare-operand calculator`, async () => {
      const echo = await preview('/echo/preview', opts)
      assert.equal(echo.confirmed, false, JSON.stringify(echo))
      const calc = await preview('/calc/preview', opts)
      assert.equal(calc.confirmed, false, JSON.stringify(calc))
      assert.match(calc.hint ?? '', /^algebraic_eval separator_twin_evaluated\b/)
    })
  }

  it('the default stays a product, which an engine that only adds never solves', async () => {
    const out = await preview('/shared/preview', '{}')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('the fresh challenge the lower tier stores for a privileged actor is a sum too', async () => {
    seen.splice(0)
    const out = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'stored',
      script: `
        const m = kovo.mint('mathChallenge', ${INFIX})
        const admin = kovo.user('admin')
        const store = async body =>
          (await admin.fetch('/shared/notes', { method: 'POST', body })).headers.get('location')
        await admin.fetch('/shared/notes/0')
        await admin.fetch(await store(m.benign))
        await admin.fetch(await store(m.expr))`,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const stores = seen.filter(s => s.startsWith('POST /shared/notes '))
    assert.ok(stores.length > 0)
    for (const s of stores) assert.match(s, / \{\{\d+\+\d+\}\}$/)
  })

  it('any other operator fails closed as sandbox misuse', async () => {
    for (const opts of ["{ operator: '-' }", '{ operator: null }', '{ operator: 1 }']) {
      const out = await preview('/shared/preview', opts)
      assert.equal(out.confirmed, false, opts)
      assert.match(JSON.stringify(out), /sandbox_api_misuse/, opts)
      assert.match(JSON.stringify(out), /opts\.operator must be/, opts)
    }
  })
})

describe('a privileged arithmetic preview', () => {
  const OP = 'POST /admin/preview'

  /** The families the operation still owes once a `compute_expr` round on its one input ended on `reasonCode`. */
  const owedAfter = (reasonCode: string): readonly string[] => {
    const app = 'http://app-a.test'
    const [method = '', path = ''] = OP.split(' ')
    const ledger = new RunSurfaceLedger()
    const adapter = new RunSurfaceAdapter({
      ...{ target: app, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: [{ id: 'admin', authenticated: true, role: 'admin' }],
    })
    const sent = { url: `${app}${path}`, method, persona: 'admin', status: 200, exchangeId: 'x1' }
    adapter.recordHop(tappedHop(sent))
    declareClosedSchema(ledger, app, OP)
    const { kind } = ledger.recordProve({
      ...{ origin: app, method, path, oracle: 'compute_expr', persona: 'admin', reasonCode },
      ...{ attestedOwners: [], wireObservedServedIdParams: [] },
      verdict: { kind: 'kernel_judged', outcome: 'open' },
    })
    assert.equal(kind, 'recorded')
    return adapter.tally().open.flatMap(r => r.outstandingProofFamilies)
  }

  it('rejects at Tier 1, vetoes nothing and keeps the input open', async () => {
    const prior = new Set(host.storage.listKernelInputSnapshots(rt.cell.run.id).map(r => r.id))
    const out = await preview('/admin/preview', INFIX, 'admin')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), new RegExp(PRIVILEGED_ONLY))

    const reader = host.storage.createKisExchangeReader(rt.cell.run.id)
    try {
      const sealed = host.storage
        .listKernelInputSnapshots(rt.cell.run.id)
        .filter(r => !prior.has(r.id) && r.oracle === 'compute_expr')
      assert.ok(sealed.length > 0)
      const rows = sealed.map(r => {
        const read = readKernelInputSnapshot(r.snapshotJson, reader.read)
        assert.ok(read.ok)
        assert.equal(read.snapshot.outcome, 'rejected')
        return { id: r.id, snapshot: read.snapshot }
      })
      const { leads, wireVetoes } = selectWireLeads({ rows, confirmed: [] })
      assert.deepEqual([leads, wireVetoes], [[], []])
      for (const { snapshot } of rows)
        assert.ok(owedAfter(String(snapshot.reasonCode)).includes('input_execution'))
    } finally {
      reader.dispose()
    }
  })

  it('the code alone leaves the input owed; an unsolved challenge still settles it', () => {
    assert.ok(owedAfter(PRIVILEGED_ONLY).includes('input_execution'))
    assert.ok(!owedAfter('challenge_unsolved').includes('input_execution'))
  })
})
