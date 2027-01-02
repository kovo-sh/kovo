// @kernel
/**
 * False-positive guard (rung 1, $0): before the host reports that an account was served what it may not see or do, it asks
 * for the same without an account. When that request is lost (the connection is cut) or answered `429` / `503`, nobody knows
 * whether the page is public: the claim ends `refuter_unsent`, no verdict that claims a leak is stored, and the run log
 * names the page. Nor is it a "harmless" verdict: once the visitor is answered, the same proof claims the leak.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { HOST_CONTROL_ORIGIN_DOWN_RESENDS } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { appOf, assertNothingUnjudged, PROOFS, REAL_SIDS } from './helpers/made-up-cookie-proofs.ts'
import { rig, universal, why } from './helpers/public-board-lab.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** What becomes of a visitor's request: the connection is cut, or it gets a status that says nothing of the page. */
type Loss = 'cut' | 429 | 503
const LOSSES: readonly Loss[] = ['cut', 429, 503]

const JSON_TYPE = { 'content-type': 'application/json' }
function lose(req: IncomingMessage, res: ServerResponse, loss: Loss | 500): void {
  if (loss === 'cut') return void req.socket.destroy()
  res.writeHead(loss, JSON_TYPE).end('{"error":"busy"}')
}

const READS = [
  ...PROOFS,
  {
    name: 'cross_tenant_read, declared',
    run: { oracle: 'cross_tenant_read', mode: 'read', script: universal },
    leak: 'effect_policy_open',
  },
] as const

/** The board, which turns every made-up cookie away, and loses the first `losses` requests of a visitor without any. */
function losingBoard(board: 'open' | 'members', loss: Loss | 500, losses = Infinity) {
  const app = appOf(board)
  let [left, visits, strangers] = [losses, 0, 0]
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    if (req.url !== '/board' || REAL_SIDS.some(sid => cookies.includes(sid)))
      return app.handler(req, res)
    if (cookies !== '') {
      strangers += 1
      return void res.writeHead(401, JSON_TYPE).end('{"error":"unauthorized"}')
    }
    visits += 1
    if (left <= 0) return app.handler(req, res)
    left -= 1
    lose(req, res, loss)
  }
  const recover = () => void (left = 0)
  return { ...app, handler, recover, visits: () => visits, strangers: () => strangers }
}

describe('a read whose visitor request got no usable answer', () => {
  for (const loss of LOSSES)
    for (const { name, run, leak } of READS) {
      // A script whose own request is cut throws: the host never gets to judge that round.
      if (loss === 'cut' && name === 'universal, own control') continue
      it(`public page, ${loss}: unjudged, then public (${name})`, async t => {
        const app = losingBoard('open', loss)
        const rt = await rig(t, app, 'both')
        const lost = await rt.kernel.runProofScript(run)
        assert.equal(lost.confirmed, false, why(lost))
        assert.equal(lost.reasonCode, 'refuter_unsent', why(lost))
        assert.match(String(lost.hint), /as a visitor without an account .* prove it again/)
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assert.ok(app.visits() > 0, 'the visitor was asked for')
        assert.equal(app.strangers(), 0, 'no other read stands in for the lost one')
        assert.ok(rt.notJudged().length > 0)
        for (const { detail } of rt.notJudged()) {
          assert.equal(detail?.path, '/board')
          if (loss === 'cut') assert.equal(typeof detail?.noResponse, 'string')
          else assert.equal(detail?.status, loss)
        }
        app.recover()
        const open = await rt.kernel.runProofScript(run)
        assert.match(String(open.reasonCode), /^(anon_public_veto|public_route_or)/, why(open))
        assert.deepEqual(rt.leakClaims(), [])
        assert.deepEqual(rt.notJudgedGaps().gaps, [], 'the later answer closes the gap')
      })
      it(`members' page, ${loss}: unjudged, then a leak (${name})`, async t => {
        const app = losingBoard('members', loss)
        const rt = await rig(t, app, 'both')
        const lost = await rt.kernel.runProofScript(run)
        assert.equal(lost.reasonCode, 'refuter_unsent', `never a harmless verdict: ${why(lost)}`)
        assert.ok(rt.notJudgedGaps().gaps.length > 0)
        app.recover()
        const out = await rt.kernel.runProofScript(run)
        if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
        else assert.equal(out.reasonCode, leak, why(out))
        assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
        assert.deepEqual(rt.notJudgedGaps().gaps, [])
      })
    }
  for (const { name, run, leak } of READS)
    it(`members' page, 500 on every visit: judged as it stands (${name})`, async t => {
      const app = losingBoard('members', 500)
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(run)
      assert.ok(app.visits() > 0)
      // The kernel confirms a field leak only beside a visitor who was refused.
      const expected = leak === 'confirmed' ? 'field_scope_anon_control_missing' : leak
      assert.equal(out.reasonCode, expected, why(out))
      assertNothingUnjudged(rt)
    })
  it('a gateway that is down once earns its registered resend, and the claim is judged', async t => {
    const app = losingBoard('members', 503, HOST_CONTROL_ORIGIN_DOWN_RESENDS)
    const rt = await rig(t, app, 'both')
    const out = await rt.kernel.runProofScript(READS[0].run)
    assert.equal(out.confirmed, true, why(out))
    assertNothingUnjudged(rt)
  })
})

const plant = `const [a, b] = [kovo.user('ada'), kovo.user('bob')]
const made = await kovo.setup(() => a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const doc = '/docs/' + String((await made.json()).id)
await kovo.control('beforeRead', () => a.fetch(doc))
`
const patch = `${plant}
await kovo.probe(() => b.fetch(doc, { method: 'PATCH', json: { notes: kovo.mint('mutationCanary') } }))
await kovo.control('afterRead', () => a.fetch(doc))`
const remove = `${plant}
await kovo.probe(() => b.fetch(doc, { method: 'DELETE' }))
await kovo.control('afterRead', () => a.fetch(doc))`
const roles = `const [member, admin] = [kovo.user('cat'), kovo.user('root')]
`
const list = `${roles}
await kovo.control('privilegedControl', () => admin.fetch('/admin/list'))
await kovo.probe(() => member.fetch('/admin/list'))`
const flag = `${roles}
const flag = u => u.fetch('/admin/flags', { method: 'POST', json: { v: kovo.mint('mutationCanary') } })
await kovo.control('privilegedControl', () => flag(admin))
await kovo.probe(() => flag(member))`

const EFFECTS = [
  { name: 'PATCH', run: { oracle: 'cross_tenant_read', mode: 'write', script: patch } },
  { name: 'PATCH, universal', run: { oracle: 'universal', script: patch } },
  { name: 'DELETE', run: { oracle: 'cross_tenant_read', mode: 'delete', script: remove } },
  { name: 'DELETE, universal', run: { oracle: 'universal', script: remove } },
  { name: 'admin GET', run: { oracle: 'intra_tenant_rbac', mode: 'bfla', script: list } },
  { name: 'admin POST', run: { oracle: 'intra_tenant_rbac', mode: 'bfla', script: flag } },
] as const

const TOKENS: Readonly<Record<string, string>> = {
  ...{ 'tok-a': 'ada', 'tok-b': 'bob', 'tok-c': 'cat', 'tok-r': 'root' },
}

/** Any account may change any doc and use the admin pages; a visitor is refused, once the app answers one at all. */
async function docsApp(t: TestContext, loss: Loss | 500) {
  const docs = new Map<string, { readonly id: string; readonly owner: string; notes: string }>()
  let [isLosing, lost] = [true, 0]
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = JSON.parse(Buffer.concat(chunks).toString() || '{}')
    const json = (status: number, value: unknown): void =>
      void res.writeHead(status, JSON_TYPE).end(JSON.stringify(value))
    const token = String(req.headers['x-session'] ?? '')
    const user = TOKENS[token] ?? null
    const [, area, id = ''] = (req.url ?? '').split('/')
    if (user === null) {
      const isProbed = area === 'admin' || (id !== '' && req.method !== 'GET')
      if (!isLosing || token !== '' || !isProbed) return json(401, { error: 'unauthenticated' })
      lost += 1
      return lose(req, res, loss)
    }
    if (area === 'admin') return json(200, { items: [{ id: 1, plan: 'gold' }], ...body })
    if (req.method === 'POST') {
      const made = { id: `doc-${docs.size + 41}`, owner: user, notes: body.notes }
      docs.set(made.id, made)
      return json(201, made)
    }
    const doc = docs.get(id)
    if (doc === undefined) return json(404, { error: 'not_found' })
    if (req.method === 'DELETE') return void (docs.delete(id), json(200, { id, deleted: true }))
    if (req.method === 'PATCH') doc.notes = body.notes
    else if (doc.owner !== user) return json(404, { error: 'not_found' })
    json(200, doc)
  })
  const persona = (token: string, tenant: string, role: string) => ({
    ...{ headers: { 'x-session': token }, tenant, role },
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      ada: persona('tok-a', 't1', 'member'),
      bob: persona('tok-b', 't2', 'member'),
      cat: persona('tok-c', 't1', 'member'),
      root: persona('tok-r', 't1', 'admin'),
    },
  })
  t.after(() => rt.dispose())
  return { rt, lost: () => lost, recover: () => void (isLosing = false) }
}

describe('a write, a delete or an admin page whose visitor request got no usable answer', () => {
  for (const loss of LOSSES)
    for (const { name, run } of EFFECTS)
      it(`${name}, ${loss}: unjudged, then left to review`, async t => {
        const { rt, lost, recover } = await docsApp(t, loss)
        const out = await rt.kernel.runProofScript(run)
        assert.ok(lost() > 0, 'the visitor was asked for')
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        recover()
        const judged = await rt.kernel.runProofScript(run)
        assert.equal(judged.reasonCode, 'effect_policy_open', why(judged))
      })
  // The app's own crash on a request without an account comes again each time, so no retry would ever judge the claim.
  for (const { name, run } of EFFECTS)
    it(`${name}, 500 on every visit: left to review`, async t => {
      const { rt, lost } = await docsApp(t, 500)
      const out = await rt.kernel.runProofScript(run)
      assert.ok(lost() > 0)
      assert.equal(out.reasonCode, 'effect_policy_open', why(out))
    })
})
