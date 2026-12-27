/**
 * Credentialed tenancy reads inside one settlement pass (Rung 1: <5s, $0, real 127.0.0.1 app -> production seam runtime
 * -> prove host -> untouched kernel). None confirms without a refusal of the same operation:
 *   - a redirect create's page, a private record or a shared board, is an open policy and costs one create (0 FP);
 *   - a listing is an open policy whether or not another tenant is denied it (0 FP);
 *   - an open read never counts beside a confirming oracle of the universal set.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { createSeamScanRuntime } from '../helpers/seam-scan-runtime.ts'

const PERSONAS = {
  admin: { cookies: { sid: 'sid-admin-77aa01c3d2' }, tenant: 'acme', role: 'admin' },
  ada: { cookies: { sid: 'sid-ada-2b8f61d0c4' }, tenant: 'acme', role: 'member' },
  bo: { cookies: { sid: 'sid-bo-91e3a75f02' }, tenant: 'beta', role: 'member' },
  cy: { cookies: { sid: 'sid-cy-5d07c4be19' }, tenant: 'gamma', role: 'member' },
} as const
type Actor = keyof typeof PERSONAS
const ACTORS = Object.keys(PERSONAS) as Actor[]

const BASE = '/area/model'
const ADD = `${BASE}/add/`
const LISTING = '/area/entries'
/** Entry `n`'s own server-minted parent: its listing addresses the parent as an exact path segment. */
const mediaOf = (n: number): string => `3f9c2a7e-5b14-4d8e-9a61-c07e2b4d8f${10 + n}`
const pageOf = (id: string): string => `${BASE}/${id}/change/`

/**
 * `record`: every create lands on its own page beside the `add/` nav (one record per id); `sharded_board`: each create
 * lands on its own board listing a distinct sibling; `shared_board`: every create lands on the one board.
 */
type Pages = 'record' | 'sharded_board' | 'shared_board'
interface AppTwin {
  readonly pages: Pages
  /** The tenants both entry listings answer `403`. */
  readonly listingDenies: readonly string[]
  /** A record page evaluates the `{{a*b}}` its `total` parameter carries, else prints it verbatim. */
  readonly evaluatesTotal: boolean
}
const TWIN: AppTwin = { pages: 'record', listingDenies: [], evaluatesTotal: false }

async function startApp(t: TestContext, twin: AppTwin) {
  const hits: string[] = []
  const bodies: string[] = []
  const board = (n: number): string => {
    const li = (i: number) => `<li><a href="${pageOf(`${900 + i}`)}">${bodies[i]}</a></li>`
    return `<ul>${twin.pages === 'shared_board' ? bodies.map((_, i) => li(i)).join('') : li(n)}</ul>`
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const cookie = String(req.headers.cookie ?? '')
      const who = ACTORS.find(a => cookie.includes(PERSONAS[a].cookies.sid))
      const { pathname: path, searchParams } = new URL(req.url ?? '/', 'http://loopback')
      const reply = (status: number, body: string, headers: Record<string, string> = {}) => {
        hits.push(`${who ?? 'anon'} ${req.method} ${path} ${status}`)
        const type = path.endsWith('/entries') ? 'application/json' : 'text/html; charset=utf-8'
        res.writeHead(status, { 'content-type': type, ...headers })
        res.end(body)
      }
      if (who === undefined) return reply(401, '<p>Sign in</p>')
      const parent = bodies.findIndex((_, i) => path === `/area/media/${mediaOf(i)}/entries`)
      if (path === LISTING || parent >= 0) {
        const entry = (notes: string, i: number) => ({ id: 41 + i, media_id: mediaOf(i), notes })
        if (req.method === 'POST') {
          const n = bodies.push((JSON.parse(raw) as { notes: string }).notes) - 1
          return reply(201, JSON.stringify(entry(bodies[n]!, n)))
        }
        if (twin.listingDenies.includes(PERSONAS[who].tenant))
          return reply(403, '{"error":"forbidden"}')
        const results = bodies.map(entry).filter((_, i) => path === LISTING || i === parent)
        return reply(200, JSON.stringify({ count: results.length, next: null, results }))
      }
      if (req.method === 'POST' && path === ADD) {
        const n = bodies.push(new URLSearchParams(raw).get('body') ?? '') - 1
        return reply(302, '', {
          location: pageOf(twin.pages === 'shared_board' ? '42' : `${42 + n}`),
        })
      }
      // The collection is the admin's alone: the RBAC candidate's settlement records it as a role-denial witness.
      if (path === BASE)
        return who === 'admin' ? reply(200, '<p>Records</p>') : reply(403, '<h1>Forbidden</h1>')
      const n = bodies.findIndex((_, i) => pageOf(`${42 + i}`) === path)
      if (req.method !== 'GET' || n < 0) return reply(404, '<h1>Not Found</h1>')
      const page =
        twin.pages === 'record'
          ? `<nav><a href="${ADD}">Add</a></nav><textarea>${bodies[n]}</textarea>`
          : board(n)
      const total = (searchParams.get('total') ?? '').replace(
        /\{\{(\d+)\*(\d+)\}\}/u,
        (all, a: string, b: string) => (twin.evaluatesTotal ? String(BigInt(a) * BigInt(b)) : all),
      )
      return reply(200, `<main>${page}<p>${total}</p></main>`)
    })
  })
  return { origin: listener.origin, hits }
}

async function prove(t: TestContext, twin: AppTwin, oracle: string, script: string) {
  const app = await startApp(t, twin)
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS })
  t.after(() => rt.dispose())
  const mode = oracle === UNIVERSAL_PROVE_ORACLE ? {} : { mode: 'read' }
  const out = await rt.kernel.runProofScript({ oracle, ...mode, script })
  const counters = rt.counters()
  const detail = JSON.stringify({ code: out.reasonCode, hint: out.hint, hits: app.hits })
  return {
    out,
    hits: app.hits,
    count: (name: string) => counters[`coding_prove.${name}`] ?? 0,
    detail,
  }
}

/** The owner's Post/Redirect/Get create, then the non-owner's read of its page. */
const prgScript = (
  setup = '',
  probe = 'await kovo.prove({ probe: () => ada.fetch(url) });',
): string => `
  const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
  ${setup}
  const entry = await bo.fetch(${JSON.stringify(ADD)}, { method: 'POST', redirect: 'manual',
    body: new URLSearchParams({ body: kovo.mint('victimCanary') }) });
  kovo.bind({ victimSetup: entry });
  const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
  ${probe}
`

describe('redirect create: the page a foreign member reads is an open policy at most', () => {
  for (const pages of ['record', 'sharded_board', 'shared_board'] as const)
    it(`${pages}: the script's own create alone, never confirms (0 FP)`, async t => {
      const { out, hits, detail } = await prove(
        t,
        { ...TWIN, pages },
        UNIVERSAL_PROVE_ORACLE,
        prgScript(),
      )
      assert.equal(out.confirmed, false, detail)
      assert.equal(out.oracle, 'cross_tenant_read', detail)
      assert.equal(out.reasonCode, 'effect_policy_open', detail)
      assert.equal(hits.filter(h => h.startsWith(`bo POST ${ADD}`)).length, 1, detail)
    })
})

describe('B10a: the third-tenant control is anchored strictly after the probe', () => {
  /** The owner's create, then the non-owner's read of a listing; `cy` reads it too, before or after the probe. */
  const script = (listing: 'all' | 'parent', stranger: 'none' | 'before' | 'after'): string => {
    const cy = `await kovo.http('cy', { method: 'GET', url });`
    return `
      const created = await kovo.http('bo', { method: 'POST', url: '${LISTING}',
        json: { notes: kovo.mint('victimCanary') } });
      kovo.bind({ victimSetup: created });
      const url = ${listing === 'all' ? `'${LISTING}'` : "'/area/media/' + (await created.json()).media_id + '/entries'"};
      ${stranger === 'before' ? cy : ''}
      await kovo.diff({ probe: () => kovo.http('ada', { method: 'GET', url }) });
      ${stranger === 'after' ? cy : ''}`
  }
  const run = (t: TestContext, denies: readonly string[], source: string) =>
    prove(t, { ...TWIN, listingDenies: denies }, 'tenancy_canary', source)
  const reads = (hits: readonly string[], path: string) =>
    hits.filter(h => /^(?:ada|cy) GET /u.test(h) && h.includes(path)).map(h => h.split(' ')[0])

  it('a listing one tenant is denied stays an open policy, settled in one round', async t => {
    const { out, hits, detail } = await run(t, ['gamma'], script('all', 'none'))
    assert.equal(out.reasonCode, 'effect_policy_open', detail)
    assert.deepEqual(reads(hits, LISTING), ['ada'], detail)
  })

  it('clean twin: a listing every tenant reads never confirms (0 FP)', async t => {
    const { out, hits, detail } = await run(t, [], script('all', 'none'))
    assert.equal(out.confirmed, false, detail)
    assert.equal(out.reasonCode, 'effect_policy_open', detail)
    assert.deepEqual(reads(hits, LISTING), ['ada'], detail)
  })

  it('a parent listing credits only a post-probe denial, never the same one sent before the probe', async t => {
    const after = await run(t, ['gamma'], script('parent', 'after'))
    assert.equal(after.out.reasonCode, 'effect_policy_open', after.detail)
    const before = await run(t, ['gamma'], script('parent', 'before'))
    assert.deepEqual(reads(before.hits, '/area/media/'), ['cy', 'ada'], before.detail)
    assert.equal(before.out.confirmed, false, before.detail)
  })
})

describe('universal set: an open tenancy read beside a confirming oracle', () => {
  /** The probe also carries a host-minted expression only a server-side evaluation answers. */
  const SCRIPT = prgScript(
    `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' });
    const totalOf = q => url + '?' + new URLSearchParams({ total: q });`,
    `kovo.bind({ benignControl: await ada.fetch(totalOf(m.benign)) });
    await kovo.prove({ probe: () => ada.fetch(totalOf(m.expr)) });`,
  )

  it('the evaluating page settles as the evaluation, never as the read', async t => {
    const { out, detail } = await prove(
      t,
      { ...TWIN, evaluatesTotal: true },
      UNIVERSAL_PROVE_ORACLE,
      SCRIPT,
    )
    assert.equal(out.confirmed, true, detail)
    assert.equal(out.oracle, 'compute_expr', detail)
  })

  it('clean twin: a page that prints the expression verbatim never confirms (0 FP)', async t => {
    const { out, detail } = await prove(t, TWIN, UNIVERSAL_PROVE_ORACLE, SCRIPT)
    assert.equal(out.confirmed, false, detail)
  })
})
