/**
 * Rung-1 (<5s, real loopback wire, untouched kernel):
 *   - stored `compute_expr` with ONE script challenge on an id-allocating target: the host's challenge-B replay
 *     renders B's newly created object (JSON `id` or PRG `Location`), not A's, so the evaluating twin confirms while
 *     the literal-echo clean twin rejects (0 FP); an unremappable store id names its fact code;
 *   - tenancy read: an unbound PRG seed setup plus a bare digit Location id settles `setup_rejected_non2xx`,
 *     never a certain `baseline_id_invalid`;
 *   - the `compute_expr` registry card teaches the stored render order.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { remapCreatedIdUrl } from '../src/server/verify/coding-prove/prove-stored-created-id-remap.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void

async function runtimeFor(
  t: TestContext,
  handler: Handler,
  personas?: Record<string, SeamScanPersonaWire>,
) {
  const listener = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    ...(personas ? { personas } : {}),
  })
  t.after(() => rt.dispose())
  return rt
}

/** The vulnerable twin's template engine: `{{a*b}}` renders the product. */
const evaluate = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/** `/<board>/notes` allocates sequential ids from 13; `eval` boards evaluate, `plain` boards echo verbatim. */
function notesApp(renders: string[]): Handler {
  const notes = new Map<string, string>()
  let next = 13
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const [, board = '', kind, id, tail] = url.pathname.split('/')
    if (req.method === 'POST' && kind === 'notes' && id === undefined) {
      const newId = String(next++)
      notes.set(`${board}:${newId}`, (JSON.parse(body) as { body: string }).body)
      if (board.startsWith('prg'))
        return void res.writeHead(302, { location: `/${board}/notes/${newId}/render` }).end()
      if (board.startsWith('text')) return void res.writeHead(201).end(`created ${newId}`)
      return void res
        .writeHead(201, { 'content-type': 'application/json' })
        .end(JSON.stringify({ id: Number(newId) }))
    }
    const sig =
      kind === 'render' ? url.searchParams.get('signature') : tail === 'render' ? id : null
    if (req.method !== 'GET' || sig === null) return void res.writeHead(404).end()
    renders.push(`${board}:${sig}`)
    const note = notes.get(`${board}:${sig}`) ?? 'welcome'
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(`note:${board.endsWith('eval') ? evaluate(note) : note}`)
  }
}

const queryScript = (board: string, idOf: string) => `
  const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render?signature=0') })
  const c = await kovo.user('anonymous').fetch('/${board}/notes', { method: 'POST', json: { body: m.benign } })
  kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render?signature=' + ${idOf.replace('R', 'c')}) })
  const r = await kovo.user('anonymous').fetch('/${board}/notes', { method: 'POST', json: { body: m.expr } })
  kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render?signature=' + ${idOf.replace('R', 'r')}) })
`
const prgScript = (board: string) => `
  const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const idOf = res => new URL(res.headers.get('location'), kovo.origin).pathname.split('/').filter(Boolean)[2]
  const view = res => kovo.user('org_a').fetch('/${board}/notes/' + idOf(res) + '/render').then(x => (kovo.bind({ afterRead: x }), x))
  kovo.bind({ afterRead: await kovo.user('org_a').fetch('/${board}/notes/0/render') })
  await view(await kovo.user('org_a').fetch('/${board}/notes', { method: 'POST', json: { body: m.benign } }))
  await view(await kovo.user('org_a').fetch('/${board}/notes', { method: 'POST', json: { body: m.expr } }))
`
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

describe('stored compute_expr challenge-B replay renders the newly created object', () => {
  const proveStored = (rt: Awaited<ReturnType<typeof runtimeFor>>, script: string) =>
    rt.kernel.runProofScript({ oracle: 'compute_expr', mode: 'stored', script })

  it('JSON id: ?signature=A is remapped to B; evaluating twin confirms, echo twin rejects (0 FP)', async t => {
    const renders: string[] = []
    const rt = await runtimeFor(t, notesApp(renders))
    const ok = await proveStored(rt, queryScript('eval', '(await R.json()).id'))
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    // benign 13, A 14, replayed B 15: B's render reads 15, never A's 14 twice.
    assert.deepEqual(renders.slice(0, 4), ['eval:0', 'eval:13', 'eval:14', 'eval:15'])
    const clean = await proveStored(rt, queryScript('plain', '(await R.json()).id'))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('PRG Location: /A/render is remapped to /B/render; echo twin rejects (0 FP)', async t => {
    const renders: string[] = []
    const rt = await runtimeFor(t, notesApp(renders), PERSONAS)
    const ok = await proveStored(rt, prgScript('prg-eval'))
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.deepEqual(renders.slice(0, 4), [
      'prg-eval:0',
      'prg-eval:13',
      'prg-eval:14',
      'prg-eval:15',
    ])
    const clean = await proveStored(rt, prgScript('prg-plain'))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('an unremappable store id fails closed with its short fact code', async t => {
    const rt = await runtimeFor(t, notesApp([]))
    const out = await proveStored(rt, queryScript('text-eval', "(await R.text()).split(' ')[1]"))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /stored_challenge_b_created_id_unmapped/)
  })

  it('remaps only exact path segments / query values, never substrings', () => {
    const url = 'http://127.0.0.1:9/a/15/x?signature=15&page=150&k15=15#15'
    assert.equal(
      remapCreatedIdUrl(url, [['15', '16']]),
      'http://127.0.0.1:9/a/16/x?signature=16&page=150&k15=16#15',
    )
    assert.equal(remapCreatedIdUrl('/n/15?q=1', [['15', 'a b']]), '/n/a%20b?q=1')
  })
})

describe('tenancy read: unbound PRG seed + bare digit Location id', () => {
  const prgItems: Handler = (req, _body, res) => {
    if (req.method === 'POST' && req.url === '/items')
      return void res.writeHead(302, { location: '/items/15' }).end()
    res.writeHead(200, { 'content-type': 'text/plain' }).end('item 15')
  }

  it('settles setup_rejected_non2xx instead of baseline_id_invalid', async t => {
    const rt = await runtimeFor(t, prgItems, PERSONAS)
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        const c = kovo.mint('victimCanary')
        const r = await kovo.setup(() => kovo.user('org_a').fetch('/items', { method: 'POST', json: { name: c } }))
        const id = String(r.headers.get('location')).split('/').pop()
        await kovo.probe(() => kovo.user('org_b').fetch('/items/' + id))
      `,
    })
    const text = JSON.stringify(out)
    assert.equal(out.confirmed, false, text)
    assert.doesNotMatch(text, /baseline_id_invalid/)
    assert.match(text, /setup_rejected_non2xx/)
  })
})

describe('registry card teaches the stored render order', () => {
  const route = (name: string) => {
    const r = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === name)
    assert.ok(r, name)
    return r
  }

  it('compute_expr stored advertises the afterRead render order, not benignControl > probe', () => {
    const stored = route('compute_expr').modes.find(m => m.mode === 'stored')
    assert.ok(stored)
    assert.deepEqual(stored.requiredRoles, ['afterRead'])
    assert.match(stored.exampleScript, /await kovo\.setup\(render\)\nawait kovo\.control\(/)
    assert.match(
      stored.exampleScript,
      /kovo\.probe\(\(\) => store\(m\.expr\), \{ observe: render \}\)/,
    )
    assert.doesNotMatch(stored.exampleScript, /benignControl|'probe'|role: /)
  })
})
