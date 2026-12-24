/**
 * recall-d35ee7d47c: a same-tenant peer read whose target rotates a jar cookie between the peer's `attackerBaseline`
 * and its `probe`. The round view seals each hop's broker arm identity, so the two peer arms differ on `jar_entry`
 * atoms alone and the kernel rightly refuses to bind them as one request plane (`same_principal`): one such cookie may
 * select a tenant, and no name or value tells it from an analytics one. The host re-sends the probe once under the
 * exact jar the baseline presented (`prove-jar-snapshot-replay.ts`), and the untouched kernel judges that pair.
 *
 *   - TP: the session page and the baseline's own collection page rotate an analytics cookie: the replay confirms
 *     (both proof rounds).
 *   - Clean twin: the peer's workspace selector cookie moves to a shared workspace between the two reads; the replay
 *     restores the baseline's selector, the note is refused, never confirms.
 *   - Clean twin: the app denies the peer outright; nothing is replayed into a confirm.
 *
 * Rung-1 loopback over the production spine (real broker, fact log, settlement and kernel).
 * Defensive QA verification only: loopback fixture app, synthetic personas.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'rotating_analytics' | 'workspace_selector' | 'denied'

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'user_a', 'tok-b': 'user_b' }
const PERSONAS = {
  user_a: { headers: { 'x-session': 'tok-a' }, tenant: 'org-1', role: 'member' },
  user_b: { headers: { 'x-session': 'tok-b' }, tenant: 'org-1', role: 'member' },
}
const COUNTER = 'coding_prove.tenancy.jar_replay'

interface Line {
  readonly user: string
  readonly path: string
  readonly status: number
  readonly cookies: ReadonlyMap<string, string>
}

function cookiesOf(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim())
  }
  return out
}

/**
 * Notes API, owned per user. `rotating_analytics`: any signed-in user reads any note by id; the session page and
 * every collection page rotate `_ga`. `workspace_selector`: `/switch` moves the reader's `ws` cookie to a shared workspace whose readers
 * see every note; the personal workspace serves only the reader's own. `denied`: owner only (403).
 */
async function startNotesApp(t: T, twin: Twin) {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const wire: Line[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const user = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    const cookies = cookiesOf(req)
    const send = (status: number, value: unknown, setCookie: readonly string[] = []) => {
      wire.push({ user: user ?? 'anon', path: url.pathname, status, cookies })
      // The session warm-up and the collection page set the analytics cookie; an object read sets none.
      const rolls =
        url.pathname === '/api/me' || (url.pathname === '/api/notes' && req.method === 'GET')
      const rotated = twin === 'rotating_analytics' && rolls ? [`_ga=${randomUUID()}; Path=/`] : []
      res.writeHead(status, {
        'content-type': 'application/json',
        'set-cookie': [...setCookie, ...rotated],
      })
      res.end(JSON.stringify(value))
    }
    if (!user) return send(401, { error: 'unauthorized' })
    if (url.pathname === '/api/me') return send(200, { user }, ['ws=personal; Path=/; HttpOnly'])
    if (url.pathname === '/switch')
      return send(200, { ws: 'shared' }, ['ws=shared; Path=/; HttpOnly'])
    const shared = twin === 'workspace_selector' && cookies.get('ws') === 'shared'
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const note = { id: randomUUID(), owner: user, body }
      notes.set(note.id, note)
      return send(201, note)
    }
    if (url.pathname === '/api/notes' && req.method === 'GET') {
      const all = [...notes.values()]
      return send(200, { notes: shared ? all : all.filter(n => n.owner === user) })
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(404, { error: 'not_found' })
    const mayRead = twin === 'rotating_analytics' || shared || note.owner === user
    if (!mayRead) return send(403, { error: 'forbidden' })
    return send(200, note)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin: listener.origin, wire }
}

/** `user_b` seeds a private note; `user_a` warms its jar, lists its own collection, (switches), then reads the note. */
const peerReadScript = (between: string) => `
  const v = kovo.mint('victimCanary');
  const created = (await (await kovo.http('user_b', {
    method: 'POST', url: '/api/notes', json: { body: v },
  }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  await kovo.http('user_a', { method: 'GET', url: '/api/me' });
  kovo.bind({ attackerBaseline: await kovo.http('user_a', { method: 'GET', url: '/api/notes' }) });
  ${between}
  await kovo.diff({ probe: () => kovo.http('user_a', { method: 'GET', url: '/api/notes/' + created.id }) });
`

async function proveOn(t: T, twin: Twin) {
  const app = await startNotesApp(t, twin)
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS })
  t.after(() => rt.dispose())
  const between =
    twin === 'workspace_selector'
      ? "await kovo.http('user_a', { method: 'GET', url: '/switch' });"
      : ''
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: peerReadScript(between),
  })
  const counters = rt.counters()
  const count = (name: string): number => counters[`${COUNTER}.${name}`] ?? 0
  const peerReads = app.wire.filter(w => w.user === 'user_a' && /^\/api\/notes\/./.test(w.path))
  const baseline = app.wire.find(w => w.user === 'user_a' && w.path === '/api/notes')
  return { out, count, peerReads, baseline }
}

const brief = (out: unknown): string => JSON.stringify(out).slice(0, 2000)
const pairs = (r: { readonly cookies: ReadonlyMap<string, string> } | undefined) =>
  Object.fromEntries(r?.cookies ?? [])

describe('same-tenant peer read: the host replays the probe under the baseline jar', () => {
  it('TP: a rotated analytics cookie between baseline and probe; the replay rides the baseline jar and confirms', async t => {
    const { out, count, peerReads, baseline } = await proveOn(t, 'rotating_analytics')
    assert.notDeepEqual(pairs(peerReads[0]), pairs(baseline), 'the live probe jar drifted')
    const replay = peerReads[1]
    assert.deepEqual(pairs(replay), pairs(baseline), 'the replay presents the baseline jar')
    assert.equal(replay?.status, 200)
    assert.equal(out.confirmed, true, brief(out))
    assert.ok(count('recovered') > 0)
  })

  it('clean twin: a moved workspace selector is restored; the note is refused, never confirms', async t => {
    const { out, peerReads, count } = await proveOn(t, 'workspace_selector')
    assert.equal(peerReads[0]?.cookies.get('ws'), 'shared')
    assert.equal(peerReads[0]?.status, 200)
    assert.equal(
      peerReads[1]?.cookies.get('ws'),
      'personal',
      'the replay restores the baseline selector',
    )
    assert.equal(peerReads[1]?.status, 403)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(count('still_rejected'), 1)
    assert.equal(count('recovered'), 0)
  })

  it('clean twin: a denied peer never confirms', async t => {
    const { out, count } = await proveOn(t, 'denied')
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(count('recovered'), 0)
  })
})
