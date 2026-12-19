/**
 * FCJ S1b-1 (<5s, `$0`, loopback only): `kovo.diff` drives the pre-send host brokers by its phases alone (the
 * probe phase's claimed first hop, `claimDiffProbeHop`, with the slots staged before it already bound).
 *
 * Loopback (production `createSeamScanRuntime` seam, untouched kernel; zero script `{ role }`): a tenancy `delete`
 * probe arm gets its anonymous control BEFORE it; a same-tenant `read` probe arm gets the kernel's `attackerBaseline`
 * parent read before it every round and its owner-only clean twin rejects (0 FP); a canary-less tenancy `write` probe
 * arm with an owner `observe` arms CONTROL_FIRST (`anon` control, then the owner re-read, then the probe).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Seen {
  readonly method: string
  readonly path: string
  readonly session: string | null
}

const SESSIONS: Readonly<Record<string, { user: string; tenant: string }>> = {
  'tok-a': { user: 'a1', tenant: 'tenant-a' },
  'tok-a2': { user: 'a2', tenant: 'tenant-a' },
  'tok-b': { user: 'b1', tenant: 'tenant-b' },
}

/** A 127.0.0.1 notes app: `vulnerable` serves / deletes any note to any session, `clean` only its owner's. */
async function startApp() {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const seen: Seen[] = []
  let mode: 'vulnerable' | 'clean' = 'vulnerable'
  const reply = (res: ServerResponse, status: number, value: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const token = typeof req.headers['x-session'] === 'string' ? req.headers['x-session'] : null
      seen.push({ method: req.method ?? 'GET', path: url.pathname, session: token })
      const who = token ? SESSIONS[token] : undefined
      if (!who) return reply(res, 401, { error: 'unauthenticated' })
      const seg = url.pathname.split('/').filter(Boolean)
      if (req.method === 'POST' && seg.length === 2) {
        const note = {
          id: randomUUID(),
          owner: who.user,
          body: (JSON.parse(raw || '{}') as { body?: string }).body ?? '',
        }
        notes.set(note.id, note)
        return reply(res, 201, { id: note.id, body: note.body })
      }
      if (req.method === 'GET' && seg.length === 2) {
        const own = [...notes.values()].filter(n => n.owner === who.user).map(n => n.id)
        return reply(res, 200, { items: own })
      }
      const note = notes.get(seg[2] ?? '')
      const allowed = note !== undefined && (mode === 'vulnerable' || note.owner === who.user)
      if (req.method === 'GET' && seg.length === 3)
        return allowed ? reply(res, 200, note) : reply(res, 404, { error: 'not_found' })
      if (req.method === 'POST' && seg.length === 4 && seg[3] === 'delete') {
        if (!allowed) return reply(res, 404, { error: 'not_found' })
        notes.delete(note!.id)
        return reply(res, 200, { deleted: note!.id })
      }
      return reply(res, 404, { error: 'no_route' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, seen, setMode: (m: 'vulnerable' | 'clean') => void (mode = m) }
}

async function harness() {
  const app = await startApp()
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      org_a2: { headers: { 'x-session': 'tok-a2' }, tenant: 'tenant-a', role: 'member' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  disposers.push(() => rt.dispose())
  return { app, rt }
}

/** owner = org_a, peer = org_a2 (same tenant), outsider = org_b (`kovo.users` topology slots). */
const diffScript = (canary: boolean, probeUser: 'peer' | 'outsider', probe: string) => `
  const { owner, peer, outsider } = kovo.users
  await kovo.diff({
    setup: async () => (await (await owner.fetch('/api/notes', { method: 'POST',
      json: { body: ${canary ? "kovo.mint.canary({ kind: 'owner' })" : "'plain'"} } })).json()).id,
    observe: id => owner.fetch('/api/notes/' + id),
    control: id => owner.fetch('/api/notes/' + id),
    probe: id => ${probeUser}.fetch(${probe}),
  })
`

describe('kovo.diff drives the pre-send brokers over the production seam (loopback, zero { role })', () => {
  it('tenancy delete: the probe arm gets its anonymous control strictly before it', async () => {
    const { app, rt } = await harness()
    const script = diffScript(
      true,
      'outsider',
      "'/api/notes/' + id + '/delete', { method: 'POST', json: {} }",
    )
    assert.doesNotMatch(script, /\brole\b/)
    await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'delete', script })
    const posts = app.seen.filter(s => s.method === 'POST' && s.path.endsWith('/delete'))
    assert.ok(posts.length >= 2, JSON.stringify(posts))
    for (let i = 0; i < posts.length; i += 2) {
      assert.equal(posts[i]!.session, null, 'credential-free control first')
      assert.equal(posts[i + 1]!.session, 'tok-b', 'the probe follows its control')
    }
    assert.ok((rt.counters()['coding_prove.causal_arm.pre_probe.brokered'] ?? 0) > 0)
  })

  it('same-tenant read: attackerBaseline parent read before each probe arm; the clean twin rejects', async () => {
    const { app, rt } = await harness()
    const script = diffScript(true, 'peer', "'/api/notes/' + id")
    const vuln = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    const peerReads = app.seen.filter(s => s.session === 'tok-a2' && s.method === 'GET')
    const probes = peerReads.filter(s => s.path.split('/').length === 4)
    assert.ok(probes.length >= 1, JSON.stringify(peerReads))
    for (const probe of probes)
      assert.equal(peerReads[peerReads.indexOf(probe) - 1]?.path, '/api/notes')
    assert.notEqual(vuln.reasonCode, 'missing_attacker_baseline_control', JSON.stringify(vuln))
    assert.ok(
      (rt.counters()['coding_prove.causal_arm.attacker_baseline.sent'] ?? 0) >= probes.length,
    )
    app.setMode('clean')
    const clean = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('canary-less tenancy write: the observe beforeRead arms CONTROL_FIRST before the probe arm', async () => {
    const { app, rt } = await harness()
    const script = diffScript(
      false,
      'outsider',
      "'/api/notes/' + id + '/delete', { method: 'POST', json: {} }",
    )
    await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
    assert.ok(
      (rt.counters()['coding_prove.control_first.armed'] ?? 0) > 0,
      JSON.stringify(rt.counters()),
    )
    const posts = app.seen.filter(s => s.method === 'POST' && s.path.endsWith('/delete'))
    assert.equal(posts[0]?.session, null, 'the anonymous control precedes the first probe')
    const firstProbe = app.seen.findIndex(s => s.session === 'tok-b')
    const reread = app.seen.findLastIndex(
      (s, i) => i < firstProbe && s.session === 'tok-a' && s.method === 'GET',
    )
    const anon = app.seen.findIndex(s => s.session === null)
    assert.ok(anon >= 0 && anon < reread && reread < firstProbe, JSON.stringify(app.seen))
  })
})
