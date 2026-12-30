/**
 * Proof of P1 candidate 9: a write replayed after the logout, on a session of two cookies of which the write needs one.
 *
 * TP: a JSON API that keeps accepting an ended `sid` on its PATCH and never reads the `csrftoken` cookie beside it.
 * Clean twin: the API refuses the ended `sid`; the PATCH is served on a signed `token` that no logout is meant to end.
 * The whole-session replay looks the same in both; the host's own PATCH without each credential tells them apart.
 * Real broker, prove host and kernel over a 127.0.0.1 target.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { buffer } from 'node:stream/consumers'
import { describe, test } from 'node:test'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** Notes whose PATCH reads one credential: the `sid` even once ended (the flaw), or a signed `token`. */
async function startNotes(t: { after: (fn: () => unknown) => void }, patchReads: 'sid' | 'token') {
  const second = patchReads === 'sid' ? 'csrftoken' : 'token'
  const issued = new Set<string>()
  const live = new Set<string>()
  const patches: string[] = []
  let text = ''
  let serial = 0
  const signIn = (persona: string) => {
    const tail = `${persona}-${++serial}-${'a'.repeat(16)}`
    const cookies = { sid: `sid-${tail}`, [second]: `${second}-${tail}` }
    for (const value of Object.values(cookies)) issued.add(value)
    live.add(cookies.sid)
    return cookies
  }
  const server = createServer(async (req, res) => {
    const body = (await buffer(req)).toString()
    const sent = new Map(
      (req.headers.cookie ?? '').split('; ').map(pair => {
        const at = pair.indexOf('=')
        return [pair.slice(0, at), pair.slice(at + 1)] as const
      }),
    )
    const answer = (status: number, value: unknown) => {
      if (req.method === 'PATCH') patches.push(`${[...sent.keys()].sort().join('+')} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(status === 204 ? '' : JSON.stringify(value))
    }
    const signedIn = live.has(sent.get('sid') ?? '')
    const allowed = req.method === 'PATCH' ? issued.has(sent.get(patchReads) ?? '') : signedIn
    if (!allowed) return answer(401, { error: 'sign in first' })
    if (req.url === '/logout') {
      live.delete(sent.get('sid')!)
      return answer(204, null)
    }
    if (req.url === '/api/settings') return answer(200, { theme: 'dark' })
    if (req.method !== 'GET') text = (JSON.parse(body) as { text: string }).text
    return answer(req.method === 'POST' ? 201 : 200, { id: 'note-7f3a91c2', text })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(
    () => new Promise<void>(done => (server.closeAllConnections(), server.close(() => done()))),
  )
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { target, signIn, patches }
}

const SCRIPT = `
const a = kovo.user('alice')
const bob = kovo.user('bob')
const note = await (await bob.fetch('/api/notes', { method: 'POST', json: { text: 'first' } })).json()
const url = '/api/notes/' + note.id
const mark = kovo.mint('mutationCanary', { format: 'slug' })
const change = { method: 'PATCH', json: { text: mark } }
await kovo.control('baselineAuthRead', () => a.fetch(url))
await kovo.control('effectBefore', () => a.fetch('/api/settings'))
await kovo.control('revocationEvent', () => a.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch(url, change))
await bob.fetch(url)
await kovo.control('postRevokeReplay', () => a.fetch(url, change))
await bob.fetch(url)`

async function prove(t: { after: (fn: () => unknown) => void }, patchReads: 'sid' | 'token') {
  const app = await startNotes(t, patchReads)
  const persona = (id: string) => ({ cookies: app.signIn(id), tenant: 't1', role: 'member' })
  const rt = await createSeamScanRuntime({
    target: app.target,
    personas: { alice: persona('alice'), bob: persona('bob') },
    mintIsolatedSession: async ({ personaHandle }) => {
      const cookies = app.signIn(personaHandle.includes('alice') ? 'alice' : 'bob')
      const Cookie = Object.entries(cookies)
        .map(pair => pair.join('='))
        .join('; ')
      return mintedLogin({ headers: { Cookie } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script: SCRIPT,
  })
  return { out, patches: app.patches }
}

describe('prove host: the same write on a 127.0.0.1 target', () => {
  test('TP: a PATCH that accepts an ended session id and ignores the second cookie confirms', async t => {
    const { out, patches } = await prove(t, 'sid')
    assert.ok(patches.includes('csrftoken+sid 200'), patches.join('\n'))
    assert.equal(out.confirmed, true, `${patches.join('\n')}\n${JSON.stringify(out)}`)
  })
  test('clean twin: a PATCH served on a signed token alone never confirms', async t => {
    const { out, patches } = await prove(t, 'token')
    assert.ok(patches.includes('sid+token 200'), patches.join('\n'))
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})
