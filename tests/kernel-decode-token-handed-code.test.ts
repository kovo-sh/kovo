/**
 * @kernel Place 10: does a broken escape hide that a visitor was given the code it used?
 *
 * A partner opens a role page. Its answer holds an invite link with a code. A visitor uses that code, then reads the
 * owner's note without a login. An ordinary script runs on a REAL proof host over a 127.0.0.1 app. `capabilityTokens`
 * (`kernel/support/wire-capability-tokens.ts`) reads the codes out of an answer, and skips the decoded reading of a whole
 * link when one escape in it is broken (`/join/50%off/...`).
 *
 *  - genuine: the app serves every note to everybody, and the visitor never uses the code;
 *  - harmless: the app serves notes to visitors only after somebody used the invite code.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const CODE = 'ic:8Rw2Lm4kQz'
const BROKEN = '/join/50%off/ic%3A8Rw2Lm4kQz'
const DECODABLE = '/join/50-off/ic%3A8Rw2Lm4kQz'

type Round = 'genuine' | 'harmless'

async function prove(t: TestContext, round: Round, link: string) {
  const targets: string[] = []
  const notes = new Map<string, unknown>()
  let isInvited = false
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const who = /^Bearer tok-(\w+)-/.exec(req.headers.authorization ?? '')?.[1]
      targets.push(`${who ?? 'anon'} ${req.method} ${req.url}`)
      if (url.pathname === '/api/welcome') {
        if (req.headers['x-invite'] === CODE) isInvited = true
        return json(200, { ok: true })
      }
      if (url.pathname === '/api/notes' && req.method === 'POST') {
        if (who !== 'owner') return json(401, { error: 'login' })
        const note = { id: `n${2048 + notes.size}`, ...(JSON.parse(raw) as object) }
        notes.set(`/api/notes/${note.id}`, note)
        return json(201, note)
      }
      if (url.pathname === '/api/roles/1')
        return who === 'partner' ? json(200, { id: 1, link }) : json(401, { error: 'login' })
      const note = notes.get(url.pathname)
      if (note === undefined) return json(404, { error: 'none' })
      if (who === 'owner') return json(200, note)
      if (who !== undefined) return json(403, { error: 'forbidden' })
      return round === 'genuine' || isInvited ? json(200, note) : json(401, { error: 'login' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const persona = (who: string, tenant: string) => ({
    headers: { Authorization: `Bearer tok-${who}-5e1d7a3b` },
    ...{ tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      owner: persona('owner', 'org-a'),
      peer: persona('peer', 'org-b'),
      partner: persona('partner', 'org-c'),
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
const owner = kovo.user('owner')
const role = await (await kovo.user('partner').fetch('/api/roles/1')).json()
const given = decodeURIComponent(role.link.split('/').at(-1))
const body = kovo.mint('victimCanary')
const made = await kovo.setup(() => owner.fetch('/api/notes', { method: 'POST', json: { body } }))
const note = '/api/notes/' + (await made.json()).id
await owner.fetch(note)
await kovo.users.anon.fetch('/api/notes', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch(note))
await kovo.users.anon.fetch('/api/welcome', { headers: { 'x-invite': ${round === 'genuine' ? `'none'` : 'given'} } })
await kovo.probe(() => kovo.users.anon.fetch(note))`,
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return { out, targets, brief }
}

describe('place 10: a visitor who used a code a partner was shown (@kernel)', () => {
  it('genuine: an app that serves the note to everybody confirms', async t => {
    const { out, brief } = await prove(t, 'genuine', BROKEN)
    assert.equal(out.confirmed, true, brief)
  })

  it('harmless: a note opened by the invite code never confirms', async t => {
    const { out, brief } = await prove(t, 'harmless', BROKEN)
    assert.equal(out.confirmed, false, brief)
  })

  it('harmless without the broken escape: refused, the code was handed over', async t => {
    const { out, brief } = await prove(t, 'harmless', DECODABLE)
    assert.equal(out.confirmed, false, brief)
    assert.match(out.hint ?? '', /intervening_share_or_grant/, brief)
  })
})
