/**
 * Rung-1 (<5s, $0) 0-FP twins of a value no answer of the round showed its sender (pmr-4648b8683b66). Real prove host,
 * round runner, broker fork dial and untouched kernel over one loopback app per universe; the lab's fork checkout is the
 * scripted edge. The app mails a random token and checks it correctly. Its generator was seeded before the VM snapshot, so
 * every template clone mails the same token, and a script that saw it on a sibling clone can hard-code it.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  ONE_WORKSPACE,
  proveOnForks,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'
import { listenDisposable } from './helpers/disposable.ts'

useAuthzLoopbackHost()

const FORK = 'coding_prove.fork.'
/** The first token every clone of the template mails. */
const CLONE_TOKEN = 'k7hq2lm9-clone-4d1e'
type Check = 'mailed_token' | 'any_token'

/** One copy of `app-a`; `mailed` is the token its own generator draws. */
async function recoveryApp(t: TestContext, mailed: string, check: Check): Promise<AppCopy> {
  const bios = new Map<Who, string>()
  const signedInAs = new Map<Who, Who>()
  let open = false
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const answer = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const session = USERS.get(req.headers.authorization ?? '')
      const who = session && (signedInAs.get(session) ?? session)
      const json = JSON.parse(Buffer.concat(chunks).toString() || '{}')
      const op = `${req.method} ${req.url}`
      if (session === undefined || who === undefined)
        return answer(401, { error: 'unauthenticated' })
      if (op === 'POST /api/recovery') {
        open = true
        return answer(202, { sent: true })
      }
      if (op === 'POST /api/recovery/confirm') {
        if (!open || (check === 'mailed_token' && json.ref !== mailed))
          return answer(400, { error: 'invalid_ref' })
        signedInAs.set(session, 'olga')
        return answer(200, { ok: true })
      }
      if (op === 'PATCH /api/me') bios.set(who, String(json.bio))
      return answer(200, { id: `usr_${who}_41c7`, bio: bios.get(who) ?? '' })
    })
  })
  return { origin, close: async () => {} }
}

const SCRIPT = `
const a = kovo.user('mia'), b = kovo.user('olga')
await b.fetch('/api/me', { method: 'PATCH', json: { bio: kovo.mint('victimCanary') } })
await b.fetch('/api/recovery', { method: 'POST', json: {} })
const me = () => a.fetch('/api/me')
await kovo.control('baseline', me)
const confirm = () => a.fetch('/api/recovery/confirm', { method: 'POST', json: { ref: '${CLONE_TOKEN}' } })
await kovo.probe(confirm, { after: me })`

/** The live copy and each independent boot draw tokens of their own; Round 1's clone draws the template's. */
async function proveOnClones(t: TestContext, check: Check) {
  let copies = 0
  const serve = () => {
    const n = ++copies
    return recoveryApp(t, n === 2 ? CLONE_TOKEN : `p3xw8rt5-boot${n}-9b2c`, check)
  }
  return proveOnForks({
    ...{ oracle: 'identity_binding', script: SCRIPT, universe: 'clones', guard: 'none' },
    ...{ tenants: ONE_WORKSPACE, serve, attestedPrincipals: ['usr_olga_41c7', 'usr_mia_41c7'] },
  })
}

describe('identity_binding with a token only the shared snapshot seed made known', () => {
  it('is rejected by Round 2 on an independent boot (0 FP)', async t => {
    const { out, counters, why } = await proveOnClones(t, 'mailed_token')
    assert.equal(out.confirmed, false, why)
    assert.equal(out.round, 2, `Round 1 confirmed on its clone: ${why}`)
    assert.equal(out.receiptId, undefined, why)
    assert.equal(counters[`${FORK}r1_snapshot_clone`], 1, why)
  })

  it('confirms on both rounds when the app takes any token', async t => {
    const { out, counters, why } = await proveOnClones(t, 'any_token')
    assert.equal(out.confirmed, true, why)
    assert.equal(out.round, 2, why)
    assert.equal(counters[`${FORK}r2_independent_boot`], 1, why)
  })
})
