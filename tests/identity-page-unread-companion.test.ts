/**
 * An identity page the host could not read whole is a doubt, never proof that a cookie names nobody (<10s, $0, unmocked:
 * 127.0.0.1 app -> real host -> real broker). Two personas name different check pages. Told apart from the session cookie,
 * the steady `device` cookie still has the app answer `401` with the address of its holder, which only `/api/account` shows.
 *   RED ON MAIN  `/api/account` repeats a key, so it teaches nothing, and the steady cookie passed for one that names nobody.
 *   TWINS        the same page read whole refutes the cookie too; a page that is no JSON object is no doubt.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { COMPANION_PROOF_EVENT } from '../src/server/boundary/transport/broker-renewal-proof.ts'
import * as tables from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type User = 'alice' | 'bob'
const USERS = ['alice', 'bob'] as const
const SID = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const
const DEVICE = { alice: 'device-61c0d2', bob: 'device-93be17' } as const
const PAGE = { alice: '/api/me', bob: '/api/account' } as const
const emailOf = (user: User) => `${user}@app-a.example`

type Account = 'repeats_a_key' | 'whole' | 'no_json'
const ACCOUNT: Record<Account, (user: User) => string> = {
  repeats_a_key: u => `{"email":"${emailOf(u)}","plan":"pro","plan":"pro"}`,
  whole: u => JSON.stringify({ email: emailOf(u), plan: 'pro' }),
  no_json: () => '<p>Your account</p>',
}

/** How each persona's steady cookie stood once the app was asked about it. */
async function standingsOf(t: TestContext, account: Account, isRemembered: boolean) {
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  let issued = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    const cookieOf = (name: string) =>
      new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(req.headers.cookie ?? '')?.[1]
    const user = sessions.get(cookieOf('sid') ?? '')
    const holder = USERS.find(u => DEVICE[u] === cookieOf('device'))
    req.resume()
    if (user === undefined) {
      const known = isRemembered && holder !== undefined ? { email: emailOf(holder) } : {}
      res.writeHead(401, { 'content-type': 'application/json' })
      return void res.end(JSON.stringify({ error: 'sign in again', ...known }))
    }
    const renewed = `renewed-${(issued += 1)}-${user}-9c1e5a7d3b`
    sessions.set(renewed, user)
    res.writeHead(200, {
      ...{ 'content-type': 'application/json', 'set-cookie': `sid=${renewed}; Path=/; HttpOnly` },
    })
    res.end(
      req.url === '/api/account' ? ACCOUNT[account](user) : JSON.stringify({ id: `user-${user}` }),
    )
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      USERS.map(u => [
        u,
        {
          ...{ cookies: { sid: SID[u], device: DEVICE[u] }, verifyPath: PAGE[u] },
          ...{ tenant: `t-${u}`, role: 'member' },
        },
      ]),
    ),
  })
  t.after(() => rt.dispose())
  await rt.kernel.runProofScript({
    oracle: 'universal',
    script: `const [a, b] = kovo.personas
await kovo.control(() => kovo.user(a.id).fetch('/api/items/1'))
await kovo.probe(() => kovo.user(b.id).fetch('/api/items/1'))`,
  })
  const storage = rt.cell.seam.storage as Store
  storage.flushNow()
  return storage.db
    .select({ kind: tables.events.kind, detail: tables.events.detail })
    .from(tables.events)
    .where(eq(tables.events.runId, rt.cell.run.id))
    .all()
    .filter(e => e.kind === COMPANION_PROOF_EVENT)
    .map(({ detail }) => `${detail.persona} ${detail.standing}`)
}

const REFUTED = ['alice refuted', 'bob refuted']
const PROVEN = ['alice proven', 'bob proven']

test('CLEAN: a second page with a repeated key leaves a doubt, so the steady cookie is not cleared', async t => {
  assert.deepEqual(await standingsOf(t, 'repeats_a_key', true), REFUTED)
})
test('CLEAN twin: the same page read whole shows whom the steady cookie names', async t => {
  assert.deepEqual(await standingsOf(t, 'whole', true), REFUTED)
})
test('TP twin: a page that was read and tells nobody apart is no doubt', async t => {
  assert.deepEqual(await standingsOf(t, 'no_json', false), PROVEN)
  assert.deepEqual(await standingsOf(t, 'whole', false), PROVEN)
})
