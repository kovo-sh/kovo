/**
 * C57 Rung-3 clean-replay persona session: the run evidence showed whoami (and a first persona step) sending NO
 * cookie and NO bearer, because sign-in steps put the session where the replay never looks (the anonymous jar, or
 * step-only headers). The shared step executor now binds the session to the persona in BOTH exploration and replay:
 *  - cookie session: an anonymous sign-in carrying one persona's minted credentials (answered `302` + `Set-Cookie`)
 *    hands the anonymous jar to that persona, so whoami and later persona steps ride the cookie;
 *  - bearer session: a persona step sending an app-issued `$ref(capture:…)` header makes it a persona carrier, so
 *    whoami and later persona steps ride `Authorization: Bearer <token>` (case variants never double the header);
 *  - a synthesis that settles after a verified `declare_need` exits `needs_declared`, not `ended_without_recipe`.
 * Every request goes over real loopback HTTP through `applySeedRecipe` + `verifySeededState`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { applySeedRecipe } from '../src/server/runtime/lab/seed-apply.ts'
import {
  type SeedSynthesizeInput,
  synthesizeSeedRecipe,
  type SeedSynthToolCall,
} from '../src/server/runtime/lab/seed-synthesizer.ts'
import { verifySeededState } from '../src/server/runtime/lab/seed-verify.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { seedDriftOf, seedOk } from './helpers/seed-results.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

const NO_LAB_EXT = {
  origins: new Map<string, string>(),
  extHost: {} as LabExternalServicesHost,
  containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
  browser: { kind: 'unavailable', reason: 'no browser hook in this test' },
} as const

interface Seen {
  readonly method: string
  readonly url: string
  readonly cookie: string
  /** Raw `authorization` header (a doubled header would show up here joined with `, `). */
  readonly authorization: string
}

/**
 * Generic sign-in app: `POST /session/cookie` answers `302` + `Set-Cookie`; `POST /session/token` answers JSON
 * `{ token }`. `GET /me` and `POST /items` accept either carrier. Every request's carriers are logged.
 */
async function startApp(t: TestContext) {
  const users = new Map<string, { id: string; password: string }>()
  const sessions = new Map<string, string>()
  const tokens = new Map<string, string>()
  const seen: Seen[] = []
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  }
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = (
      chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}
    ) as Record<string, string>
    const cookie = req.headers.cookie ?? ''
    const authorization = req.headers.authorization ?? ''
    seen.push({ method: req.method ?? '', url: req.url ?? '', cookie, authorization })
    const sid = /(?:^|; )sid=([^;]+)/.exec(cookie)?.[1] ?? ''
    const bearer = /^Bearer (\S+)$/.exec(authorization)?.[1] ?? ''
    const principal = sessions.get(sid) ?? tokens.get(bearer)
    if (req.method === 'POST' && req.url === '/signup') {
      const id = `u${randomBytes(3).toString('hex')}`
      users.set(body.email ?? '', { id, password: body.password ?? '' })
      return json(res, 201, { id })
    }
    if (req.method === 'POST' && req.url?.startsWith('/session/')) {
      const user = users.get(body.email ?? '')
      if (!user || user.password !== body.password) return json(res, 401, { error: 'bad_login' })
      const secret = randomBytes(12).toString('hex')
      if (req.url === '/session/token') {
        tokens.set(secret, user.id)
        return json(res, 200, { token: secret })
      }
      sessions.set(secret, user.id)
      return json(
        res,
        302,
        {},
        { location: '/home', 'set-cookie': `sid=${secret}; Path=/; HttpOnly` },
      )
    }
    if (principal === undefined) return json(res, 401, { error: 'signed_out' })
    if (req.method === 'GET' && req.url === '/me') return json(res, 200, { id: principal })
    if (req.method === 'POST' && req.url === '/items') return json(res, 201, { owner: principal })
    return json(res, 404, { error: 'no_route' })
  }
  const server = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return { origin: server.origin, seen, sessions, tokens }
}

function persona(handle: string, extraHeaders: Record<string, string> | null = null) {
  return {
    handle,
    roleLabel: 'member',
    authKind: 'bearer',
    tenantRef: `${handle}-org`,
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
    },
    ...(extraHeaders === null ? {} : { extraHeaders }),
  }
}

const creds = (handle: string) => ({
  email: `$ref(mint:email:${handle})`,
  password: `$ref(mint:secret:${handle})`,
})
const http = (id: string, as: string | null, path: string, expectStatus: number, extra = {}) => ({
  kind: 'http',
  id,
  as,
  method: 'POST',
  path,
  expectStatus,
  ...extra,
})

async function replay(origin: string, personas: unknown[], steps: unknown[]) {
  const recipe = { version: 1, pin: PIN, boot: { env: {} }, personas, objects: [], steps }
  const state = await applySeedRecipe({
    ...NO_LAB_EXT,
    recipeText: JSON.stringify(recipe),
    applyKey: randomBytes(16).toString('hex'),
    observedPin: PIN,
    baseOrigin: origin,
    signal: AbortSignal.timeout(3000),
  })
  return verifySeededState(seedOk(state))
}

const principalOf = (map: ReadonlyMap<string, string>, value: string) => map.get(value) ?? ''

describe('C57 rung-3 clean replay binds the persona session for whoami and later steps', () => {
  it('cookie session: an anonymous 302 sign-in hands its Set-Cookie to the persona whoami and steps', async t => {
    const app = await startApp(t)
    const report = seedOk(
      await replay(
        app.origin,
        [persona('alice'), persona('bob')],
        [
          http('signup-alice', null, '/signup', 201, { body: creds('alice') }),
          http('login-alice', null, '/session/cookie', 302, { body: creds('alice') }),
          http('signup-bob', null, '/signup', 201, { body: creds('bob') }),
          http('login-bob', null, '/session/cookie', 302, { body: creds('bob') }),
          http('item-alice', 'alice', '/items', 201, { body: { name: 'first' } }),
        ],
      ),
    )
    assert.equal(report.counters['seed.verify.whoami_distinct_ok'], 2)
    const sidOf = (s: Seen) => /sid=([^;]+)/.exec(s.cookie)?.[1] ?? ''
    // Bob's anonymous sign-in starts a fresh session: alice's cookie moved to her jar, it never rides bob's login.
    const bobLogin = app.seen.find(s => s.url === '/session/cookie' && s.cookie !== '')
    assert.equal(bobLogin, undefined, 'the anonymous jar was handed to alice, not shared with bob')
    const item = app.seen.find(s => s.url === '/items')
    assert.ok(item && sidOf(item) !== '', 'the first persona step after sign-in sends the cookie')
    const whoamis = app.seen.filter(s => s.method === 'GET' && s.url === '/me' && s.cookie !== '')
    assert.equal(whoamis.length, 2, 'each persona whoami sends its own session cookie')
    const owners = whoamis.map(s => principalOf(app.sessions, sidOf(s)))
    assert.deepEqual(owners, [report.principals.get('alice'), report.principals.get('bob')])
  })

  it('bearer session: a captured token sent by a persona step rides whoami and later steps', async t => {
    const app = await startApp(t)
    const bearer = (handle: string) => `Bearer $ref(capture:${handle}.token)`
    const report = seedOk(
      await replay(
        app.origin,
        // bob also DECLARES the bearer with a case-variant name: the learned + declared carrier is sent once.
        [persona('alice'), persona('bob', { Authorization: bearer('bob') })],
        [
          http('signup-alice', 'alice', '/signup', 201, { body: creds('alice') }),
          http('login-alice', 'alice', '/session/token', 200, {
            body: creds('alice'),
            capture: { 'alice.token': '/token' },
          }),
          http('item-alice', 'alice', '/items', 201, {
            headers: { authorization: bearer('alice') },
            body: { name: 'first' },
          }),
          // No explicit header: the persona's learned bearer carrier authenticates this later step.
          http('item-alice-2', 'alice', '/items', 201, { body: { name: 'second' } }),
          http('signup-bob', 'bob', '/signup', 201, { body: creds('bob') }),
          http('login-bob', 'bob', '/session/token', 200, {
            body: creds('bob'),
            capture: { 'bob.token': '/token' },
          }),
          http('item-bob', 'bob', '/items', 201, {
            headers: { authorization: bearer('bob') },
            body: { name: 'bob-first' },
          }),
        ],
      ),
    )
    assert.equal(report.counters['seed.verify.whoami_distinct_ok'], 2)
    const items = app.seen.filter(s => s.url === '/items')
    assert.equal(items.length, 3)
    for (const s of items) assert.match(s.authorization, /^Bearer [0-9a-f]{24}$/)
    const whoamis = app.seen.filter(s => s.url === '/me' && s.authorization !== '')
    assert.equal(whoamis.length, 2, 'each persona whoami sends Authorization: Bearer <token>')
    for (const s of whoamis) assert.match(s.authorization, /^Bearer [0-9a-f]{24}$/)
    const owners = whoamis.map(s =>
      principalOf(app.tokens, s.authorization.slice('Bearer '.length)),
    )
    assert.deepEqual(owners, [report.principals.get('alice'), report.principals.get('bob')])
  })

  it('clean twin: a recipe that never signs the persona in still drifts whoami with its empty carriers', async t => {
    const app = await startApp(t)
    const signUp = http('signup', null, '/signup', 201, { body: creds('alice') })
    const drift = seedDriftOf(await replay(app.origin, [persona('alice')], [signUp]))
    assert.match(
      drift.detail,
      /STATUS_MISMATCH at \$\.personas\[0\]\.whoami: expected HTTP 200, got 401 \(sent cookies: \[\]; sent headers: \["accept"\]\)/,
    )
  })
})

describe('C57 rung-3 synthesis exit classification', () => {
  async function synthesize(t: TestContext, turns: SeedSynthToolCall[][]) {
    const root = await mkdtemp(join(tmpdir(), 'seed-rung3-needs-'))
    t.after(() => rm(root, { recursive: true, force: true }))
    await mkdir(join(root, 'src-tree'), { recursive: true })
    await writeFile(join(root, 'src-tree', 'mailer.ts'), 'export const x = 1\nrequireSmtpRelay()\n')
    const input: SeedSynthesizeInput = {
      branchId: 'seed-rung3-needs',
      driver: async req => ok({ text: '', calls: turns[req.turn - 1] ?? [], spendUsd: 0.01 }),
      explore: {
        runStep: async () => {
          throw new Error('explore is not part of this script')
        },
      },
      cleanRoom: {
        bootFresh: async () => {
          throw new Error('clean room is not part of this script')
        },
      },
      dossier: { pin: PIN, originNames: [], brief: 'needs classification only' },
      sourceRoot: join(root, 'src-tree'),
      outDir: join(root, 'out'),
      governance: {
        budgetUsd: 5,
        timeoutSec: 30,
        signal: AbortSignal.timeout(4000),
        nowMs: Date.now,
      },
    }
    return synthesizeSeedRecipe(input)
  }
  const declare: SeedSynthToolCall = {
    kind: 'call',
    callId: 'call_need',
    tool: 'declare_need',
    arguments: {
      reason: 'signup verification needs a deliverable mail relay',
      fileLine: 'mailer.ts:2',
      unblockAction: 'configure a mail relay in the lab boot env',
    },
  }

  it('a settle after a verified declare_need with no recipe exits needs_declared with SEEDING_NEEDS.md', async t => {
    const result = await synthesize(t, [[declare], []])
    assert.deepEqual(result.outcome, { kind: 'needs_declared' })
    assert.equal(result.stopReason, 'model_settled_without_tool_call')
    assert.equal(result.counters['seed.synthesize.needs_declared'], 1)
    assert.ok(result.seedingNeedsPath !== null)
    assert.match(
      await readFile(result.seedingNeedsPath, 'utf8'),
      /## 1\. signup verification needs a deliverable mail relay\n/,
    )
  })

  it('clean twin: a settle with no declared need and no recipe still exits ended_without_recipe', async t => {
    const result = await synthesize(t, [[]])
    assert.deepEqual(result.outcome, { kind: 'ended_without_recipe' })
    assert.equal(result.seedingNeedsPath, null)
    assert.equal(result.counters['seed.synthesize.turns'], 1)
  })
})
