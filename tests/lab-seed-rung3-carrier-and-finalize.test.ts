/**
 * C57 Rung-3 final replay blockers:
 *  - a security-policy response header (`x-permitted-cross-domain-policies: none`) registered as a primary secret
 *    needle scrubbed the drift text `sent cookies: none` into a forged `[header:…]` carrier label: only credential
 *    carriers are needles, carrier lists render as JSON arrays, and a real `Set-Cookie` session replays whoami 200;
 *  - a non-JSON whoami body drifts with its status, content type, size, and sent carriers (and whoami declares JSON
 *    intent so a content-negotiating app answers with its API representation);
 *  - a tool-less settle whose recorded steps already drifted on the clean-room replay names the exact
 *    `propose_recipe` call and the drift site (unreplayed work is host-finalized first:
 *    `lab-seed-rung3-finalize-tool-invocation.test.ts`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { parseSeedRecipe, type SeedRecipeStep } from '../src/domain/seed-recipe.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { applySeedRecipe, SeedApplyDriftError } from '../src/server/runtime/lab/seed-apply.ts'
import { createSeedSymbolicRecorder } from '../src/server/runtime/lab/seed-symbolic-recorder.ts'
import {
  type SeedSynthesizeInput,
  synthesizeSeedRecipe,
  type SeedSynthToolCall,
  type SeedSynthTurnRequest,
} from '../src/server/runtime/lab/seed-synthesizer.ts'
import { verifySeededState } from '../src/server/runtime/lab/seed-verify.ts'
import { listenDisposable } from './helpers/disposable.ts'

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

/** Security-policy headers a hardened app stamps on every response (framework-neutral defaults). */
const POLICY_HEADERS = {
  'x-permitted-cross-domain-policies': 'none',
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'strict-transport-security': 'max-age=15552000; includeSubDomains',
  'content-security-policy': "default-src 'self'",
} as const

/**
 * Generic cookie-session app: `POST /signup`, `POST /login` (session `Set-Cookie`), `GET /me` (JSON principal),
 * `GET /negotiated/me` (JSON only for `Accept: application/json`, otherwise an HTML shell), and `GET /app/me`
 * (an HTML shell whatever the carrier). Every response carries {@link POLICY_HEADERS}.
 */
async function startApp(t: TestContext): Promise<string> {
  const users = new Map<string, { id: string; password: string }>()
  const sessions = new Map<string, string>()
  const send = (res: ServerResponse, status: number, type: string, body: string, headers = {}) => {
    res.writeHead(status, { ...POLICY_HEADERS, 'content-type': type, ...headers })
    res.end(body)
  }
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) =>
    send(res, status, 'application/json', JSON.stringify(body), headers)
  const html = (res: ServerResponse) =>
    send(res, 200, 'text/html; charset=utf-8', '<!doctype html><div id="root"></div>')
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = (
      chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}
    ) as Record<string, string>
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    const principal = sessions.get(sid)
    if (req.method === 'POST' && req.url === '/signup') {
      const id = `u${randomBytes(3).toString('hex')}`
      users.set(body.email ?? '', { id, password: body.password ?? '' })
      return json(res, 201, { id })
    }
    if (req.method === 'POST' && req.url === '/login') {
      const user = users.get(body.email ?? '')
      if (!user || user.password !== body.password) return json(res, 401, { error: 'bad_login' })
      const session = randomBytes(12).toString('hex')
      sessions.set(session, user.id)
      return json(res, 200, { ok: true }, { 'set-cookie': `sid=${session}; Path=/; HttpOnly` })
    }
    if (req.url === '/app/me') return html(res)
    if (principal === undefined) return json(res, 401, { error: 'signed_out' })
    if (req.url === '/me') return json(res, 200, { id: principal })
    if (req.url === '/negotiated/me')
      return (req.headers.accept ?? '').includes('application/json')
        ? json(res, 200, { id: principal })
        : html(res)
    return json(res, 404, { error: 'no_route' })
  }
  const server = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return server.origin
}

function persona(whoamiPath: string) {
  return {
    handle: 'alice',
    roleLabel: 'member',
    authKind: 'cookie',
    tenantRef: 'acme',
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: whoamiPath,
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: 'alice.principal' },
    },
  }
}

const credentials = { email: '$ref(mint:email:alice)', password: '$ref(mint:secret:alice)' }
const signup = {
  kind: 'http',
  id: 'signup-alice',
  as: 'alice',
  method: 'POST',
  path: '/signup',
  headers: { 'content-type': 'application/json' },
  body: credentials,
  expectStatus: 201,
}
const login = { ...signup, id: 'login-alice', path: '/login', expectStatus: 200 }

function recipe(whoamiPath: string, steps: readonly unknown[]) {
  return {
    version: 1,
    pin: PIN,
    boot: { env: {} },
    personas: [persona(whoamiPath)],
    objects: [],
    steps,
  }
}

async function replay(origin: string, value: unknown) {
  const state = await applySeedRecipe({
    ...NO_LAB_EXT,
    recipeText: JSON.stringify(value),
    applyKey: randomBytes(16).toString('hex'),
    observedPin: PIN,
    baseOrigin: origin,
    signal: AbortSignal.timeout(3000),
  })
  return verifySeededState(state, { kind: 'skip', reason: 'rung-3 carrier regression' })
}

function driftOf(err: unknown): SeedApplyDriftError {
  assert.ok(err instanceof SeedApplyDriftError, String(err))
  return err
}

function draftAndStep(step: Record<string, unknown>) {
  const parsed = parseSeedRecipe(recipe('/me', [step]))
  const { boot, personas, objects } = parsed
  return { step: parsed.steps[0] as SeedRecipeStep, draft: { boot, personas, objects } }
}

describe('C57 rung-3 auth carriers vs security-policy response headers', () => {
  it('registers only credential carriers as needles: policy header values never scrub drift text', () => {
    const recorder = createSeedSymbolicRecorder()
    const { step } = draftAndStep(login)
    const session = 'f3a9c1d27e8b4a6f9d0c11'
    const issued = 'tok_7Qm2Lx9Vb4Zr8Kp1'
    const view = recorder.observe(step, {
      kind: 'completed',
      status: 200,
      exitCode: null,
      headers: {
        ...POLICY_HEADERS,
        'content-type': 'application/json',
        'set-cookie': `sid=${session}; Path=/; HttpOnly`,
        'x-auth-token': issued,
      },
      body: '{"ok":true}',
      minted: [],
      captured: [],
      cookies: [{ name: 'sid', value: session }],
    })
    // Real carriers are scrubbed; protocol facts stay readable to the model.
    assert.ok(!view.includes(session) && !view.includes(issued))
    assert.match(view, /"x-permitted-cross-domain-policies":"none"/)
    assert.match(view, /"x-frame-options":"DENY"/)
    assert.match(view, /"content-type":"application\/json"/)
    assert.equal(recorder.needleCount() > 0, true)
    // The exact Rung-3 drift line stays truthful: no `[header:x-permitted-cross-domain-policies]` carrier forgery.
    const detail = 'got 401 (sent cookies: none; sent headers: none) DENY nosniff application/json'
    assert.equal(recorder.redact(detail), detail)
    // A recipe that names ordinary media types compiles (the leak scan only sees genuine carriers).
    const compiled = recorder.compile(PIN, draftAndStep(login).draft, ['login-alice'])
    assert.match(compiled.recipeText, /"content-type": "application\/json"/)
  })

  it('a real Set-Cookie session replays whoami 200; a missing carrier drifts with JSON-array carrier names', async t => {
    const origin = await startApp(t)
    const report = await replay(origin, recipe('/me', [signup, login]))
    assert.equal(report.counters['seed.verify.whoami_distinct_ok'], 1)
    assert.equal(report.authProbe.get('alice'), 'ok')
    assert.match(report.principals.get('alice') ?? '', /^u[0-9a-f]{6}$/)

    // Without the login step the jar is empty: the drift names the (empty) cookie list and whoami's own headers.
    const recorder = createSeedSymbolicRecorder()
    recorder.observe(draftAndStep(login).step, {
      kind: 'completed',
      status: 200,
      exitCode: null,
      headers: { ...POLICY_HEADERS },
      body: '{}',
      minted: [],
      captured: [],
      cookies: [],
    })
    await assert.rejects(replay(origin, recipe('/me', [signup])), (err: unknown) => {
      const drift = driftOf(err)
      assert.equal(drift.reason, 'STATUS_MISMATCH')
      assert.equal(drift.path, '$.personas[0].whoami')
      const message = recorder.redact(drift.message)
      assert.match(message, /got 401 \(sent cookies: \[\]; sent headers: \["accept"\]\)/)
      assert.ok(!message.includes('[header:'), message)
      return true
    })
  })
})

describe('C57 rung-3 non-JSON whoami', () => {
  it('drifts with status, content type, size, and the carriers it sent', async t => {
    const origin = await startApp(t)
    await assert.rejects(replay(origin, recipe('/app/me', [signup, login])), (err: unknown) => {
      const drift = driftOf(err)
      assert.equal(drift.stage, 'whoami')
      assert.equal(drift.reason, 'CAPTURE_UNRESOLVED')
      assert.equal(drift.path, '$.personas[0].whoami')
      assert.match(
        drift.message,
        /response body is not JSON \(HTTP 200; content-type text\/html; charset=utf-8; \d+ bytes; sent cookies: \["sid"\]; sent headers: \["accept"\]\)/,
      )
      return true
    })
  })

  it('declares JSON intent: a content-negotiating whoami answers its API representation', async t => {
    const origin = await startApp(t)
    const report = await replay(origin, recipe('/negotiated/me', [signup, login]))
    assert.equal(report.counters['seed.verify.whoami_distinct_ok'], 1)
  })
})

describe('C57 rung-3 settle nudge names the finalize call', () => {
  async function run(t: TestContext, turns: SeedSynthToolCall[][]) {
    const root = await mkdtemp(join(tmpdir(), 'kovo-rung3-finalize-'))
    t.after(() => rm(root, { recursive: true, force: true }))
    const seen: SeedSynthTurnRequest[] = []
    let bootCount = 0
    const input: SeedSynthesizeInput = {
      branchId: 'rung3-finalize',
      driver: async req => {
        seen.push(req)
        const calls = turns[req.turn - 1]
        if (calls === undefined) throw new Error(`script exhausted at turn ${req.turn}`)
        return { text: 'done', calls, spendUsd: 0.01 }
      },
      explore: {
        runStep: async () => ({
          kind: 'completed',
          status: 201,
          exitCode: null,
          headers: { ...POLICY_HEADERS },
          body: '{"id":"u1"}',
          minted: [],
          captured: [],
          cookies: [],
        }),
      },
      cleanRoom: {
        bootFresh: async () => {
          bootCount += 1
          throw new SeedApplyDriftError(
            'whoami',
            'STATUS_MISMATCH',
            '$.personas[0].whoami',
            'expected HTTP 200, got 401 (sent cookies: []; sent headers: ["accept"])',
          )
        },
      },
      dossier: { pin: PIN, originNames: [], brief: 'finalize nudge' },
      sourceRoot: join(root, 'src-tree'),
      outDir: join(root, 'out'),
      governance: {
        budgetUsd: 5,
        timeoutSec: 30,
        signal: AbortSignal.timeout(4_000),
        nowMs: () => Date.now(),
      },
    }
    return { result: await synthesizeSeedRecipe(input), seen, bootCount: () => bootCount }
  }

  it('recorded steps whose replay drifted: the nudge spells out propose_recipe with every recorded step id', async t => {
    const { draft } = draftAndStep(signup)
    const { result, seen, bootCount } = await run(t, [
      [{ kind: 'call', callId: 'c1', tool: 'set_draft', arguments: { ...draft } }],
      [{ kind: 'call', callId: 'c2', tool: 'run_step', arguments: { step: signup } }],
      [{ kind: 'call', callId: 'c3', tool: 'run_step', arguments: { step: login } }],
      [],
      [],
      [],
    ])
    assert.equal(result.stopReason, 'model_settled_without_tool_call')
    assert.equal(result.lastDrift?.path, '$.personas[0].whoami')
    assert.equal(result.counters['seed.synthesize.steps_recorded'], 2)
    // The first settle host-finalized the unreplayed work; the second (nothing new) is nudged once.
    assert.equal(result.counters['seed.synthesize.settle_finalizes'], 1)
    assert.equal(bootCount(), 1)
    assert.equal(result.counters['seed.synthesize.settle_nudges'], 1)
    const nudge = (seen[5]?.messages ?? []).find(m => m.content.includes('"hostNudge"'))
    assert.equal(nudge?.role, 'user')
    const text = (JSON.parse(nudge?.content ?? '{}') as { hostNudge: string }).hostNudge
    assert.match(
      text,
      /The last clean-room replay drifted \(STATUS_MISMATCH at \$\.personas\[0\]\.whoami\)/,
    )
    assert.ok(text.includes('propose_recipe {"stepIds":["signup-alice","login-alice"]}'), text)
    assert.match(text, /declare_need/)
    assert.deepEqual(seen[5]?.messages.slice(0, seen[4]?.messages.length), seen[4]?.messages)
    assert.equal(result.kvPrefix.mutations, 0)
  })
})
