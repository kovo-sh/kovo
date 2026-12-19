/**
 * C57 Rung-3 regression after `78bb41ba2`: every fixture recorded 9–21 steps, settled without a tool call, ignored
 * the one-shot nudge, and exited `ended_without_recipe` with `lastDrift: null` and `0` clean replays. The recorded
 * work never reached the clean room. Now a tool-less settle that leaves a draft plus recorded steps no clean-room
 * replay has judged since their last change is submitted as-is (draft + every recorded step, recording order) through
 * the same clean-room path as `propose_recipe`, against a real loopback app and the real `applySeedRecipe` replay.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import {
  type SeedSynthesizeInput,
  synthesizeSeedRecipe,
  type SeedSynthToolCall,
  type SeedSynthTurnRequest,
} from '../src/server/runtime/lab/seed-synthesizer.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

/** Generic cookie-session app: `POST /signup`, `POST /login` (session `Set-Cookie`), `GET /me` (JSON principal). */
async function startApp(t: TestContext): Promise<string> {
  const users = new Map<string, { id: string; password: string }>()
  const sessions = new Map<string, string>()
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
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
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
    const principal = sessions.get(sid)
    if (principal === undefined) return json(res, 401, { error: 'signed_out' })
    if (req.url === '/me') return json(res, 200, { id: principal })
    return json(res, 404, { error: 'no_route' })
  }
  const server = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return server.origin
}

const draft = {
  boot: { env: {} },
  personas: [
    {
      handle: 'alice',
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef: 'acme',
      privilege: 'member',
      whoami: {
        method: 'GET',
        path: '/me',
        expectStatus: 200,
        principalIdCapture: { pointer: '/id', capture: 'alice.principal' },
      },
    },
  ],
  objects: [],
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

const call = (callId: string, tool: string, args: Record<string, unknown>): SeedSynthToolCall => ({
  kind: 'call',
  callId,
  tool,
  arguments: args,
})
const setDraft = call('c-draft', 'set_draft', { ...draft })
const runStep = (step: Record<string, unknown>): SeedSynthToolCall =>
  call(`c-${String(step.id)}`, 'run_step', { step })

async function synthesize(t: TestContext, turns: SeedSynthToolCall[][]) {
  const origin = await startApp(t)
  const root = await mkdtemp(join(tmpdir(), 'kovo-rung3-settle-finalize-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const seen: SeedSynthTurnRequest[] = []
  let boots = 0
  const input: SeedSynthesizeInput = {
    branchId: 'rung3-settle-finalize',
    driver: async req => {
      seen.push(req)
      const calls = turns[req.turn - 1]
      if (calls === undefined) throw new Error(`script exhausted at turn ${req.turn}`)
      // The live failure shape: prose only, no tool call.
      return {
        text: calls.length === 0 ? 'The recipe steps are recorded.' : '',
        calls,
        spendUsd: 0.01,
      }
    },
    explore: {
      runStep: async () => ({
        kind: 'completed',
        status: 201,
        exitCode: null,
        headers: { 'content-type': 'application/json' },
        body: '{"ok":true}',
        minted: [],
        captured: [],
        cookies: [],
      }),
    },
    cleanRoom: {
      bootFresh: async () => {
        boots += 1
        return {
          applyInput: {
            applyKey: randomBytes(16).toString('hex'),
            observedPin: PIN,
            baseOrigin: origin,
            origins: new Map<string, string>(),
            extHost: {} as LabExternalServicesHost,
            containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
            browser: { kind: 'unavailable', reason: 'no browser hook in this test' },
          },
          dispose: async () => {},
        }
      },
    },
    dossier: { pin: PIN, originNames: [], brief: 'settle finalize' },
    sourceRoot: join(root, 'src-tree'),
    outDir: join(root, 'out'),
    governance: {
      budgetUsd: 5,
      timeoutSec: 30,
      signal: AbortSignal.timeout(4_000),
      nowMs: () => Date.now(),
    },
  }
  return { result: await synthesizeSeedRecipe(input), seen, boots: () => boots }
}

function hostFinalizeOf(req: SeedSynthTurnRequest | undefined) {
  const message = (req?.messages ?? []).findLast(m => m.content.includes('"hostFinalize"'))
  assert.equal(message?.role, 'user')
  return (
    JSON.parse(message?.content ?? '{}') as {
      hostFinalize: {
        call: { tool: string; stepIds: string[] }
        result: { ok: boolean; drift?: { reason: string; path: string } }
      }
    }
  ).hostFinalize
}

describe('C57 rung-3 settle with unreplayed recorded steps', () => {
  it('78bb41ba2 shape: recorded steps + prose settle run the clean-stack replay and accept the recipe', async t => {
    const { result, seen, boots } = await synthesize(t, [
      [setDraft],
      [runStep(signup)],
      [runStep(login)],
      [],
    ])
    assert.equal(result.outcome.kind, 'accepted')
    assert.equal(result.stopReason, 'clean_replay_verified')
    assert.equal(result.lastDrift, null)
    assert.equal(boots(), 1)
    assert.equal(result.counters['seed.synthesize.settle_finalizes'], 1)
    assert.equal(result.counters['seed.synthesize.clean_replay_verified'], 1)
    assert.equal(result.counters['seed.synthesize.settle_nudges'], 0)
    assert.equal(
      seen.length,
      4,
      'an accepted settle-finalize ends the run without another model turn',
    )
    if (result.outcome.kind !== 'accepted') throw new Error('unreachable')
    const recipe = JSON.parse(await readFile(result.outcome.recipePath, 'utf8')) as {
      steps: { id: string }[]
    }
    assert.deepEqual(
      recipe.steps.map(s => s.id),
      ['signup-alice', 'login-alice'],
    )
    assert.equal(result.outcome.verify['seed.verify.whoami_distinct_ok'], 1)
    assert.equal(result.kvPrefix.mutations, 0)
  })

  it('a drifting settle-finalize feeds the drift back; repaired work is finalized again on the next settle', async t => {
    const { result, seen, boots } = await synthesize(t, [
      [setDraft],
      [runStep(signup)],
      [],
      [runStep(login)],
      [],
    ])
    // First settle: signup only, whoami has no session -> typed drift appended as a host message.
    const first = hostFinalizeOf(seen[3])
    assert.deepEqual(first.call, { tool: 'propose_recipe', stepIds: ['signup-alice'] })
    assert.equal(first.result.ok, false)
    assert.equal(first.result.drift?.reason, 'STATUS_MISMATCH')
    assert.equal(first.result.drift?.path, '$.personas[0].whoami')
    assert.deepEqual(seen[3]?.messages.slice(0, seen[2]?.messages.length), seen[2]?.messages)
    // Second settle: the new login step is unreplayed work -> finalized again and accepted.
    assert.equal(result.outcome.kind, 'accepted')
    assert.equal(boots(), 2)
    assert.equal(result.counters['seed.synthesize.settle_finalizes'], 2)
    assert.equal(result.counters['seed.synthesize.clean_replay_drift'], 1)
    assert.equal(result.counters['seed.synthesize.settle_nudges'], 0)
    assert.equal(result.kvPrefix.mutations, 0)
  })

  it('a settle with nothing new since the last replay is nudged once, then ends with the last drift', async t => {
    const { result, seen, boots } = await synthesize(t, [[setDraft], [runStep(signup)], [], [], []])
    assert.equal(boots(), 1, 'already-judged work is never replayed again')
    assert.equal(result.counters['seed.synthesize.settle_finalizes'], 1)
    assert.equal(result.counters['seed.synthesize.settle_nudges'], 1)
    assert.equal(seen.length, 5)
    assert.deepEqual(result.outcome, { kind: 'ended_without_recipe' })
    assert.equal(result.stopReason, 'model_settled_without_tool_call')
    assert.equal(result.lastDrift?.path, '$.personas[0].whoami')
  })

  it("clean twin: the model's own drifting propose_recipe is not re-submitted by the host on settle", async t => {
    const propose = call('c-propose', 'propose_recipe', { stepIds: ['signup-alice'] })
    const { result, boots } = await synthesize(t, [
      [setDraft],
      [runStep(signup), runStep(login)],
      [propose],
      [],
      [],
    ])
    assert.equal(boots(), 1)
    assert.equal(result.counters['seed.synthesize.settle_finalizes'], 0)
    assert.equal(result.counters['seed.synthesize.settle_nudges'], 1)
    assert.deepEqual(result.outcome, { kind: 'ended_without_recipe' })
    assert.equal(result.lastDrift?.reason, 'STATUS_MISMATCH')
  })

  it('clean twin: a settle with no recorded steps keeps the plain one-shot nudge (no clean room)', async t => {
    const { result, boots } = await synthesize(t, [[setDraft], [], []])
    assert.equal(boots(), 0)
    assert.equal(result.counters['seed.synthesize.settle_finalizes'], 0)
    assert.equal(result.counters['seed.synthesize.settle_nudges'], 1)
    assert.deepEqual(result.outcome, { kind: 'ended_without_recipe' })
  })
})
