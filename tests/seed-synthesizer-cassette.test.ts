/**
 * c57 M4 synthesizer Rung-2 cassette: a scripted turn driver over the real synthesis loop, a scripted dirty-stack
 * executor that echoes raw host-minted and app-issued secrets, and a REAL clean-room gate (`applySeedRecipe` +
 * `verifySeededState`) against a fresh 127.0.0.1 app booted per proposal.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { parseSeedRecipe, type SeedRecipeStep } from '../src/domain/seed-recipe.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import {
  createSeedSymbolicRecorder,
  type SeedExploreObservation,
} from '../src/server/runtime/lab/seed-symbolic-recorder.ts'
import {
  type SeedCleanRoomPort,
  type SeedExplorePort,
  type SeedSynthesizeInput,
  synthesizeSeedRecipe,
  type SeedSynthToolCall,
  type SeedSynthTurnDriver,
  type SeedSynthTurnRequest,
  type SeedSynthTurnResult,
} from '../src/server/runtime/lab/seed-synthesizer.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { err, ok } from '../src/server/core/fx/result.ts'
import { seedDriftOf, seedOk } from './helpers/seed-results.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: { 'postgres:16': `sha256:${'d'.repeat(64)}` },
}

/** Raw dirty-stack values: none may ever reach the model or the compiled recipe. */
const RAW = {
  sessionA: 'f3a9c1d27e8b4a6f9d0c',
  sessionB: '0c9d8e7f6a5b4c3d2e1f',
  alicePw: 'Alice-Pw-7f3k9q',
  bobPw: 'Bob-Pw-2m8x4z',
  aliceEmail: 'alice-7f3k9q@lab.test',
  canary: 'kovo_tc_A1b2C3d4E5f6G7h8',
  noteId: 'n7701',
} as const

// ------------------------------------------------------------------------------------------------ recipe pieces

function persona(handle: string, tenantRef: string) {
  return {
    handle,
    roleLabel: 'member',
    authKind: 'cookie',
    tenantRef,
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
    },
  }
}

const DRAFT = {
  boot: { env: {} },
  personas: [persona('alice', 'acme'), persona('bob', 'globex')],
  objects: [
    {
      visibility: 'private',
      slug: 'note-a',
      ownerHandle: 'alice',
      readback: {
        as: 'alice',
        method: 'GET',
        path: '/notes/$ref(capture:note-a.id)',
        expectStatus: 200,
        expectContains: ['$ref(mint:canary:acme:note-a)'],
      },
    },
  ],
}

function signup(handle: string, tenant: string, capture: string) {
  return {
    kind: 'http',
    id: `signup-${handle}`,
    as: handle,
    method: 'POST',
    path: '/signup',
    body: { email: `$ref(mint:email:${handle})`, password: `$ref(mint:secret:${handle})`, tenant },
    expectStatus: 201,
    capture: { [capture]: '/session_token' },
  }
}

const NOTE_STEP = {
  kind: 'http',
  id: 'note-a',
  as: 'alice',
  method: 'POST',
  path: '/notes',
  body: { body: '$ref(mint:canary:acme:note-a)' },
  expectStatus: 201,
  capture: { 'note-a.id': '/id' },
}

// ------------------------------------------------------------------------------------------------ fixtures

/** Fresh multi-tenant notes app (one per clean-room boot). */
async function startApp(t: TestContext): Promise<string> {
  let nextId = randomBytes(2).readUInt16BE(0)
  const sessions = new Map<string, { userId: string; tenant: string }>()
  const notes = new Map<string, string>()
  const json = (
    res: ServerResponse,
    status: number,
    body: unknown,
    headers: Record<string, string> = {},
  ) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  }
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = chunks.length
      ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, string>)
      : {}
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
    const session = sid === undefined ? undefined : sessions.get(sid)
    const url = req.url ?? '/'
    if (req.method === 'POST' && url === '/signup') {
      const token = randomBytes(12).toString('hex')
      const userId = `u${nextId++}`
      sessions.set(token, { userId, tenant: body.tenant ?? '' })
      return json(
        res,
        201,
        { id: userId, session_token: token },
        { 'set-cookie': `sid=${token}; Path=/` },
      )
    }
    if (!session) return json(res, 401, { error: 'signed_out' })
    if (req.method === 'GET' && url === '/me') return json(res, 200, { id: session.userId })
    if (req.method === 'POST' && url === '/notes') {
      const id = `n${nextId++}`
      notes.set(id, body.body ?? '')
      return json(res, 201, { id })
    }
    const note = /^\/notes\/([a-z0-9]+)$/.exec(url)
    if (req.method === 'GET' && note) {
      const found = notes.get(note[1] ?? '')
      return found === undefined
        ? json(res, 404, { error: 'not_found' })
        : json(res, 200, { body: found })
    }
    return json(res, 404, { error: 'no_route' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return listener.origin
}

async function cleanRoomPort(
  t: TestContext,
  root: string,
): Promise<SeedCleanRoomPort & { boots: () => number }> {
  let boots = 0
  return {
    boots: () => boots,
    async bootFresh() {
      boots += 1
      const origin = await startApp(t)
      const extHost = await LabExternalServicesHost.create(
        { issuer: 'http://idp.lab.test/', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
        {
          statePath: join(root, `ext-${boots}.json`),
          socketDir: root,
          loopback: 'disabled',
          nowMs: () => Date.now(),
        },
      )
      return ok({
        applyInput: {
          applyKey: `clean-room-${boots}`,
          observedPin: PIN,
          baseOrigin: origin,
          origins: new Map(),
          extHost,
          containerExec: { kind: 'denied', reason: 'no --allow-exec' },
          browser: { kind: 'unavailable', reason: 'no browser hook in cassette' },
        },
        dispose: async () => {},
      })
    },
  }
}

/** Scripted dirty exploratory stack echoing raw secrets in bodies, headers, captures, and cookies. */
const dirtyStack: SeedExplorePort = {
  async runStep({ step }): Promise<SeedExploreObservation> {
    const base = { kind: 'completed' as const, status: 201, exitCode: null }
    switch (step.id) {
      case 'signup-alice':
        return {
          ...base,
          minted: [
            { ref: '$ref(mint:secret:alice)', value: RAW.alicePw },
            { ref: '$ref(mint:email:alice)', value: RAW.aliceEmail },
          ],
          captured: [{ ref: '$ref(capture:alice.session)', value: RAW.sessionA }],
          cookies: [{ name: 'sid', value: RAW.sessionA }],
          headers: { 'set-cookie': `sid=${RAW.sessionA}; Path=/` },
          body: JSON.stringify({
            id: 'u101',
            session_token: RAW.sessionA,
            greeting: `welcome ${RAW.aliceEmail} (${RAW.alicePw})`,
            resume: `/resume?t=${RAW.sessionA}`,
          }),
        }
      case 'signup-bob':
        return {
          ...base,
          minted: [{ ref: '$ref(mint:secret:bob)', value: RAW.bobPw }],
          captured: [{ ref: '$ref(capture:bob.session)', value: RAW.sessionB }],
          cookies: [{ name: 'sid', value: RAW.sessionB }],
          headers: {},
          body: JSON.stringify({ id: 'u102', invite: `/join?code=${RAW.sessionB}` }),
        }
      case 'note-a':
        return {
          ...base,
          minted: [{ ref: '$ref(mint:canary:acme:note-a)', value: RAW.canary }],
          captured: [{ ref: '$ref(capture:note-a.id)', value: RAW.noteId }],
          cookies: [{ name: 'sid', value: RAW.sessionA }],
          headers: {},
          body: JSON.stringify({
            id: RAW.noteId,
            body: RAW.canary,
            echo: `owner session ${RAW.sessionA}`,
          }),
        }
      default:
        throw new Error(`cassette has no dirty-stack response for ${step.id}`)
    }
  },
}

type Turn = (req: SeedSynthTurnRequest) => SeedSynthTurnResult

function cassette(turns: readonly Turn[]): {
  driver: SeedSynthTurnDriver
  seen: SeedSynthTurnRequest[]
} {
  const seen: SeedSynthTurnRequest[] = []
  return {
    seen,
    driver: async req => {
      seen.push(req)
      const turn = turns[req.turn - 1]
      if (!turn) throw new Error(`cassette exhausted at turn ${req.turn}`)
      return ok(turn(req))
    },
  }
}

let callSeq = 0
const call = (tool: string, args: Record<string, unknown>): SeedSynthToolCall => ({
  kind: 'call',
  callId: `call_${++callSeq}`,
  tool,
  arguments: args,
})
const turnOf = (...calls: SeedSynthToolCall[]): SeedSynthTurnResult => ({
  text: '',
  calls,
  spendUsd: 0.01,
})

async function scratch(t: TestContext): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'c57-synth-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  return root
}

function baseInput(
  root: string,
  driver: SeedSynthTurnDriver,
  cleanRoom: SeedCleanRoomPort,
): SeedSynthesizeInput {
  return {
    branchId: 'seed-synth',
    driver,
    explore: dirtyStack,
    cleanRoom,
    dossier: { pin: PIN, originNames: [], brief: 'two tenants, one private note per tenant owner' },
    sourceRoot: join(root, 'src-tree'),
    outDir: join(root, 'out'),
    governance: {
      budgetUsd: 5,
      timeoutSec: 30,
      signal: AbortSignal.timeout(4000),
      nowMs: () => Date.now(),
    },
  }
}

const lastUser = (req: SeedSynthTurnRequest): string =>
  [...req.messages].reverse().find(m => m.role === 'user')?.content ?? ''

// ------------------------------------------------------------------------------------------------ tests

describe('c57 seed synthesizer cassette', () => {
  it('frozen KV prefix, capture+mint redaction, drift feedback, clean-room acceptance, no needs file', async t => {
    const root = await scratch(t)
    await mkdir(join(root, 'src-tree'))
    const cleanRoom = await cleanRoomPort(t, root)
    const { driver, seen } = cassette([
      () =>
        turnOf(
          call('set_draft', DRAFT),
          call('run_step', { step: signup('alice', 'acme', 'alice.session') }),
          call('run_step', { step: signup('bob', 'globex', 'bob.session') }),
        ),
      // Dirty-state dependence: bob's signup is left out, so a fresh stack has no bob session.
      () =>
        turnOf(
          call('run_step', { step: NOTE_STEP }),
          call('propose_recipe', { stepIds: ['signup-alice', 'note-a'] }),
        ),
      req => {
        const facts = JSON.parse(lastUser(req)) as { hostFacts: Record<string, unknown> }
        assert.deepEqual(facts.hostFacts.lastDriftSite, {
          stage: 'whoami',
          reason: 'STATUS_MISMATCH',
          path: '$.personas[1].whoami',
          detail: (facts.hostFacts.lastDriftSite as { detail: string }).detail,
        })
        assert.deepEqual(facts.hostFacts.recordedStepIds, ['signup-alice', 'signup-bob', 'note-a'])
        assert.equal(facts.hostFacts.budgetUsd, 5)
        assert.equal(facts.hostFacts.timeoutSec, 30)
        return turnOf(call('propose_recipe', { stepIds: ['signup-alice', 'signup-bob', 'note-a'] }))
      },
    ])
    const result = await synthesizeSeedRecipe(baseInput(root, driver, cleanRoom))

    // (a) frozen Turn-0 prefix + verbatim append-only history.
    assert.equal(result.kvPrefix.mutations, 0)
    assert.equal(seen.length, 3)
    for (const [i, req] of seen.entries()) {
      assert.deepEqual(req.messages.slice(0, 2), seen[0]!.messages.slice(0, 2))
      if (i > 0)
        assert.deepEqual(req.messages.slice(0, seen[i - 1]!.messages.length), seen[i - 1]!.messages)
    }

    // (b) host-minted AND app-issued values never reach the model; observations carry the symbolic slots.
    const transcript = seen
      .at(-1)!
      .messages.map(m => m.content)
      .join('\n')
    for (const [name, value] of Object.entries(RAW))
      assert.ok(!transcript.includes(value), `raw ${name} reached the model`)
    for (const slot of [
      '/resume?t=$ref(capture:alice.session)',
      'welcome $ref(mint:email:alice) ($ref(mint:secret:alice))',
      '/join?code=$ref(capture:bob.session)',
      'owner session $ref(capture:alice.session)',
      '$ref(capture:note-a.id)',
    ])
      assert.ok(transcript.includes(slot), `observation lacks symbolic slot ${slot}`)

    // (c) one drift fed back, then a verified clean replay accepted the recipe on a second fresh stack.
    assert.equal(cleanRoom.boots(), 2)
    assert.equal(result.counters['seed.synthesize.clean_replay_drift'], 1)
    assert.ok(result.counters['seed.synthesize.clean_replay_verified'] > 0)
    assert.equal(result.outcome.kind, 'accepted')
    if (result.outcome.kind !== 'accepted') return
    assert.equal(result.outcome.verify['seed.verify.whoami_distinct_ok'], 2)
    assert.equal(result.outcome.verify['seed.verify.owner_canaries_ok'], 1)
    assert.equal(result.outcome.recipePath, join(root, 'out', 'seed-recipe.json'))
    const recipeText = await readFile(result.outcome.recipePath, 'utf8')
    assert.equal(result.outcome.recipeSha256, createHash('sha256').update(recipeText).digest('hex'))
    for (const [name, value] of Object.entries(RAW))
      assert.ok(!recipeText.includes(value), `raw ${name} in recipe`)
    assert.deepEqual(
      seedOk(parseSeedRecipe(JSON.parse(recipeText))).steps.map(s => s.id),
      ['signup-alice', 'signup-bob', 'note-a'],
    )

    // (d) zero declared needs: no SEEDING_NEEDS.md.
    assert.equal(result.seedingNeedsPath, null)
    await assert.rejects(stat(join(root, 'out', 'SEEDING_NEEDS.md')), { code: 'ENOENT' })
  })

  it('emits SEEDING_NEEDS.md only from verified file:line declare_need evidence', async t => {
    const root = await scratch(t)
    await mkdir(join(root, 'src-tree', 'lib'), { recursive: true })
    await writeFile(
      join(root, 'src-tree', 'lib', 'license.ts'),
      [
        'export function boot() {',
        '  // startup gate',
        '  requireRsaLicense(process.env.LICENSE_PEM)',
        '}',
        '',
      ].join('\n'),
    )
    const cleanRoom = await cleanRoomPort(t, root)
    const need = (fileLine: string) =>
      call('declare_need', {
        reason: 'startup requires a vendor-signed RSA license',
        fileLine,
        unblockAction: 'place a vendor license PEM in the lab boot env',
      })
    const { driver, seen } = cassette([
      () => turnOf(need('lib/license.ts:3'), need('lib/license.ts:99'), need('../escape.ts:1')),
      () => turnOf(),
    ])
    const result = await synthesizeSeedRecipe(baseInput(root, driver, cleanRoom))
    assert.equal(result.outcome.kind, 'needs_declared')
    assert.equal(result.counters['seed.synthesize.needs_declared'], 1)
    assert.equal(cleanRoom.boots(), 0)
    const toolText = seen[1]!.messages.filter(m => m.role === 'tool').map(m => m.content)
    assert.match(toolText[1] ?? '', /NEED_EVIDENCE_UNVERIFIED: lib\/license\.ts:99/)
    assert.match(toolText[2] ?? '', /NEED_EVIDENCE_UNVERIFIED: \.\.\/escape\.ts:1/)
    assert.equal(result.seedingNeedsPath, join(root, 'out', 'SEEDING_NEEDS.md'))
    const md = await readFile(result.seedingNeedsPath, 'utf8')
    assert.match(md, /^## 1\. startup requires a vendor-signed RSA license$/m)
    assert.match(md, /Evidence: `lib\/license\.ts:3`/)
    assert.match(md, /requireRsaLicense\(process\.env\.LICENSE_PEM\)/)
    assert.doesNotMatch(md, /license\.ts:99|escape\.ts/)
    await assert.rejects(stat(join(root, 'out', 'seed-recipe.json')), { code: 'ENOENT' })
  })

  it('compile rejects a recipe that carries a registered app-issued value literally', async () => {
    const recorder = createSeedSymbolicRecorder()
    const { boot, personas, objects, steps } = seedOk(
      parseSeedRecipe({
        version: 1,
        pin: PIN,
        ...DRAFT,
        steps: [signup('alice', 'acme', 'alice.session')],
      }),
    )
    const step = steps[0] as SeedRecipeStep
    const raw = await dirtyStack.runStep({
      step,
      draft: { boot, personas, objects },
      signal: AbortSignal.timeout(1000),
    })
    assert.ok(!recorder.observe(step, raw).includes(RAW.sessionA))
    const leaky = { boot: { env: { RESUME: RAW.sessionA } }, personas, objects }
    const leak = seedDriftOf(recorder.compile(PIN, leaky, ['signup-alice']))
    assert.equal(leak.reason, 'RECIPE_PLAINTEXT_SECRET_FORBIDDEN')
    assert.equal(leak.path, '$.boot.env.RESUME')
    assert.equal(recorder.redactExact(`boot ${RAW.sessionA}`), 'boot $ref(capture:alice.session)')
  })

  it('ends on the operator budget, never on a turn count', async t => {
    const root = await scratch(t)
    const cleanRoom = await cleanRoomPort(t, root)
    const spend: Turn = () => ({
      text: '',
      calls: [call('propose_recipe', { stepIds: [] })],
      spendUsd: 2,
    })
    const { driver, seen } = cassette([spend, spend, spend, spend])
    const result = await synthesizeSeedRecipe(baseInput(root, driver, cleanRoom))
    assert.deepEqual(result.outcome, { kind: 'budget_exhausted' })
    assert.equal(seen.length, 3)
    assert.equal(result.spendUsd, 6)
    assert.match(seen[0]!.messages.at(-1)?.content ?? '', /"budgetUsd":5/)
  })

  it('reports what a turn cost that the budget then refused', async t => {
    const root = await scratch(t)
    const cleanRoom = await cleanRoomPort(t, root)
    const call1 = call('propose_recipe', { stepIds: [] })
    const driver: SeedSynthTurnDriver = async ({ turn }) =>
      turn === 1
        ? ok({ text: '', calls: [call1], spendUsd: 0.4 })
        : err({ kind: 'over_budget', spendUsd: 0.05 })
    const result = await synthesizeSeedRecipe(baseInput(root, driver, cleanRoom))
    assert.deepEqual(result.outcome, { kind: 'budget_exhausted' })
    assert.equal(result.spendUsd.toFixed(4), '0.4500')
  })
})
