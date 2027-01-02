/**
 * What ended a seed request is named for what it is. A stopped run is no answer of the app, so it unwinds instead of
 * becoming a drift of the seed; a header HTTP cannot carry is a fault of the seed, not an app that did not answer.
 */
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { SeedRecipeStep } from '../src/domain/seed-recipe.ts'
import { runSeedCli, type SeedCliDeps } from '../src/server/app/cli/seed-cli.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { globalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { createSeedExploreSession } from '../src/server/runtime/lab/seed-apply.ts'
import {
  type SeedSynthToolCall,
  synthesizeSeedRecipe,
} from '../src/server/runtime/lab/seed-synthesizer.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}
const NO_LAB_EXT = {
  extHost: {} as LabExternalServicesHost,
  origins: new Map<string, string>(),
  containerExec: { kind: 'denied', reason: 'not offered here' },
  browser: { kind: 'unavailable', reason: 'not offered here' },
} as const
const persona = {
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
} as const
const step = (headers: Record<string, string> = {}) =>
  ({
    ...{ kind: 'http', id: 'hello', as: null, method: 'GET', path: '/hello' },
    ...{ headers, expectStatus: 200 },
  }) satisfies SeedRecipeStep
const DRAFT = { boot: { env: {} }, personas: [persona], objects: [] }
const draft = { ...DRAFT, personas: [{ ...persona }] }

/** An app that answers nothing; `asked` runs when a request arrives. */
const silentApp = async (t: TestContext, asked: () => void): Promise<string> =>
  (await listenDisposable(t, asked)).origin

async function scratch(t: TestContext): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'seed-misread-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  return root
}

/** `kovo seed apply --origin <baseOrigin>` of a recipe with one step. */
async function applyCli(
  t: TestContext,
  baseOrigin: string,
  signal: AbortSignal,
  flags: readonly string[],
): Promise<{ exit: number; error: { code: string; message: string }; lines: string }> {
  const root = await scratch(t)
  const compose = join(root, 'compose.yaml')
  const recipe = join(root, 'seed-recipe.json')
  await writeFile(compose, 'services: {}\n')
  await writeFile(recipe, JSON.stringify({ version: 1, pin: PIN, ...DRAFT, steps: [step()] }))
  const lines: string[] = []
  const deps: SeedCliDeps = {
    lab: {
      observePin: async () => PIN,
      bootFresh: async () => assert.fail('a running lab is attached'),
      attach: async () => ({
        ...{ baseOrigin, origins: new Map(), bootGenerationId: 'boot-1' },
        exec: { run: async () => assert.fail('no exec') },
        browser: NO_LAB_EXT.browser,
        dbPlant: { kind: 'unavailable', reason: 'not offered here' },
        dispose: async () => undefined,
      }),
    },
    synth: { kind: 'unavailable', reason: 'not offered here' },
    ext: {
      seed: {
        issuer: 'http://idp.lab.test/',
        tokenLifetimeSec: 300,
        captureBudgetBytes: 1 << 20,
      },
      socketBaseDir: tmpdir(),
      socketAccess: { kind: 'owner_only' },
    },
    signal,
    nowMs: Date.now,
    stdout: line => lines.push(line),
    stderr: line => lines.push(line),
  }
  const argv = ['apply', '--origin', baseOrigin, '--repo', root, '--compose-file', compose]
  argv.push('--recipe', recipe, '--out-dir', join(root, 'gen', 'boot-1'))
  argv.push('--apply-key-file', join(root, 'apply.key'), '--json', ...flags)
  const exit = await runSeedCli(argv, deps)
  const { error } = JSON.parse(lines.at(-1) ?? '{}') as { error: { code: string; message: string } }
  return { exit, error, lines: lines.join('\n') }
}

describe('a stopped run is not a drift of the seed', () => {
  it('a seed step unwinds with the reason of the stop', async t => {
    const stop = new AbortController()
    const reason = new Error('the operator stopped')
    const baseOrigin = await silentApp(t, () => stop.abort(reason))
    const session = createSeedExploreSession({ ...NO_LAB_EXT, observedPin: PIN, baseOrigin })
    await assert.rejects(
      session.runStep({ step: step(), draft, signal: stop.signal }),
      (err: unknown) => err === reason,
    )
  })

  it('a seed step unwinds when the kill switch trips', async t => {
    t.after(() => globalKillSwitch.resetAll())
    const baseOrigin = await silentApp(t, () =>
      globalKillSwitch.trip({ reason: 'test', trippedBy: 'test' }),
    )
    const session = createSeedExploreSession({ ...NO_LAB_EXT, observedPin: PIN, baseOrigin })
    await assert.rejects(
      session.runStep({ step: step(), draft, signal: AbortSignal.timeout(4_000) }),
      (err: unknown) => err instanceof KillSwitchTrippedError,
    )
  })

  it('a synthesis stopped in its clean-room replay ends as aborted, with no drift', async t => {
    const stop = new AbortController()
    const root = await scratch(t)
    const baseOrigin = await silentApp(t, () => stop.abort())
    const call = (tool: string, args: Record<string, unknown>): SeedSynthToolCall => ({
      ...{ kind: 'call', callId: tool, tool, arguments: args },
    })
    let disposed = 0
    const stack = {
      applyInput: { ...NO_LAB_EXT, applyKey: 'k', observedPin: PIN, baseOrigin },
      dispose: async () => void (disposed += 1),
    }
    const result = await synthesizeSeedRecipe({
      branchId: 'stopped',
      driver: async () =>
        ok({
          ...{ text: '', spendUsd: 0.01 },
          calls: [call('set_draft', DRAFT), call('propose_recipe', { stepIds: [] })],
        }),
      explore: { runStep: async () => assert.fail('no step is explored') },
      cleanRoom: { bootFresh: async () => ok(stack) },
      dossier: { pin: PIN, originNames: [], brief: 'stopped' },
      sourceRoot: root,
      outDir: join(root, 'out'),
      governance: { budgetUsd: 5, timeoutSec: 30, signal: stop.signal, nowMs: Date.now },
    })
    assert.deepEqual(result.outcome, { kind: 'aborted' })
    assert.equal(result.lastDrift, null)
    assert.equal(result.counters['seed.synthesize.clean_replay_drift'], 0)
    assert.equal(disposed, 1)
  })

  it('`kovo seed apply` stopped by the operator exits 1, not with the drift exit 2', async t => {
    const stop = new AbortController()
    const baseOrigin = await silentApp(t, () => stop.abort())
    const { exit, error, lines } = await applyCli(t, baseOrigin, stop.signal, [])
    assert.deepEqual([exit, error.code], [1, 'SEED_CLI_ERROR'], lines)
  })

  it('`kovo seed apply` at the end of its `--timeout-sec` exits 1 and says so', async t => {
    let asked = 0
    const baseOrigin = await silentApp(t, () => void (asked += 1))
    const never = new AbortController().signal
    const { exit, error, lines } = await applyCli(t, baseOrigin, never, ['--timeout-sec', '1'])
    assert.equal(asked, 1, lines)
    assert.equal(exit, 1, lines)
    assert.deepEqual(error, {
      code: 'SEED_CLI_ERROR',
      message: 'The operation was aborted due to timeout',
    })
  })
})

it('a header HTTP cannot carry is a fault of the seed, named without its value', async t => {
  let asked = 0
  const baseOrigin = await silentApp(t, () => void (asked += 1))
  const session = createSeedExploreSession({ ...NO_LAB_EXT, observedPin: PIN, baseOrigin })
  for (const value of ['first\nsecond', 'snow \u2603', 'bell \u0007']) {
    const signal = AbortSignal.timeout(4_000)
    const seen = await session.runStep({ step: step({ 'X-Note': value }), draft, signal })
    assert.equal(seen.kind, 'drift')
    if (seen.kind !== 'drift') return
    assert.equal(seen.site.reason, 'HEADER_UNSENDABLE', seen.site.detail)
    assert.equal(seen.site.path, '$.steps[0].headers.X-Note')
    assert.ok(!seen.site.detail.includes(value), seen.site.detail)
  }
  assert.equal(asked, 0)
})

describe('a header HTTP cannot carry is named where its value comes from', () => {
  const asAlice = (id: string, more: object = {}) =>
    ({ ...step(), id, as: 'alice', ...more }) as const
  const signal = () => AbortSignal.timeout(4_000)

  it('the `extraHeaders` entry of the persona, unless the step sets that header itself', async t => {
    const app = await listenDisposable(t, (_req, res) => {
      res.setHeader('content-type', 'application/json').end('{"token":"first\\nsecond"}')
    })
    const session = createSeedExploreSession({
      ...{ ...NO_LAB_EXT, observedPin: PIN, baseOrigin: app.origin },
    })
    const personas = [{ ...persona, extraHeaders: { 'X-Token': '$ref(capture:token)' } }]
    const run = (one: SeedRecipeStep) =>
      session.runStep({ step: one, draft: { ...draft, personas }, signal: signal() })
    const login = await run({ ...step(), id: 'login', capture: { token: '/token' } })
    assert.equal(login.kind, 'completed')
    const seen = await run(asAlice('next'))
    if (seen.kind !== 'drift') return assert.fail(seen.kind)
    assert.equal(seen.site.reason, 'HEADER_UNSENDABLE')
    assert.equal(seen.site.path, '$.personas[0].extraHeaders.X-Token')
    assert.match(seen.site.detail, /\$\.steps\[0\]/)
    assert.ok(!seen.site.detail.includes('second'), seen.site.detail)
    const own = await run(asAlice('own', { headers: { 'x-token': 'snow \u2603' } }))
    if (own.kind !== 'drift') return assert.fail(own.kind)
    assert.equal(own.site.path, '$.steps[0].headers.x-token')
  })

  it('the cookie jar of the persona', async t => {
    const baseOrigin = await silentApp(t, () => assert.fail('nothing is sent'))
    const cookies = [{ name: 'sid', value: 'snow \u2603' }]
    const session = createSeedExploreSession({
      ...{ ...NO_LAB_EXT, observedPin: PIN, baseOrigin },
      browser: { kind: 'available', run: async () => ({ kind: 'completed', cookies }) },
    })
    const login = { kind: 'browser', id: 'login', as: 'alice' } as const
    const actions = [{ op: 'goto', url: '/' } as const]
    await session.runStep({ step: { ...login, actions }, draft, signal: signal() })
    const own = { headers: { cookie: 'theme=dark' } }
    const seen = await session.runStep({ step: asAlice('next', own), draft, signal: signal() })
    if (seen.kind !== 'drift') return assert.fail(seen.kind)
    assert.equal(seen.site.reason, 'HEADER_UNSENDABLE')
    assert.equal(seen.site.path, '$cookieJar.alice')
    assert.match(seen.site.detail, /\$\.steps\[0\]/)
    assert.ok(!seen.site.detail.includes('snow'), seen.site.detail)
  })
})

it('a malformed `$ref` in a JSON key is a drift the model reads, and the synthesis goes on', async t => {
  const root = await scratch(t)
  const baseOrigin = await silentApp(t, () => assert.fail('the step is refused before it is sent'))
  const call = (tool: string, args: Record<string, unknown>): SeedSynthToolCall => ({
    ...{ kind: 'call', callId: tool, tool, arguments: args },
  })
  const bad = { ...step(), method: 'POST', body: { '$ref(vault:alice)': 'x' } }
  const turns: string[][] = []
  const result = await synthesizeSeedRecipe({
    branchId: 'malformed-key',
    driver: async ({ turn, messages }) => {
      turns.push(messages.filter(m => m.role === 'tool').map(m => m.content))
      const calls = turn === 1 ? [call('set_draft', DRAFT), call('run_step', { step: bad })] : []
      return ok({ text: '', spendUsd: 0.01, calls })
    },
    explore: createSeedExploreSession({ ...NO_LAB_EXT, observedPin: PIN, baseOrigin }),
    cleanRoom: { bootFresh: async () => assert.fail('nothing is proposed') },
    dossier: { pin: PIN, originNames: [], brief: 'malformed key' },
    sourceRoot: root,
    outDir: join(root, 'out'),
    governance: {
      ...{ budgetUsd: 5, timeoutSec: 30, nowMs: Date.now },
      signal: new AbortController().signal,
    },
  })
  assert.equal(turns.length, 2)
  const answer = JSON.parse(turns[1]?.[1] ?? '{}') as { ok: boolean; drift: { reason: string } }
  assert.deepEqual([answer.ok, answer.drift.reason], [false, 'RECIPE_REF_MALFORMED'])
  assert.deepEqual(result.outcome, { kind: 'ended_without_recipe' })
})
