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
import { createSeedLabPort } from '../src/server/app/cli/seed-cli-ports.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { globalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { resolveLabBootEnv } from '../src/server/runtime/lab/lab-runner-boot.ts'
import { createSeedExploreSession } from '../src/server/runtime/lab/seed-apply.ts'
import {
  type SeedSynthToolCall,
  synthesizeSeedRecipe,
} from '../src/server/runtime/lab/seed-synthesizer.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { seedDriftOf } from './helpers/seed-results.ts'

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
      driver: async () => ({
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
    const root = await scratch(t)
    const baseOrigin = await silentApp(t, () => stop.abort())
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
      signal: stop.signal,
      nowMs: Date.now,
      stdout: line => lines.push(line),
      stderr: line => lines.push(line),
    }
    const argv = ['apply', '--origin', baseOrigin, '--repo', root, '--compose-file', compose]
    argv.push('--recipe', recipe, '--out-dir', join(root, 'gen', 'boot-1'))
    argv.push('--apply-key-file', join(root, 'apply.key'), '--json')
    const exit = await runSeedCli(argv, deps)
    const { error } = JSON.parse(lines.at(-1) ?? '{}') as { error: { code: string } }
    assert.deepEqual([exit, error.code], [1, 'SEED_CLI_ERROR'], lines.join('\n'))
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

it('a boot env the lab cannot resolve comes back from the boot as a drift; any other failure is thrown', async t => {
  const repo = await scratch(t)
  const target = { repo, composeFile: join(repo, 'compose.yaml'), composeNetwork: null }
  const boot = (fails: (env: Record<string, string>) => never | Record<string, string>) => {
    const runner = {
      startLabTarget: async (params: { labConfig: { env: Record<string, string> } }) => {
        fails(params.labConfig.env)
        throw new Error('the engine is gone')
      },
    }
    const lab = createSeedLabPort({
      ...({ runner, docker: {} } as unknown as Parameters<typeof createSeedLabPort>[0]),
      env: {},
    })
    const env = { ADMIN: '$ref(mint:secret:alice)' }
    const recipeText = JSON.stringify({ version: 1, pin: PIN, ...DRAFT, boot: { env }, steps: [] })
    return lab.bootFresh({
      ...{ target, discoveryTimeoutMs: 1_000, signal: AbortSignal.timeout(4_000) },
      ext: {} as Parameters<typeof lab.bootFresh>[0]['ext'],
      recipe: { kind: 'recipe', recipeText, applyKey: 'k' },
    })
  }
  const drift = seedDriftOf(await boot(env => resolveLabBootEnv(env, new Map())))
  assert.deepEqual([drift.reason, drift.path], ['REF_UNRESOLVED', '$boot.env.ADMIN'])
  await assert.rejects(
    boot(env => env),
    /the engine is gone/,
  )
})
