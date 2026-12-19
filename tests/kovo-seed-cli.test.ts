/**
 * c57 `kovo seed` CLI: fail-closed argv contract, and `runSeedCli` apply -> verify end to end against a real
 * 127.0.0.1 multi-tenant app (fake lab port; real ext host, orchestrator, applier, verifier, and atomic publish), and
 * `synthesize` end to end through the production synth port (real Store, shared live turn driver, mock provider).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  containsHostMarkerLiteral,
  HOST_MARKER_RE,
  parseSeedRecipe,
  type SeedRecipeStep,
} from '../src/domain/seed-recipe.ts'
import { parseSeedCliArgs } from '../src/server/app/cli/seed-cli-args.ts'
import { runSeedCli, type SeedCliDeps, type SeedLabStack } from '../src/server/app/cli/seed-cli.ts'
import { createSeedSynthPort } from '../src/server/app/cli/seed-cli-ports.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createV9TurnDriver,
  UNDECLARED_TOOL_DROPPED_COUNTER,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { createSeedExploreSession } from '../src/server/runtime/lab/seed-apply.ts'
import { SEED_SYNTH_TOOL_NAMES } from '../src/server/runtime/lab/seed-synthesizer-prompt.ts'
import { SEED_SYNTH_TOOL_SCHEMAS } from '../src/server/runtime/lab/seed-synthesizer.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: { 'postgres:16': `sha256:${'d'.repeat(64)}` },
}

/** Multi-tenant notes app with a deliberate cross-tenant read on `GET /notes/:id`. */
async function startApp(t: TestContext): Promise<{ origin: string; requests: () => number }> {
  let nextId = randomBytes(3).readUIntBE(0, 3)
  let requests = 0
  const sessions = new Map<string, { userId: string; tenant: string }>()
  const notes = new Map<string, string>()
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  }
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    requests += 1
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
      sessions.set(token, { userId: `u${nextId++}`, tenant: body.tenant ?? '' })
      return json(res, 201, { ok: true }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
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
        : json(res, 200, { id: note[1], body: found })
    }
    if (req.method === 'GET' && url === '/boards/roadmap')
      return json(res, 200, { title: 'Roadmap' })
    return json(res, 404, { error: 'no_route' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return { origin: listener.origin, requests: () => requests }
}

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

function signup(handle: string, tenant: string, expectStatus = 201) {
  return {
    kind: 'http',
    id: `signup-${handle}`,
    as: handle,
    method: 'POST',
    path: '/signup',
    body: { email: `$ref(mint:email:${handle})`, password: `$ref(mint:secret:${handle})`, tenant },
    expectStatus,
  }
}

function recipe(signupStatus = 201): Record<string, unknown> {
  return {
    version: 1,
    pin: PIN,
    boot: { env: { APP_SECRET: '$ref(mint:secret:app)' } },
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
      {
        visibility: 'shared',
        slug: 'board',
        ownerHandle: 'alice',
        audience: ['bob'],
        readback: {
          as: 'bob',
          method: 'GET',
          path: '/boards/roadmap',
          expectStatus: 200,
          expectContains: ['Roadmap'],
        },
      },
    ],
    steps: [
      {
        kind: 'ext_mock',
        id: 'idp',
        mock: 'oidc',
        capture: { 'alice.sub': '/subjects/alice/sub' },
      },
      signup('alice', 'acme', signupStatus),
      signup('bob', 'globex'),
      {
        kind: 'http',
        id: 'note',
        as: 'alice',
        method: 'POST',
        path: '/notes',
        headers: { 'X-Seed-Subject': '$ref(ext:alice.sub)' },
        body: { body: '$ref(mint:canary:acme:note-a)' },
        expectStatus: 201,
        capture: { 'note-a.id': '/id' },
      },
    ],
  }
}

interface Harness {
  root: string
  parent: string
  gen: string
  recipePath: string
  keyPath: string
  composePath: string
  deps: SeedCliDeps
  stdout: string[]
  disposed: () => number
}

async function harness(t: TestContext, origin: string, signupStatus = 201): Promise<Harness> {
  const root = await mkdtemp(join(tmpdir(), 'kovo-seed-cli-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const parent = join(root, 'gens')
  await mkdir(parent, { mode: 0o700 })
  const recipePath = join(root, 'seed-recipe.json')
  await writeFile(recipePath, JSON.stringify(recipe(signupStatus)))
  const keyPath = join(root, 'apply.key')
  await writeFile(keyPath, 'apply-key-target\n', { mode: 0o600 })
  const composePath = join(root, 'compose.yaml')
  await writeFile(composePath, 'services: {}\n')
  let disposed = 0
  const stack = (): SeedLabStack => ({
    baseOrigin: origin,
    origins: new Map(),
    bootGenerationId: 'boot-1',
    exec: {
      run: async () => {
        throw new Error('container exec is not offered in this test')
      },
    },
    browser: { kind: 'unavailable', reason: 'no browser hook in loopback test' },
    dbPlant: { kind: 'unavailable', reason: 'no lab DB in loopback test' },
    dispose: async () => {
      disposed += 1
    },
  })
  const stdout: string[] = []
  return {
    root,
    parent,
    gen: join(parent, 'boot-1'),
    recipePath,
    keyPath,
    composePath,
    stdout,
    disposed: () => disposed,
    deps: {
      lab: {
        observePin: async () => PIN,
        bootFresh: async () => stack(),
        attach: async ({ origin: attached }) => {
          assert.equal(attached, origin)
          return stack()
        },
      },
      synth: { kind: 'unavailable', reason: 'no model profile in loopback test' },
      ext: {
        seed: {
          issuer: 'http://idp.lab.test/',
          tokenLifetimeSec: 300,
          captureBudgetBytes: 1 << 20,
        },
        socketBaseDir: tmpdir(),
        socketAccess: { kind: 'owner_only' },
      },
      signal: AbortSignal.timeout(4000),
      nowMs: () => Date.now(),
      stdout: line => stdout.push(line),
      stderr: line => stdout.push(`stderr: ${line}`),
    },
  }
}

const lastJson = (h: Harness): Record<string, unknown> =>
  JSON.parse(h.stdout.at(-1) ?? '{}') as Record<string, unknown>

/** Loopback model profile for the mock Responses provider (zero-cost pricing). */
function profileFixture(endpoint: string): ResolvedModelProfile {
  return {
    id: 'seed-synth-fixture',
    name: 'seed-synth-fixture',
    endpoint,
    model: 'seed-synth-fixture-model',
    protocol: 'responses',
    key: 'sk-seed-synth-fixture-0123456789abcdef',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

/** Loopback lab + model env for one test (restored on teardown). */
function localModelEnv(t: TestContext, dataDir: string): void {
  const env = withEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_OFFLINE: undefined,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
  })
  t.after(() => env[Symbol.dispose]())
}

/** One probe step parsed through the one recipe schema (exactly what the synthesizer hands the explore port). */
function probe(step: Record<string, unknown>) {
  const draft = { boot: { env: {} }, personas: [persona('alice', 'acme')], objects: [] }
  const recipe = parseSeedRecipe({ version: 1, pin: PIN, ...draft, steps: [step] })
  const { boot, personas, objects } = recipe
  return { step: recipe.steps[0] as SeedRecipeStep, draft: { boot, personas, objects } }
}

const NO_LAB_EXT = {
  origins: new Map<string, string>(),
  // HTTP probes never read the ext host (only `ext_mock` steps do).
  extHost: {} as LabExternalServicesHost,
  containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
  browser: { kind: 'unavailable', reason: 'no browser hook in this test' },
} as const

describe('kovo seed CLI', () => {
  it('parses synthesize / apply --replay / apply --origin / verify and rejects invalid argv', () => {
    const synth = parseSeedCliArgs([
      'synthesize',
      '--repo',
      'r',
      '--compose-file',
      'c.yaml',
      '--out-dir',
      'o',
      '--budget-usd',
      '1.5',
      '--timeout-sec',
      '600',
      '--allow-exec',
      'web',
      '--allow-exec',
      'worker',
      '--json',
    ])
    assert.equal(synth.command, 'synthesize')
    if (synth.command === 'synthesize') {
      assert.equal(synth.budgetUsd, 1.5)
      assert.deepEqual(synth.allowExec, ['web', 'worker'])
      assert.equal(synth.target.composeNetwork, null)
    }
    const common = ['--repo', 'r', '--compose-file', 'c', '--recipe', 'x', '--out-dir', 'o']
    const replay = parseSeedCliArgs(['apply', '--replay', ...common, '--apply-key', 'k'])
    assert.equal(replay.command === 'apply' && replay.apply.kind, 'replay')
    const running = parseSeedCliArgs([
      'apply',
      '--origin',
      'http://127.0.0.1:8080/',
      ...common,
      '--apply-key-file',
      'k.key',
      '--timeout-sec',
      '30',
    ])
    assert.ok(running.command === 'apply' && running.apply.kind === 'running')
    assert.equal(running.apply.origin, 'http://127.0.0.1:8080')
    assert.deepEqual(running.timeout, { kind: 'bounded', sec: 30 })
    const verify = parseSeedCliArgs([
      'verify',
      '--origin',
      'http://127.0.0.1:8080',
      '--recipe',
      'x',
      '--out-dir',
      'o',
      '--apply-key',
      'k',
    ])
    assert.ok(verify.command === 'verify' && verify.timeout.kind === 'operator_signal_only')

    const rejects: Array<[string[], RegExp]> = [
      [['seed'], /Expected "kovo seed synthesize"/],
      [
        ['apply', '--replay', ...common, '--apply-key', 'k', '--password', 'p'],
        /Unknown seed flag: "--password"/,
      ],
      [['apply', ...common, '--apply-key', 'k'], /exactly one of --replay/],
      [
        ['apply', '--replay', '--origin', 'http://h', ...common, '--apply-key', 'k'],
        /exactly one of --replay/,
      ],
      [['apply', '--replay', ...common], /requires --apply-key/],
      [
        ['apply', '--replay', ...common, '--apply-key', 'k', '--apply-key-file', 'f'],
        /exactly one of --apply-key/,
      ],
      [
        ['apply', '--replay', ...common, '--apply-key', 'k', '--budget-usd', '1'],
        /not accepted by "kovo seed apply"/,
      ],
      [
        [
          'verify',
          '--origin',
          'http://u:pw@h',
          '--recipe',
          'x',
          '--out-dir',
          'o',
          '--apply-key',
          'k',
        ],
        /must not carry credentials/,
      ],
      [
        [
          'verify',
          '--origin',
          'http://h/?token=1',
          '--recipe',
          'x',
          '--out-dir',
          'o',
          '--apply-key',
          'k',
        ],
        /bare origin/,
      ],
      [
        [
          'synthesize',
          '--repo',
          'r',
          '--compose-file',
          'c',
          '--out-dir',
          'o',
          '--timeout-sec',
          '5',
        ],
        /requires --budget-usd/,
      ],
      [
        ['apply', '--replay', ...common, '--apply-key', 'k', '--recipe', 'y'],
        /--recipe given more than once/,
      ],
      [['apply', '--replay', ...common, '--apply-key'], /Missing value for --apply-key/],
      [
        ['apply', '--replay', ...common, '--apply-key', 'k', '--allow-exec', 'a b'],
        /not a compose service name/,
      ],
      [
        ['apply', '--replay', ...common, '--apply-key', 'k', '--timeout-sec', '0'],
        /positive integer/,
      ],
    ]
    for (const [argv, re] of rejects)
      assert.throws(() => parseSeedCliArgs(argv), re, argv.join(' '))
  })

  it('apply --origin publishes a 0600 canary-free generation at $0, then verify re-checks it', async t => {
    const app = await startApp(t)
    const h = await harness(t, app.origin)
    const exit = await runSeedCli(
      [
        'apply',
        '--origin',
        app.origin,
        '--repo',
        h.root,
        '--compose-file',
        h.composePath,
        '--recipe',
        h.recipePath,
        '--out-dir',
        h.gen,
        '--apply-key-file',
        h.keyPath,
        '--json',
      ],
      h.deps,
    )
    assert.equal(exit, 0, h.stdout.join('\n'))
    const out = lastJson(h)
    assert.equal(out.ok, true)
    assert.equal((out.counters as Record<string, number>)['seed.apply.llm_calls'], 0)
    assert.deepEqual((out.lifecycle as { lingering: unknown }).lingering, {
      stacks: 0,
      extHosts: 0,
    })
    assert.equal(h.disposed(), 1)
    assert.equal(JSON.stringify(out).includes('foreignReadAtSeed'), false)
    assert.deepEqual(
      await readdir(h.parent),
      ['boot-1'],
      'no scratch dir left beside the generation',
    )

    const files = (await readdir(h.gen)).sort()
    assert.deepEqual(files, ['ext-host-state.json', 'personas.json', 'seed-manifest.json'])
    for (const name of ['personas.json', 'ext-host-state.json'])
      assert.equal((await stat(join(h.gen, name))).mode & 0o777, 0o600, name)
    const manifestText = await readFile(join(h.gen, 'seed-manifest.json'), 'utf8')
    assert.equal(containsHostMarkerLiteral(JSON.parse(manifestText)), false)
    assert.equal(
      manifestText.split(/[^A-Za-z0-9_-]+/).filter(tok => HOST_MARKER_RE.test(tok)).length,
      0,
    )
    const custody = JSON.parse(await readFile(join(h.gen, 'personas.json'), 'utf8')) as {
      canaries: Array<{ canary: string }>
    }
    assert.ok(
      custody.canaries.length === 1 && HOST_MARKER_RE.test(custody.canaries[0]?.canary ?? ''),
    )

    const verifyArgv = [
      'verify',
      '--origin',
      app.origin,
      '--recipe',
      h.recipePath,
      '--out-dir',
      h.gen,
      '--json',
    ]
    const before = app.requests()
    assert.equal(
      await runSeedCli([...verifyArgv, '--apply-key-file', h.keyPath], h.deps),
      0,
      h.stdout.join('\n'),
    )
    const verified = lastJson(h)
    assert.deepEqual(verified.checks, {
      whoamiDistinct: 'pass',
      ownerReadback: 'pass',
      sharedAudience: 'pass',
    })
    assert.equal((verified.counters as Record<string, number>)['seed.verify.whoami_distinct_ok'], 2)
    // whoami (persona + anonymous) x2, one owner readback, one shared-audience read; no foreign probe, no writes.
    assert.equal(app.requests() - before, 6)

    assert.equal(await runSeedCli([...verifyArgv, '--apply-key', 'some-other-key'], h.deps), 2)
    assert.deepEqual((lastJson(h).error as Record<string, unknown>).reason, 'GENERATION_MISMATCH')
    assert.deepEqual(await readdir(h.parent), ['boot-1'])
  })

  it('apply --replay drift exits 2 with structured SEED_RECIPE_DRIFT, zero files, zero lingering stacks', async t => {
    const app = await startApp(t)
    const h = await harness(t, app.origin, 200)
    const exit = await runSeedCli(
      [
        'apply',
        '--replay',
        '--repo',
        h.root,
        '--compose-file',
        h.composePath,
        '--recipe',
        h.recipePath,
        '--out-dir',
        h.gen,
        '--apply-key',
        'apply-key-target',
        '--timeout-sec',
        '4',
        '--json',
      ],
      h.deps,
    )
    assert.equal(exit, 2, h.stdout.join('\n'))
    const out = lastJson(h)
    assert.equal(out.ok, false)
    const error = out.error as Record<string, string>
    assert.equal(error.code, 'SEED_RECIPE_DRIFT')
    assert.equal(error.stage, 'step')
    assert.equal(error.reason, 'STATUS_MISMATCH')
    assert.equal(error.path, '$.steps[1]')
    assert.deepEqual((out.lifecycle as { lingering: unknown }).lingering, {
      stacks: 0,
      extHosts: 0,
    })
    assert.equal(h.disposed(), 1)
    assert.deepEqual(await readdir(h.parent), [], 'zero partial generation / scratch files')
  })

  it('synthesize without a model profile fails closed before booting anything', async t => {
    const h = await harness(t, 'http://127.0.0.1:9')
    const argv = [
      'synthesize',
      '--repo',
      h.root,
      '--compose-file',
      h.composePath,
      '--out-dir',
      join(h.parent, 'r'),
    ]
    assert.equal(await runSeedCli([...argv, '--budget-usd', '1', '--timeout-sec', '60'], h.deps), 1)
    assert.match(h.stdout.at(-1) ?? '', /needs a model profile/)
    assert.equal(h.disposed(), 0)
    assert.deepEqual(await readdir(h.parent), [])
  })

  it('synthesize drives the shared live turn driver to a clean-room verified recipe (mock provider)', async t => {
    const app = await startApp(t)
    const h = await harness(t, app.origin)
    localModelEnv(t, join(h.root, 'data'))
    const { boot, personas, objects } = recipe()
    const note = {
      kind: 'http',
      id: 'note',
      as: 'alice',
      method: 'POST',
      path: '/notes',
      body: { body: '$ref(mint:canary:acme:note-a)' },
      expectStatus: 201,
      capture: { 'note-a.id': '/id' },
    }
    const explored = [signup('alice', 'acme'), signup('bob', 'globex'), note]
    const provider = await createMockResponsesServer({
      strategy: ctx => {
        if (ctx.sessionStep === 0)
          return {
            kind: 'tool_calls',
            calls: [
              { name: 'set_draft', arguments: { boot, personas, objects } },
              ...explored.map(step => ({ name: 'run_step', arguments: { step } })),
            ],
          }
        if (ctx.sessionStep === 1)
          return {
            kind: 'tool_calls',
            calls: [{ name: 'propose_recipe', arguments: { stepIds: explored.map(s => s.id) } }],
          }
        return { kind: 'text', text: 'unexpected extra turn' }
      },
    })
    const storage = new Store(join(h.root, 'store'), { autoRecover: false })
    t.after(async () => {
      await provider.close()
      for (const run of storage.listRunsForTenant('default')) runAllRunDisposers(run.id)
      storage.close()
    })
    const synth = createSeedSynthPort({
      openStore: () => storage,
      profiles: () => [profileFixture(provider.baseUrl)],
      signal: h.deps.signal,
      observedPin: () => PIN,
    })
    const outDir = join(h.parent, 'synth')
    const argv = [
      'synthesize',
      '--repo',
      h.root,
      '--compose-file',
      h.composePath,
      '--out-dir',
      outDir,
    ]
    const code = await runSeedCli([...argv, '--budget-usd', '1', '--timeout-sec', '30', '--json'], {
      ...h.deps,
      synth,
    })
    assert.equal(code, 0, h.stdout.join('\n'))
    const report = lastJson(h)
    assert.equal((report.outcome as { kind: string }).kind, 'accepted', JSON.stringify(report))
    assert.equal((report.kvPrefix as { mutations: number }).mutations, 0)

    // The provider saw exactly the synthesizer's tool schemas, and replayed tool results on turn 2.
    const turns = provider.telemetry.requests
    assert.equal(turns.length, 2)
    assert.deepEqual(turns[0]!.toolNames, [
      'set_draft',
      'run_step',
      'declare_need',
      'propose_recipe',
    ])
    assert.equal(turns[1]!.toolOutputs.length, 4)
    assert.ok(
      turns[1]!.toolOutputs.every(out => !out.includes('TOOL_')),
      turns[1]!.toolOutputs.join('\n'),
    )

    const written = JSON.parse(await readFile(join(outDir, 'seed-recipe.json'), 'utf8')) as {
      steps: { id: string }[]
    }
    assert.deepEqual(
      written.steps.map(s => s.id),
      explored.map(s => s.id),
    )
    assert.equal(containsHostMarkerLiteral(JSON.stringify(written)), false)
    // The synthesis spend ledger is a real run row in the store, budgeted at the operator budget.
    const [run] = storage.listRunsForTenant('default')
    assert.equal(run?.budgetUsd, 1)
    // Dirty exploratory stack + one clean-room replay, both disposed.
    assert.equal(h.disposed(), 2)
  })
})

describe('kovo seed synthesize port', () => {
  it('SEED_SYNTH_TOOL_SCHEMAS covers exactly SEED_SYNTH_TOOL_NAMES with strict object parameters', () => {
    assert.deepEqual(
      SEED_SYNTH_TOOL_SCHEMAS.map(s => s.name),
      [...SEED_SYNTH_TOOL_NAMES],
    )
    for (const schema of SEED_SYNTH_TOOL_SCHEMAS) {
      assert.ok(schema.description.length > 0, schema.name)
      assert.equal(schema.parameters.type, 'object', schema.name)
      assert.equal(schema.parameters.additionalProperties, false, schema.name)
    }
    const byName = new Map(SEED_SYNTH_TOOL_SCHEMAS.map(s => [s.name, s.parameters]))
    assert.deepEqual(byName.get('set_draft')?.required, ['boot', 'personas', 'objects'])
    assert.deepEqual(byName.get('propose_recipe')?.required, ['stepIds'])
    assert.deepEqual(byName.get('declare_need')?.required, [
      'reason',
      'fileLine',
      'category',
      'unblockAction',
    ])
  })

  it('the live driver offers caller-injected tool schemas; the default surface stays OPTION7_PI_TOOLS', async t => {
    const dataDir = await mkdtemp(join(tmpdir(), 'kovo-seed-synth-data-'))
    t.after(() => rm(dataDir, { recursive: true, force: true }))
    localModelEnv(t, dataDir)
    const server = await createMockResponsesServer({
      strategy: () => ({ kind: 'text', text: 'ok' }),
    })
    const runIds = [`seed-tools-${process.pid}-a`, `seed-tools-${process.pid}-b`]
    t.after(async () => {
      await server.close()
      for (const id of runIds) runAllRunDisposers(id)
    })
    const drive = (runId: string, tools: typeof SEED_SYNTH_TOOL_SCHEMAS | null) => {
      const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
      const turn = {
        asset: { assetId: 'seed-synth', title: 'seed-synth', routes: [], invariants: [] } as never,
        branchId: 'seed-synth',
        turn: 1,
        toolNames: [...SEED_SYNTH_TOOL_NAMES],
        messages: [
          { role: 'system', content: 'Synthesize.' },
          { role: 'user', content: 'Dossier.' },
        ],
      } as Option7TurnRequest
      const driver = createV9TurnDriver({
        storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
        signal: new AbortController().signal,
        run: { id: runId, projectId: 'p', budgetUsd: 5, candidates: [], approved: [] } as never,
        pool: [profileFixture(server.baseUrl)],
        secrets: [],
        metrics,
        horizon: testRunHorizon(Date.now() + 30_000),
        turnTimeouts: { firstEventTimeoutMs: 2_000, idleTimeoutMs: 2_000, totalTimeoutMs: 4_000 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
        ...(tools === null ? {} : { tools }),
      })
      return { metrics, served: driver(turn) }
    }
    const injected = drive(runIds[0]!, SEED_SYNTH_TOOL_SCHEMAS)
    await injected.served
    const defaulted = drive(runIds[1]!, null)
    await defaulted.served
    const [seedTurn, scanTurn] = server.telemetry.requests
    assert.deepEqual(seedTurn!.toolNames, [...SEED_SYNTH_TOOL_NAMES])
    const wire = (seedTurn!.body as { tools: { name: string; parameters: unknown }[] }).tools
    assert.deepEqual(
      wire.find(tool => tool.name === 'propose_recipe')?.parameters,
      SEED_SYNTH_TOOL_SCHEMAS.find(s => s.name === 'propose_recipe')?.parameters,
    )
    assert.equal(injected.metrics.traceCounters?.[UNDECLARED_TOOL_DROPPED_COUNTER], undefined)
    // A scan driver (no `tools`) never offers a seed tool: the names are counted as undeclared and dropped.
    assert.deepEqual(scanTurn!.toolNames, [])
    assert.equal(defaulted.metrics.traceCounters?.[UNDECLARED_TOOL_DROPPED_COUNTER], 1)
  })

  it('the explore session runs probes through the applier executor: facts, secrets, stable mints, drift', async t => {
    const { origin } = await startApp(t)
    const session = createSeedExploreSession({
      ...NO_LAB_EXT,
      observedPin: PIN,
      baseOrigin: origin,
    })
    const signal = AbortSignal.timeout(3000)
    const done = await session.runStep({ ...probe(signup('alice', 'acme')), signal })
    assert.equal(done.kind, 'completed')
    if (done.kind !== 'completed') return
    assert.equal(done.status, 201)
    assert.equal(done.exitCode, null)
    assert.match(done.headers['set-cookie'] ?? '', /^sid=/)
    assert.deepEqual(JSON.parse(done.body), { ok: true })
    assert.deepEqual(
      done.cookies.map(c => c.name),
      ['sid'],
    )
    const email = done.minted.find(m => m.ref === '$ref(mint:email:alice)')
    assert.ok(email && email.value.length > 0)

    // The persona's jar carries across probes; the same mint slot resolves to the same value.
    const me = probe({
      kind: 'assert',
      id: 'me-alice',
      as: 'alice',
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      expectContains: ['"id"'],
    })
    const second = await session.runStep({ ...me, signal })
    assert.equal(second.kind, 'completed')
    assert.equal(second.minted.find(m => m.ref === email.ref)?.value, email.value)

    // A failed expectation is a typed drift observation that still carries the response body.
    const anon = probe({
      kind: 'http',
      id: 'me-anon',
      as: null,
      method: 'GET',
      path: '/me',
      expectStatus: 200,
    })
    const drift = await session.runStep({ ...anon, signal })
    assert.equal(drift.kind, 'drift')
    if (drift.kind !== 'drift') return
    assert.equal(drift.site.reason, 'STATUS_MISMATCH')
    assert.equal(drift.site.path, '$.steps[0]')
    assert.deepEqual(JSON.parse(drift.body), { error: 'signed_out' })
  })

  it('the port fails closed: a turn before exploration, and a store without a tactical profile', async t => {
    const storeDir = await mkdtemp(join(tmpdir(), 'kovo-seed-synth-store-'))
    const storage = new Store(storeDir, { autoRecover: false })
    t.after(async () => {
      storage.close()
      await rm(storeDir, { recursive: true, force: true })
    })
    const port = createSeedSynthPort({
      openStore: () => storage,
      profiles: () => [],
      signal: new AbortController().signal,
      observedPin: () => PIN,
    })
    assert.equal(port.kind, 'available')
    if (port.kind !== 'available') return
    const req = {
      branchId: 'b',
      turn: 1,
      messages: [],
      toolNames: SEED_SYNTH_TOOL_NAMES,
      signal: AbortSignal.timeout(2000),
      budgetUsd: 1,
      deadlineMs: Date.now() + 10_000,
    }
    await assert.rejects(port.driver(req), /SEED_SYNTH_EXPLORE_UNBOUND/)
    port.explore({ ...NO_LAB_EXT, baseOrigin: 'http://127.0.0.1:9' })
    await assert.rejects(port.driver(req), /SEED_SYNTH_MODEL_REQUIRED/)
    assert.deepEqual(storage.listRunsForTenant('default'), [], 'no orphan synthesis run row')
  })
})
