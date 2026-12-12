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
import { containsHostMarkerLiteral, HOST_MARKER_RE } from '../src/domain/seed-recipe.ts'
import { parseSeedCliArgs } from '../src/server/app/cli/seed-cli-args.ts'
import { runSeedCli, type SeedCliDeps, type SeedLabStack } from '../src/server/app/cli/seed-cli.ts'
import { createSeedSynthPort } from '../src/server/app/cli/seed-cli-ports.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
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
    const env = withEnv({
      KOVO_DATA_DIR: join(h.root, 'data'),
      KOVO_OFFLINE: undefined,
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_ALLOW_LOCAL_MODEL: '1',
    })
    t.after(() => env[Symbol.dispose]())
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
    const fixture: ResolvedModelProfile = {
      id: 'seed-cli-synth',
      name: 'seed-cli-synth',
      endpoint: provider.baseUrl,
      model: 'seed-cli-synth-model',
      protocol: 'responses',
      key: 'sk-seed-cli-synth-0123456789abcdef',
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
    const synth = createSeedSynthPort({
      openStore: () => storage,
      profiles: () => [fixture],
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
