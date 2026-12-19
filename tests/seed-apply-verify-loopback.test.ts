/**
 * c57 W1 `$0` seed applier + verification triad + generation publish, end to end
 * against a real 127.0.0.1 multi-tenant app that deliberately leaks private notes across tenants (IDOR).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { containsHostMarkerLiteral, HOST_MARKER_RE } from '../src/domain/seed-recipe.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import {
  type LabSeedGenerationInput,
  readSeedManifest,
  runLabSeedGeneration,
} from '../src/server/runtime/lab/lab-seed-orchestrator.ts'
import type { SeedRecipePin } from '../src/server/runtime/lab/seed-apply.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: { 'postgres:16': `sha256:${'d'.repeat(64)}` },
}

interface AppFlags {
  constantPrincipal: boolean
  dropNoteBody: boolean
}

interface LoopbackApp {
  origin: string
  requests: () => number
  inviteUses: (id: string) => number | undefined
}

/** Multi-tenant notes app with a deliberate cross-tenant IDOR on `GET /notes/:id`. */
async function startApp(t: TestContext, flags: AppFlags): Promise<LoopbackApp> {
  const idBase = randomBytes(3).readUIntBE(0, 3)
  let nextId = idBase
  let requests = 0
  const sessions = new Map<string, { userId: string; tenant: string }>()
  const notes = new Map<string, { tenant: string; body: string }>()
  const invites = new Map<string, { code: string; uses: number }>()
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
      const userId = `u${nextId++}`
      const token = randomBytes(12).toString('hex')
      sessions.set(token, { userId, tenant: body.tenant ?? '' })
      return json(res, 201, { id: userId }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
    }
    if (!session) return json(res, 401, { error: 'signed_out' })
    if (req.method === 'GET' && url === '/me')
      return json(res, 200, { id: flags.constantPrincipal ? 'same-user' : session.userId })
    if (req.method === 'POST' && url === '/notes') {
      const id = `n${nextId++}`
      notes.set(id, { tenant: session.tenant, body: body.body ?? '' })
      return json(res, 201, { id })
    }
    const note = /^\/notes\/([a-z0-9]+)$/.exec(url)
    if (req.method === 'GET' && note) {
      const found = notes.get(note[1] ?? '')
      if (!found) return json(res, 404, { error: 'not_found' })
      // Deliberate IDOR: no tenant check.
      return json(res, 200, { id: note[1], body: flags.dropNoteBody ? '' : found.body })
    }
    if (req.method === 'POST' && url === '/invites') {
      const id = `i${nextId++}`
      invites.set(id, { code: body.code ?? '', uses: 1 })
      return json(res, 201, { id })
    }
    const invite = /^\/invites\/([a-z0-9]+)(\/redeem)?$/.exec(url)
    if (invite) {
      const found = invites.get(invite[1] ?? '')
      if (!found) return json(res, 404, { error: 'not_found' })
      if (req.method === 'POST' && invite[2]) found.uses -= 1
      return json(res, 200, { id: invite[1], code: found.code, uses: found.uses })
    }
    if (req.method === 'GET' && url === '/boards/roadmap')
      return json(res, 200, { title: 'Roadmap' })
    return json(res, 404, { error: 'no_route' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return {
    origin: listener.origin,
    requests: () => requests,
    inviteUses: id => invites.get(id)?.uses,
  }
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

function signup(handle: string, tenant: string) {
  return {
    kind: 'http',
    id: `signup-${handle}`,
    as: handle,
    method: 'POST',
    path: '/signup',
    body: { email: `$ref(mint:email:${handle})`, password: `$ref(mint:secret:${handle})`, tenant },
    expectStatus: 201,
  }
}

/** A recipe committed inside the repo it seeds pins only the lab compose bytes and registry image digests. */
const LAB_INPUTS_PIN = {
  scope: 'lab_inputs',
  composeSha256: PIN.composeSha256,
  registryBaseImageDigests: PIN.registryBaseImageDigests,
} as const

function recipe(
  overrides: { signupStatus?: number; pin?: Record<string, unknown> } = {},
): Record<string, unknown> {
  const alice = signup('alice', 'acme')
  return {
    version: 1,
    pin: overrides.pin ?? PIN,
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
        visibility: 'private',
        slug: 'invite-a',
        ownerHandle: 'alice',
        uses: 1,
        readback: {
          as: 'alice',
          method: 'GET',
          path: '/invites/$ref(capture:invite-a.id)',
          expectStatus: 200,
          expectContains: ['$ref(mint:canary:acme:invite-a)', '"uses":1'],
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
      { ...alice, expectStatus: overrides.signupStatus ?? 201 },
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
      {
        kind: 'http',
        id: 'invite',
        as: 'alice',
        method: 'POST',
        path: '/invites',
        body: { code: '$ref(mint:canary:acme:invite-a)' },
        expectStatus: 201,
        capture: { 'invite-a.id': '/id' },
      },
      {
        kind: 'assert',
        id: 'board',
        as: 'bob',
        method: 'GET',
        path: '/boards/roadmap',
        expectStatus: 200,
        expectContains: ['Roadmap'],
      },
    ],
  }
}

interface Fixture {
  root: string
  app: LoopbackApp
  input: LabSeedGenerationInput
}

async function fixture(
  t: TestContext,
  opts: {
    flags?: Partial<AppFlags>
    recipe?: Record<string, unknown>
    pin?: SeedRecipePin
    applyKey?: string
  } = {},
): Promise<Fixture> {
  const root = await mkdtemp(join(tmpdir(), 'c57-seed-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const app = await startApp(t, { constantPrincipal: false, dropNoteBody: false, ...opts.flags })
  const extHostStatePath = join(root, 'ext-work.json')
  const extHost = await LabExternalServicesHost.create(
    { issuer: 'http://idp.lab.test/', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
    { statePath: extHostStatePath, socketDir: root, loopback: 'disabled', nowMs: () => Date.now() },
  )
  return {
    root,
    app,
    input: {
      recipeText: JSON.stringify(opts.recipe ?? recipe()),
      applyKey: opts.applyKey ?? 'apply-key-target',
      observedPin: opts.pin ?? PIN,
      baseOrigin: app.origin,
      origins: new Map([['api', app.origin]]),
      extHost,
      containerExec: { kind: 'denied', reason: 'no --allow-exec' },
      browser: { kind: 'unavailable', reason: 'no browser hook in loopback test' },
      signal: AbortSignal.timeout(4000),
      bootGenerationId: 'boot-1',
      generationDir: join(root, 'gen', 'boot-1'),
      extHostStatePath,
      foreignRead: { kind: 'probe' },
    },
  }
}

async function assertDrift(f: Fixture, stage: string, reason: string): Promise<void> {
  await assert.rejects(
    runLabSeedGeneration(f.input),
    (err: Error & { code?: string; stage?: string; reason?: string }) => {
      assert.equal(err.code, 'SEED_RECIPE_DRIFT', err.message)
      assert.equal(err.stage, stage, err.message)
      assert.equal(err.reason, reason, err.message)
      return true
    },
  )
  const leftovers = await readdir(join(f.root, 'gen')).catch((err: NodeJS.ErrnoException) =>
    err.code === 'ENOENT' ? [] : Promise.reject(err),
  )
  assert.deepEqual(leftovers, [], 'zero partial generation / staging files')
}

describe('c57 seed apply + verify loopback', () => {
  it('seed-apply.ts / seed-verify.ts transitively import nothing from engine/ or LLM providers', () => {
    const config = loadResolverConfig(process.cwd())
    // LLM call surfaces: the engine, the provider runtime, and the model SDK packages. (`src/domain/provider.ts` is a
    // settings schema reached through the `domain.ts` barrel, not a provider client.)
    const bannedFiles = [
      /^src\/server\/engine\//,
      /^src\/server\/runtime\/llm\//,
      /^src\/server\/provider-runtime-policy\.ts$/,
    ]
    const bannedPackages = [
      /^@earendil-works\/pi-(?:ai|durable)(?:\/|$)/,
      /^openai(?:\/|$)/,
      /^@anthropic-ai\//,
    ]
    for (const entry of [
      'src/server/runtime/lab/seed-apply.ts',
      'src/server/runtime/lab/seed-verify.ts',
    ]) {
      const seen = new Set<string>([entry])
      const queue = [entry]
      while (queue.length > 0) {
        const file = queue.pop() ?? ''
        for (const edge of extractResolvedImports(file, config)) {
          assert.ok(
            !bannedPackages.some(re => re.test(edge.specifier)),
            `${entry} reaches ${edge.specifier} via ${file}`,
          )
          if (!edge.resolved || seen.has(edge.resolved)) continue
          assert.ok(
            !bannedFiles.some(re => re.test(edge.resolved ?? '')),
            `${entry} reaches ${edge.resolved} via ${file}`,
          )
          seen.add(edge.resolved)
          queue.push(edge.resolved)
        }
      }
      assert.ok(seen.has('src/domain/seed-recipe.ts'), `${entry} walk resolved the recipe contract`)
    }
  })

  it('seeds a vulnerable multi-tenant app, verifies the triad, and publishes one canary-free generation', async t => {
    const f = await fixture(t)
    const gen = await runLabSeedGeneration(f.input)
    assert.equal(gen.counters['seed.apply.llm_calls'], 0)
    assert.equal(gen.counters['seed.apply.private_canaries_minted'], 2)
    assert.equal(gen.counters['seed.verify.whoami_distinct_ok'], 2)
    assert.equal(gen.counters['seed.verify.owner_canaries_ok'], 2)
    assert.equal(gen.counters['seed.verify.shared_audience_ok'], 1)
    assert.deepEqual(
      gen.hostTelemetry.foreignReadAtSeed.map(r => [r.slug, r.reader, r.outcome]),
      [
        ['note-a', 'bob', 'exposed'],
        ['invite-a', null, 'skipped_finite_use'],
      ],
    )
    const inviteId = gen.captures.get('invite-a.id') ?? ''
    assert.equal(f.app.inviteUses(inviteId), 1, 'finite-use object not consumed by verification')

    const files = (await readdir(gen.generationDir)).sort()
    assert.deepEqual(files, ['ext-host-state.json', 'personas.json', 'seed-manifest.json'])
    for (const name of files)
      assert.equal((await stat(join(gen.generationDir, name))).mode & 0o777, 0o600, name)
    const manifestText = await readFile(join(gen.generationDir, 'seed-manifest.json'), 'utf8')
    assert.equal(manifestText.includes('foreignReadAtSeed'), false)
    assert.equal(containsHostMarkerLiteral(JSON.parse(manifestText)), false)
    assert.equal(
      manifestText.split(/[^A-Za-z0-9_-]+/).filter(tok => HOST_MARKER_RE.test(tok)).length,
      0,
    )
    assert.equal(gen.manifest.objects[0]?.readback.path, `/notes/${gen.captures.get('note-a.id')}`)

    const custody = JSON.parse(
      await readFile(join(gen.generationDir, 'personas.json'), 'utf8'),
    ) as {
      personas: Array<{
        handle: string
        principalId: string
        cookies: Array<{ name: string }>
        secret: string
      }>
      canaries: Array<{ slug: string; canary: string }>
    }
    assert.deepEqual(custody.canaries.map(c => c.slug).sort(), ['invite-a', 'note-a'])
    assert.ok(custody.canaries.every(c => HOST_MARKER_RE.test(c.canary)))
    assert.ok(
      custody.personas.every(p => p.cookies.some(c => c.name === 'sid') && p.secret.length > 0),
    )
    assert.notEqual(custody.personas[0]?.principalId, custody.personas[1]?.principalId)

    await assert.rejects(readSeedManifest(gen.generationDir, 'boot-2'), /GENERATION_MISMATCH/)
    await assert.rejects(runLabSeedGeneration(f.input), /GENERATION_EXISTS/)
  })

  it('pin mismatch fails closed before any lab mutation', async t => {
    const f = await fixture(t, { pin: { ...PIN, composeSha256: 'c'.repeat(64) } })
    await assertDrift(f, 'pin', 'PIN_MISMATCH')
    assert.equal(f.app.requests(), 0)
  })

  it('a lab_inputs pin re-verifies a drifted work tree instead of refusing it', async t => {
    const f = await fixture(t, {
      recipe: recipe({ pin: LAB_INPUTS_PIN }),
      pin: { ...PIN, baseTreeSha256: 'e'.repeat(64) },
    })
    const gen = await runLabSeedGeneration(f.input)
    assert.deepEqual(
      gen.manifest.personas.map(p => p.handle),
      ['alice', 'bob'],
    )
    assert.deepEqual(gen.manifest.pin, LAB_INPUTS_PIN)
  })

  it('a lab_inputs pin still refuses compose and image drift before any lab mutation', async t => {
    for (const pin of [
      { ...PIN, composeSha256: 'c'.repeat(64) },
      { ...PIN, registryBaseImageDigests: { 'postgres:16': `sha256:${'f'.repeat(64)}` } },
      { ...PIN, registryBaseImageDigests: {} },
    ]) {
      const f = await fixture(t, { recipe: recipe({ pin: LAB_INPUTS_PIN }), pin })
      await assertDrift(f, 'pin', 'PIN_MISMATCH')
      assert.equal(f.app.requests(), 0)
    }
  })

  it('a lab_inputs pin never weakens verification: a drifted tree that breaks whoami fails closed', async t => {
    const f = await fixture(t, {
      recipe: recipe({ pin: LAB_INPUTS_PIN }),
      pin: { ...PIN, baseTreeSha256: 'e'.repeat(64) },
      flags: { constantPrincipal: true },
    })
    await assertDrift(f, 'whoami', 'PRINCIPAL_COLLISION')
  })

  it('a work-tree pin is never satisfied by a lab-inputs-only observation', async t => {
    const f = await fixture(t, { pin: LAB_INPUTS_PIN })
    await assert.rejects(runLabSeedGeneration(f.input), (err: Error & { path?: string }) => {
      assert.match(err.message, /PIN_MISMATCH/)
      assert.equal(err.path, '$.pin.baseTreeSha256')
      return true
    })
    assert.equal(f.app.requests(), 0)
  })

  it('a broken step fails closed with zero files', async t => {
    await assertDrift(
      await fixture(t, { recipe: recipe({ signupStatus: 200 }) }),
      'step',
      'STATUS_MISMATCH',
    )
  })

  it('a whoami principal collision fails closed', async t => {
    await assertDrift(
      await fixture(t, { flags: { constantPrincipal: true } }),
      'whoami',
      'PRINCIPAL_COLLISION',
    )
  })

  it('a missing owner canary readback fails closed', async t => {
    await assertDrift(
      await fixture(t, { flags: { dropNoteBody: true } }),
      'owner_readback',
      'EXPECT_CONTAINS_MISSING',
    )
  })
})
