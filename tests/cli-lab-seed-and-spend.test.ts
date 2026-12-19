/**
 * `kovo scan` lab-seed wiring (`scripts/lib/cli-lab-seed.ts`) and its CLI surface:
 *   - `summary.json` spend is `null` (never a fake `0`) when the run row has no finite spend;
 *   - the CLI lab boot waits the registered `resolveLabColdBootDiscoveryMs` budget, bounded by `--timeout-sec`;
 *   - the run-boundary generation snapshot records the raw `cloneStrategy` / `cloneMs`, verifies its manifest digest,
 *     restores a drifted generation, and the ext host's OIDC IdP survives rehydration (`jwks_uri` on `kovo-ext`);
 *   - an empty `--output-dir` store mirrors the operator store's runtime profiles;
 *   - real process: `--local-lab --repo` is refused by the external frozen-blind preflight before Docker / SQLite,
 *     fails closed without the sealed manifest, and `SEED_MANIFEST_FRESH_LAB_BOOT` still wins on a fresh boot.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { cliSummarySpentUsd } from '../scripts/cli.ts'
import {
  ensureCliRuntimeModelProfiles,
  openCliLabSeed,
  rehydrateSeedExtHost,
  resolveOperatorLabBoot,
  snapshotFixtureDir,
} from '../scripts/lib/cli-lab-seed.ts'
import { LAB_COLD_BOOT_DISCOVERY_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const ORIGIN = 'https://app.example.test'
const ISSUER = 'http://kovo-ext:8081/oidc'
const RECIPE = '{"recipe":"fixture"}\n'
const RECIPE_SHA = createHash('sha256').update(RECIPE).digest('hex')

const root = mkdtempSync(join(tmpdir(), 'kovo-ls-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** A published generation: custody + canary-free manifest + the ext host's persisted state. */
async function publishGeneration(name: string, bootGenerationId: string): Promise<string> {
  const gen = join(root, name)
  mkdirSync(gen, { mode: 0o700 })
  const personas = [{ handle: 'alice', tenantRef: 'acme', principalId: 'u1' }]
  const manifest = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    pin: { baseTreeSha256: 'a'.repeat(64) },
    personas: personas.map(p => ({
      ...p,
      roleLabel: 'member',
      authKind: 'cookie',
      privilege: 'member',
    })),
    objects: [
      {
        slug: 'n1',
        visibility: 'private',
        ownerHandle: 'alice',
        audience: [],
        uses: 1,
        readback: { as: 'alice', method: 'GET', path: '/notes/n-1' },
      },
    ],
    counters: {},
  }
  const custody = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    personas: personas.map(p => ({
      handle: p.handle,
      origin: ORIGIN,
      cookies: [{ name: 'sid', value: 's1' }],
      headers: {},
    })),
    canaries: [
      { tenant: 'acme', slug: 'n1', ownerHandle: 'alice', canary: 'kovo-canary-alice-n1' },
    ],
  }
  writeFileSync(join(gen, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  writeFileSync(join(gen, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
  chmodSync(join(gen, 'personas.json'), 0o600)
  const host = await LabExternalServicesHost.create(
    { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 65_536 },
    {
      statePath: join(gen, 'ext-host-state.json'),
      socketDir: gen,
      loopback: 'disabled',
      nowMs: () => Date.now(),
    },
  )
  await host.close()
  return gen
}

function withHome(t: TestContext, home: string): void {
  const prior = process.env.HOME
  process.env.HOME = home
  t.after(() => {
    if (prior === undefined) delete process.env.HOME
    else process.env.HOME = prior
  })
}

describe('summary spend and lab boot budget', () => {
  it('summary.json spentUsd is null when the run row carries no finite spend', () => {
    assert.equal(cliSummarySpentUsd({ spentUsd: 0.42 }), 0.42)
    assert.equal(cliSummarySpentUsd({ spentUsd: 0 }), 0)
    for (const missing of [undefined, null, Number.NaN, Number.POSITIVE_INFINITY, '1.5'])
      assert.equal(cliSummarySpentUsd({ spentUsd: missing }), null)
  })

  it('the CLI lab boot waits the registered cold-boot discovery budget, bounded by the operator timeout', () => {
    assert.deepEqual(resolveOperatorLabBoot({}, 45_000), {
      healthTimeoutMs: 45_000,
      bootTimeoutMs: 45_000,
    })
    const long = resolveOperatorLabBoot({}, 3_600_000)
    assert.equal(long.healthTimeoutMs, LAB_COLD_BOOT_DISCOVERY_MAX_MS)
    assert.ok(long.bootTimeoutMs > LAB_COLD_BOOT_DISCOVERY_MAX_MS && long.bootTimeoutMs < 3_600_000)
    assert.equal(
      resolveOperatorLabBoot({ healthTimeoutMs: 60_000 }, 3_600_000).healthTimeoutMs,
      60_000,
    )
  })
})

describe('run-boundary fixture snapshot', () => {
  it('records the raw clone strategy, verifies the manifest digest, and restores a drifted source', () => {
    const src = join(root, 'snap-src')
    mkdirSync(join(src, 'nested'), { recursive: true, mode: 0o700 })
    writeFileSync(join(src, 'a.json'), '{"a":1}', { mode: 0o600 })
    writeFileSync(join(src, 'nested', 'b.txt'), 'bee', { mode: 0o640 })
    const snapRoot = join(root, 'snap-root')
    const snap = snapshotFixtureDir({ sourceDir: src, root: snapRoot, token: 'tok1' })
    assert.ok(['reflink', 'copy'].includes(snap.telemetry.cloneStrategy))
    assert.ok(snap.telemetry.cloneMs >= 0)
    assert.equal(snap.telemetry.files, 2)
    const manifest = JSON.parse(
      readFileSync(join(snapRoot, 'tok1', 'snapshot-manifest.json'), 'utf8'),
    ) as {
      digest: string
      cloneStrategy: string
      entries: unknown[]
    }
    assert.equal(manifest.digest, snap.telemetry.manifestDigest)
    assert.equal(manifest.cloneStrategy, snap.telemetry.cloneStrategy)
    assert.equal(
      manifest.digest,
      createHash('sha256').update(JSON.stringify(manifest.entries)).digest('hex'),
    )
    assert.equal(readFileSync(join(snap.dir, 'nested', 'b.txt'), 'utf8'), 'bee')

    assert.deepEqual(snap.restore(), { restored: 0, extraEntries: 0 })
    writeFileSync(join(src, 'a.json'), '{"a":2}')
    rmSync(join(src, 'nested', 'b.txt'))
    writeFileSync(join(src, 'extra.txt'), 'x')
    assert.deepEqual(snap.restore(), { restored: 2, extraEntries: 1 })
    assert.equal(readFileSync(join(src, 'a.json'), 'utf8'), '{"a":1}')
    assert.equal(readFileSync(join(src, 'nested', 'b.txt'), 'utf8'), 'bee')

    writeFileSync(join(snap.dir, 'a.json'), 'tampered')
    assert.throws(() => snap.restore(), /FIXTURE_SNAPSHOT_DIGEST_MISMATCH/)
    snap.dispose()
    assert.equal(existsSync(join(snapRoot, 'tok1')), false)
  })

  it('fails closed on a symlinked entry and leaves no snapshot behind', () => {
    const src = join(root, 'snap-link')
    mkdirSync(src, { mode: 0o700 })
    symlinkSync('/etc/hostname', join(src, 'link'))
    const snapRoot = join(root, 'snap-root-link')
    assert.throws(
      () => snapshotFixtureDir({ sourceDir: src, root: snapRoot, token: 't' }),
      /FIXTURE_SNAPSHOT_UNSUPPORTED_ENTRY/,
    )
    assert.deepEqual(readdirSync(snapRoot), [])
  })
})

describe('seeded generation open: snapshot + OIDC survival', () => {
  it('loads from the verified clone, proves jwks_uri on kovo-ext, and restores the generation at close', async t => {
    // AF_UNIX `sun_path` budget: the ext host's socket dir sits under $HOME, so this home stays short.
    const home = mkdtempSync('/tmp/kh-')
    t.after(() => rmSync(home, { recursive: true, force: true }))
    withHome(t, home)
    const boot = randomUUID()
    const gen = await publishGeneration('gen-open', boot)
    const before = readFileSync(join(gen, 'personas.json'))
    const seed = await openCliLabSeed({
      dir: gen,
      observeBoot: async () => boot,
      origins: [ORIGIN],
      localLab: false,
      token: 'run1',
      signal: AbortSignal.timeout(10_000),
    })
    assert.deepEqual(
      seed.generation.personas.map(p => p.config.handle),
      ['alice'],
    )
    const snapDir = join(home, '.cache', 'kovo', 'fixture-snapshots', 'run1')
    assert.ok(existsSync(join(snapDir, 'snapshot-manifest.json')))
    writeFileSync(join(gen, 'personas.json'), '{}', { mode: 0o600 }) // a mid-run writer clobbers the generation
    const report = await seed.close()
    assert.equal(report.oidc.issuer, ISSUER)
    assert.equal(report.oidc.jwksUri, `${ISSUER}/jwks.json`)
    assert.ok(report.oidc.jwksKeys >= 1)
    assert.ok(['reflink', 'copy'].includes(report.cloneStrategy))
    assert.equal(report.files, 3)
    assert.equal(report.restored, 1)
    assert.deepEqual(readFileSync(join(gen, 'personas.json')), before)
    assert.equal(existsSync(snapDir), false)
  })

  it('a stale boot generation releases the snapshot; a missing ext-host state fails closed', async t => {
    const home = join(root, 'home-stale')
    mkdirSync(home)
    withHome(t, home)
    const gen = await publishGeneration('gen-stale', randomUUID())
    await assert.rejects(
      openCliLabSeed({
        dir: gen,
        observeBoot: async () => randomUUID(),
        origins: [ORIGIN],
        localLab: false,
        token: 'stale',
        signal: AbortSignal.timeout(10_000),
      }),
    )
    assert.deepEqual(readdirSync(join(home, '.cache', 'kovo', 'fixture-snapshots')), [])

    const empty = join(root, 'gen-no-ext')
    mkdirSync(empty, { mode: 0o700 })
    const sockBase = mkdtempSync(join(tmpdir(), 'kls-'))
    t.after(() => rmSync(sockBase, { recursive: true, force: true }))
    await assert.rejects(
      rehydrateSeedExtHost({
        generationDir: empty,
        workDir: empty,
        socketBaseDir: sockBase,
        signal: AbortSignal.timeout(5_000),
      }),
      /ENOENT/,
    )
    assert.deepEqual(readdirSync(sockBase), [])
  })
})

describe('runtime model profiles', () => {
  it('an empty scan store mirrors the operator store; neither store => unresolved (the wake fails it typed)', async t => {
    const scan = new Store(join(root, 'scan-data'), { autoRecover: false })
    const operator = new Store(join(root, 'operator-data'), { autoRecover: false })
    const bare = new Store(join(root, 'bare-data'), { autoRecover: false })
    t.after(() => [scan, operator, bare].forEach(s => s.close()))
    const none = await ensureCliRuntimeModelProfiles(bare, () => operator)
    assert.equal(none.kind, 'unresolved')
    await saveModelProfile(
      {
        name: 'Operator Model',
        endpoint: 'https://llm.example.test/v1',
        model: 'm-1',
        protocol: 'responses',
        key: 'sk-operator-12345678',
        contextWindow: 128_000,
      },
      operator,
      { skipConnectionCheck: true },
    )
    const mirrored = await ensureCliRuntimeModelProfiles(scan, () => operator)
    assert.equal(mirrored.kind, 'operator_mirror')
    assert.equal(mirrored.kind === 'operator_mirror' && mirrored.mirrored, 1)
    const attached = await ensureCliRuntimeModelProfiles(scan, () =>
      assert.fail('operator store reopened'),
    )
    assert.equal(attached.kind, 'attached_store')
    assert.equal(
      attached.kind === 'attached_store' && attached.profileIdDigest,
      mirrored.kind === 'operator_mirror' && mirrored.profileIdDigest,
    )
    assert.equal((await ensureCliRuntimeModelProfiles(bare, () => bare)).kind, 'unresolved')
  })
})

describe('real process: external blind firewall before Docker / SQLite', () => {
  const home = join(root, 'cli-home')
  const state = join(root, 'cli-state')
  const shim = join(root, 'cli-shim')
  const dockerLog = join(root, 'docker-calls.log')
  mkdirSync(join(home, '.config', 'kovo'), { recursive: true })
  mkdirSync(state)
  mkdirSync(shim)
  writeFileSync(
    join(shim, 'docker'),
    `#!/bin/sh\necho "$@" >> ${JSON.stringify(dockerLog)}\nexit 1\n`,
    { mode: 0o755 },
  )
  writeFileSync(
    join(state, 'oss-corpus-manifest.json'),
    JSON.stringify({
      schema: 'kovo.oss-corpus-manifest/v1',
      repos: {
        'fixture/heldrepo': { cohort: 'held_out_sealed' },
        'fixture/trainrepo': { cohort: 'train' },
      },
    }),
  )
  const sealedRepo = join(root, 'sealedrepo')
  const heldRepo = join(root, 'heldrepo')
  for (const repo of [sealedRepo, heldRepo]) mkdirSync(repo)

  function runCli(
    t: TestContext,
    sealed: boolean,
    ...args: string[]
  ): Promise<{ code: number | null; stderr: string }> {
    const runHome = join(root, `home-${randomUUID().slice(0, 8)}`)
    mkdirSync(join(runHome, '.config', 'kovo'), { recursive: true })
    if (sealed)
      writeFileSync(
        join(runHome, '.config', 'kovo', 'frozen-blind-targets.json'),
        JSON.stringify({ targets: ['fixture/sealedrepo'] }),
      )
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [...CLI_NODE_FLAGS, 'scripts/cli.ts', 'scan', ...args],
      {
        cwd: REPO_ROOT,
        env: {
          ...process.env,
          HOME: runHome,
          KOVO_STATE_DIR: state,
          KOVO_ALLOW_LOCAL_LAB: '1',
          NODE_TEST_CONTEXT: '',
          PATH: `${shim}:${process.env.PATH ?? ''}`,
        },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    )
    return new Promise((resolve, reject) => {
      let stderr = ''
      child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
      child.on('error', reject)
      child.on('close', code => resolve({ code, stderr }))
    })
  }

  it('refuses sealed / held-out repos and a missing sealed manifest; a fresh-boot seed manifest still fails first', async t => {
    const out = (name: string) => join(root, name)
    const [sealed, held, unsealed, fresh] = await Promise.all([
      runCli(
        t,
        true,
        '--local-lab',
        '--repo',
        sealedRepo,
        '--no-llm',
        '--output-dir',
        out('o-sealed'),
      ),
      runCli(t, true, '--local-lab', '--repo', heldRepo, '--no-llm', '--output-dir', out('o-held')),
      runCli(
        t,
        false,
        '--local-lab',
        '--repo',
        heldRepo,
        '--no-llm',
        '--output-dir',
        out('o-unsealed'),
      ),
      runCli(
        t,
        true,
        '--local-lab',
        '--repo',
        sealedRepo,
        '--seed-manifest',
        out('any-gen'),
        '--output-dir',
        out('o-fresh'),
      ),
    ])
    for (const r of [sealed, held]) {
      assert.equal(r.code, 1, r.stderr)
      assert.match(r.stderr, /FROZEN_BLIND_TARGET_REFUSED: requested target is sealed or held out/)
      assert.ok(
        !r.stderr.includes('sealedrepo') && !r.stderr.includes('heldrepo'),
        'the refusal never echoes a target',
      )
    }
    assert.equal(unsealed.code, 1, unsealed.stderr)
    assert.match(
      unsealed.stderr,
      /FROZEN_BLIND_TARGET_REFUSED: cannot read frozen-blind-targets\.json \(ENOENT\)/,
    )
    assert.equal(fresh.code, 1, fresh.stderr)
    assert.match(fresh.stderr, /SEED_MANIFEST_FRESH_LAB_BOOT/)
    for (const name of ['o-sealed', 'o-held', 'o-unsealed', 'o-fresh'])
      assert.equal(existsSync(out(name)), false)
    assert.equal(existsSync(dockerLog), false, 'no Docker call before the firewall')
  })
})
