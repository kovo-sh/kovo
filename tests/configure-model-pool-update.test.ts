/**
 * `scripts/configure-model-pool.ts` as a real process over a real store: preset upserts, in-place profile updates,
 * credential re-pinning on a protocol change, fail-closed refusals, and no key bytes in any output.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { POOL_TIER_PRESETS, VERCEL_GATEWAY_PRESETS } from '../scripts/configure-model-pool.ts'
import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import {
  assertRegionOffered,
  pricesSetByHand,
  regionChoices,
} from '../scripts/lib/model-profile-region.ts'
import {
  defaultModelAt,
  knownProviders,
  type HostRegion,
  type PublicModelProfile,
} from '../src/domain.ts'
import { readProviderAccountId } from '../src/server/core/ids/provider-account-id.ts'
import { openProviderKeyReader } from '../src/server/runtime/llm/model-providers.ts'
import { listModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'configure-model-pool.ts')
const KEY = 'sk-synthetic-pool-update-key-0123456789'
const RELACE_KEY = 'sk-synthetic-relace-preset-key-0123456789'
const ENDPOINT = 'https://api.provider-a.example/v1'

function tempDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-update-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function withStore<T>(dir: string, use: (storage: Store) => T | Promise<T>): Promise<T> {
  const storage = new Store(dir, { autoRecover: false })
  try {
    return await use(storage)
  } finally {
    storage.close()
  }
}

/** One profile per name, all holding `KEY` on `endpoint`, so they share one provider. */
async function seed(dir: string, names: readonly string[], endpoint = ENDPOINT): Promise<string[]> {
  return withStore(dir, async storage => {
    const ids: string[] = []
    for (const name of names) {
      const saved = await saveModelProfile(
        {
          name,
          endpoint,
          model: 'vendor/model-x',
          protocol: 'responses',
          key: KEY,
          priority: 120,
          contextWindow: 65_536,
          maxTokens: 4_096,
          thinkingLevel: 'medium',
          roleAffinity: 'tactical',
          inputCostPerMtok: 1.5,
          cachedInputCostPerMtok: 0.25,
          outputCostPerMtok: 4,
        },
        storage,
        { skipConnectionCheck: true },
      )
      ids.push(saved.id)
    }
    return ids
  })
}

/** Run the real script; every run in this file also asserts that the key never reaches stdout or stderr. */
async function run(
  t: test.TestContext,
  dir: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv = {},
): Promise<SpawnAsyncResult> {
  const result = await spawnAsync(t, process.execPath, [SCRIPT, '--data-dir', dir, ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, HOME: dir, ...env },
    signal: t.signal,
  })
  const output = `${result.stdout}${result.stderr}`
  for (const key of [KEY, RELACE_KEY]) assert.ok(!output.includes(key), 'the key is never printed')
  return result
}

/** Everything a refused command must leave alone: the rows and the credential files. */
function poolState(storage: Store) {
  return {
    profiles: listModelProfiles(storage),
    providers: storage.modelProviderRows.list(),
    credentials: readdirSync(join(storage.directory, 'credentials')).sort(),
  }
}

async function snapshot(dir: string) {
  return withStore(dir, poolState)
}

async function assertRefused(
  t: test.TestContext,
  dir: string,
  args: readonly string[],
  message: RegExp,
  env: NodeJS.ProcessEnv = {},
) {
  const before = await snapshot(dir)
  const result = await run(t, dir, args, env)
  assert.equal(result.status, 1, `${args.join(' ')} must fail`)
  assert.match(result.stderr, message)
  assert.deepEqual(await snapshot(dir), before, `${args.join(' ')} must not write`)
}

const only = (profiles: readonly PublicModelProfile[], id: string): PublicModelProfile => {
  const found = profiles.find(p => p.id === id)
  assert.ok(found)
  return found
}

test('the script declares itself coord-callable', () => {
  const verdict = isCoordCallableScript('scripts/configure-model-pool.ts', REPO_ROOT)
  assert.ok(verdict.ok)
  assert.match(verdict.reason, /model profiles and protocols/)
})

for (const flag of ['--relace', '--relace-key-file']) {
  test(`${flag} creates and updates only the Relace Filter-only profile`, async t => {
    const dir = tempDir(t)
    const fixtureDir = join(dir, '.config', 'guardian-fixtures')
    mkdirSync(fixtureDir, { recursive: true })
    const morphKeyFile = join(fixtureDir, 'morph.key')
    const opencodeKeyFile = join(fixtureDir, 'opencode-go.key')
    const relaceKeyFile = join(dir, 'relace.key')
    writeFileSync(morphKeyFile, KEY, { mode: 0o600 })
    writeFileSync(opencodeKeyFile, KEY, { mode: 0o600 })
    writeFileSync(relaceKeyFile, `${RELACE_KEY}\n`, { mode: 0o600 })
    const before = await withStore(dir, async storage => {
      const existing = [
        ...POOL_TIER_PRESETS,
        ...VERCEL_GATEWAY_PRESETS,
        {
          name: 'Azure Flash',
          endpoint: 'https://pool-test.openai.azure.com/openai/v1',
          model: 'vendor/model-x',
          protocol: 'responses',
        },
        {
          name: 'OpenRouter Flash',
          endpoint: 'https://openrouter.ai/api/v1',
          model: 'vendor/model-x',
          protocol: 'chat-completions',
        },
      ] as const
      for (const { name, endpoint, model, protocol } of existing) {
        await saveModelProfile(
          { name, endpoint, model, protocol, key: KEY, priority: 120, contextWindow: 65_536 },
          storage,
          { skipConnectionCheck: true },
        )
      }
      return poolState(storage)
    })
    assert.equal(before.profiles.length, 6)

    const args = flag === '--relace' ? [flag] : [flag, relaceKeyFile]
    const env = {
      RELACE_API_KEY: flag === '--relace' ? RELACE_KEY : '',
      VERCEL_AI_GATEWAY_API_KEY: KEY,
    }
    const upsert = async () => {
      const result = await run(t, dir, args, env)
      assert.equal(result.status, 0, result.stderr)
      assert.match(result.stdout, /Upserted: 1 \|/)
      return withStore(dir, storage => {
        const after = poolState(storage)
        const relace = after.profiles.find(p => p.name === 'Relace DeepSeek V4.1 Flash 1214')
        assert.ok(relace)
        assert.partialDeepStrictEqual(relace, {
          endpoint: 'https://models.relace.ai/v1',
          model: 'deepseek-ai/DeepSeek-V4.1-Flash-1214',
          protocol: 'responses',
          priority: 50,
          enabled: true,
          contextWindow: 1_048_576,
          thinkingLevel: 'high',
          inputCostPerMtok: 0.1,
          cachedInputCostPerMtok: 0.002,
          outputCostPerMtok: 0.4,
        })
        const { id, providerId } = relace
        const accountId = readProviderAccountId(providerId)
        assert.deepEqual(
          after.profiles.filter(p => p.id !== id),
          before.profiles,
        )
        assert.deepEqual(
          after.providers.filter(p => p.id !== accountId),
          before.providers,
        )
        const provider = after.providers.find(p => p.id === accountId)
        assert.ok(provider)
        const relaceFiles = [provider.credentialId, `${provider.credentialId}.pin`]
        assert.deepEqual(after.credentials, [...before.credentials, ...relaceFiles].sort())
        assert.ok(
          openProviderKeyReader(storage).read(provider) === RELACE_KEY,
          'stores the Relace key',
        )
        return { id, providerId }
      })
    }

    const created = await upsert()
    await withStore(dir, storage =>
      storage.modelProfileRows.update(created.id, {
        priority: 25,
        contextWindow: 65_536,
        thinkingLevel: 'low',
        inputCostPerMtok: 1,
        cachedInputCostPerMtok: 0.5,
        outputCostPerMtok: 2,
      }),
    )
    const updated = await upsert()
    assert.deepEqual(updated, created)
  })
}

test('--relace-key-file requires a mode 0600 regular file', async t => {
  const dir = tempDir(t)
  await seed(dir, ['Existing Model'])
  const keyFile = join(dir, 'relace.key')
  writeFileSync(keyFile, RELACE_KEY, { mode: 0o600 })
  for (const mode of [0o644, 0o400]) {
    chmodSync(keyFile, mode)
    await assertRefused(t, dir, ['--relace-key-file', keyFile], /Relace key file.*mode 0600/)
  }
  chmodSync(keyFile, 0o600)
  const link = join(dir, 'relace-link.key')
  symlinkSync(keyFile, link)
  await assertRefused(
    t,
    dir,
    ['--relace-key-file', link],
    /Relace key file must not be a symbolic link/,
  )
  await assertRefused(t, dir, ['--relace-key-file', dir], /Relace key path must be a regular file/)
  await assertRefused(t, dir, ['--relace', '--relace-key-file', keyFile], /mutually exclusive/)
  await assertRefused(t, dir, ['--relace'], /requires RELACE_API_KEY/, { RELACE_API_KEY: '' })
})

test('an update changes only the named fields and re-pins the key on the new protocol', async t => {
  const dir = tempDir(t)
  const [id] = await seed(dir, ['Pool Model'])
  const before = await withStore(dir, storage => {
    storage.modelProfileRows.setHealth(id, {
      healthState: 'open',
      cooldownUntil: Date.now() + 3_600_000,
      lastError: 'upstream failure',
    })
    const profile = only(listModelProfiles(storage), id)
    const credentialId = storage.modelProviderRows.find(
      readProviderAccountId(profile.providerId),
    )!.credentialId
    return { profile, credentialId }
  })
  // A default preset key file exists: an update must not upsert that preset.
  mkdirSync(join(dir, '.config', 'guardian-fixtures'), { recursive: true })
  writeFileSync(join(dir, '.config', 'guardian-fixtures', 'morph.key'), 'sk-synthetic-morph-key', {
    mode: 0o600,
  })

  const routing = { order: ['provider-a'], allow_fallbacks: false }
  const flags = ['--protocol', 'chat-completions', '--priority', '310', '--thinking-level', 'max']
  const updated = await run(t, dir, [
    '--name',
    'pool model',
    ...flags,
    '--provider-routing',
    JSON.stringify(routing),
  ])
  assert.equal(updated.status, 0, updated.stderr)
  assert.match(updated.stdout, /310 +yes +closed +chat-completions +xhigh +true +vendor\/model-x/)
  assert.ok(updated.stdout.includes(JSON.stringify(routing)))

  await withStore(dir, storage => {
    const profiles = listModelProfiles(storage)
    assert.equal(profiles.length, 1)
    const after = only(profiles, id)
    assert.deepEqual(after, {
      ...before.profile,
      protocol: 'chat-completions',
      priority: 310,
      thinkingLevel: 'xhigh',
      providerRouting: routing,
      healthState: 'closed',
      cooldownUntil: null,
      lastError: null,
      updatedAt: after.updatedAt,
    })
    const provider = storage.modelProviderRows.find(readProviderAccountId(after.providerId))!
    assert.notEqual(provider.credentialId, before.credentialId)
    assert.ok(existsSync(join(dir, 'credentials', `${provider.credentialId}.pin`)))
    assert.ok(!existsSync(join(dir, 'credentials', before.credentialId)), 'old key file retired')
    assert.ok(!existsSync(join(dir, 'credentials', `${before.credentialId}.pin`)))
    assert.equal(openProviderKeyReader(storage).read(provider), KEY)
    assert.throws(() => openProviderKeyReader(storage).read({ ...provider, protocol: 'responses' }))
  })

  // An omitted --provider-routing keeps the stored routing; `none` clears it.
  const disabled = await run(t, dir, [
    '--profile-id',
    id,
    '--enabled',
    'false',
    '--thinking-level',
    'none',
  ])
  assert.equal(disabled.status, 0, disabled.stderr)
  const kept = only((await snapshot(dir)).profiles, id)
  assert.deepEqual(
    [kept.enabled, kept.thinkingLevel, kept.priority, kept.providerRouting],
    [false, 'off', 310, routing],
  )
  const cleared = await run(t, dir, [
    '--profile-id',
    id,
    '--enabled',
    'true',
    '--provider-routing',
    'none',
  ])
  assert.equal(cleared.status, 0, cleared.stderr)
  const final = only((await snapshot(dir)).profiles, id)
  assert.deepEqual([final.enabled, final.providerRouting], [true, null])
})

test('--retention and --region reach the stored profile, and other updates keep them', async t => {
  const dir = tempDir(t)
  const [id] = await seed(dir, ['Router Model'], 'https://openrouter.ai/api/v1')
  const stored = async () => {
    const { retention, region, priority } = only((await snapshot(dir)).profiles, id)
    return { retention, region, priority }
  }
  assert.deepEqual(await stored(), { retention: 'none', region: 'any', priority: 120 })
  const target = ['--profile-id', id]
  const opened = await run(t, dir, [...target, '--retention', 'allowed', '--region', 'eu'])
  assert.equal(opened.status, 0, opened.stderr)
  assert.match(opened.stdout, / RETENTION +REGION +ROUTING\n.* allowed +eu +-/)
  assert.deepEqual(await stored(), { retention: 'allowed', region: 'eu', priority: 120 })
  const moved = await run(t, dir, [...target, '--priority', '7'])
  assert.equal(moved.status, 0, moved.stderr)
  assert.deepEqual(await stored(), { retention: 'allowed', region: 'eu', priority: 7 })
  const closed = await run(t, dir, [...target, '--retention', 'none'])
  assert.equal(closed.status, 0, closed.stderr)
  assert.deepEqual(await stored(), { retention: 'none', region: 'eu', priority: 7 })
})

/** Kovo's default model at a provider Kovo knows, saved at its list price except for `byHand`. */
async function seedKnown(
  storage: Store,
  providerId: string,
  byHand: { inputCostPerMtok?: number } = {},
): Promise<string> {
  const known = knownProviders.find(({ id }) => id === providerId)!
  const { name, endpoint, protocol } = known
  const model = { name, endpoint, protocol, model: defaultModelAt(known), key: KEY, ...byHand }
  return (await saveModelProfile(model, storage, { skipConnectionCheck: true })).id
}

const placeAndPrices = (profile: PublicModelProfile) => [
  profile.region,
  profile.inputCostPerMtok,
  profile.cachedInputCostPerMtok,
  profile.outputCostPerMtok,
]

test('--region moves a Fireworks model to the United States and back, each at its list price', async t => {
  const dir = tempDir(t)
  const id = await withStore(dir, storage => seedKnown(storage, 'fireworks'))
  const stored = async () => placeAndPrices(only((await snapshot(dir)).profiles, id))
  assert.deepEqual(await stored(), ['any', 0.3, 0.006, 1.2])
  const there = await run(t, dir, ['--profile-id', id, '--region', 'us'])
  assert.equal(there.status, 0, there.stderr)
  assert.deepEqual(await stored(), ['us', 0.45, 0.009, 1.8])
  const back = await run(t, dir, ['--profile-id', id, '--region', 'any'])
  assert.equal(back.status, 0, back.stderr)
  assert.deepEqual(await stored(), ['any', 0.3, 0.006, 1.2])
})

test('a new region replaces list prices only, and each provider offers its own regions', async t => {
  await withStore(tempDir(t), async storage => {
    const move = async (id: string, region: HostRegion) => {
      const profile = only(listModelProfiles(storage), id)
      const { name, model, providerId } = profile
      const input = { id, name, model, providerId, region, ...pricesSetByHand(profile) }
      await saveModelProfile(input, storage, { skipConnectionCheck: true })
      return placeAndPrices(only(listModelProfiles(storage), id))
    }
    const together = await seedKnown(storage, 'together')
    assert.deepEqual(await move(together, 'us'), ['us', 0.375, 0.0075, 1.5])
    assert.deepEqual(await move(together, 'us'), ['us', 0.375, 0.0075, 1.5])
    assert.deepEqual(await move(together, 'any'), ['any', 0.3, 0.006, 1.2])
    const byHand = await seedKnown(storage, 'fireworks', { inputCostPerMtok: 0.2 })
    assert.deepEqual(await move(byHand, 'us'), ['us', 0.2, 0.009, 1.8])
    assert.deepEqual(await move(byHand, 'any'), ['any', 0.2, 0.006, 1.2])
  })

  const at = (id: string) => knownProviders.find(known => known.id === id)!
  assert.throws(
    () => assertRegionOffered(at('deepinfra'), 'us'),
    /^Error: DeepInfra at .* any, not us/,
  )
  assert.throws(
    () => assertRegionOffered(at('together'), 'eu'),
    /^Error: Together at .* any, us, not eu/,
  )
  assertRegionOffered(at('openrouter'), 'eu')
  assert.equal(regionChoices(), 'OpenRouter: any, us, eu; Fireworks: any, us; Together: any, us')
})

test('--list reports pin validity per enabled profile and upserts nothing', async t => {
  const dir = tempDir(t)
  const [id, disabledId] = await seed(dir, ['Pool Model', 'Disabled Model'])
  await withStore(dir, storage =>
    storage.modelProfileRows.update(disabledId, { enabled: false, priority: 10 }),
  )
  const healthy = await run(t, dir, ['--list'])
  assert.equal(healthy.status, 0, healthy.stderr)
  const header = healthy.stdout.split('\n')[0]
  for (const column of [
    'PRIORITY',
    'ENABLED',
    'HEALTH',
    'PROTOCOL',
    'THINKING',
    'MODEL',
    'NAME',
    'ROUTING',
    'PIN_VALID',
  ])
    assert.ok(header.includes(column), column)
  assert.match(healthy.stdout, /120 +yes +closed +responses +medium +true +vendor\/model-x +Pool M/)
  assert.match(healthy.stdout, /10 +no +closed +responses +medium +- +vendor\/model-x +Disabled/)

  // The raw protocol edit this CLI replaces: the pin no longer matches, and the CLI refuses to launder the key.
  await withStore(dir, storage => {
    const { providerId } = only(listModelProfiles(storage), id)
    storage.modelProviderRows.update(readProviderAccountId(providerId), {
      protocol: 'chat-completions',
    })
  })
  const broken = await run(t, dir, ['--list'])
  assert.equal(broken.status, 0, broken.stderr)
  assert.match(broken.stdout, /120 +yes +closed +chat-completions +medium +false /)
  assert.match(broken.stdout, /\[pin invalid\] Pool Model: .*pinned to a different/)
  await assertRefused(
    t,
    dir,
    ['--profile-id', id, '--protocol', 'responses', '--force-shared-provider'],
    /pinned to a different/,
  )
  assert.equal((await snapshot(dir)).profiles.length, 2)
})

test('missing and ambiguous targets fail closed', async t => {
  const dir = tempDir(t)
  const [, second] = await seed(dir, ['Pool Model', 'Other Model'])
  const change = ['--priority', '5']
  await assertRefused(t, dir, ['--name', 'Absent', ...change], /no model profile named "Absent"/)
  await assertRefused(t, dir, ['--profile-id', 'absent', ...change], /no model profile with id/)
  await withStore(dir, storage =>
    storage.modelProfileRows.update(second, { name: 'POOL MODEL', priority: 90 }),
  )
  await assertRefused(t, dir, ['--name', 'pool model', ...change], /ambiguous.*--profile-id/)
  // An exact name still wins over a case-insensitive twin.
  const exact = await run(t, dir, ['--name', 'POOL MODEL', ...change])
  assert.equal(exact.status, 0, exact.stderr)
  assert.equal(only((await snapshot(dir)).profiles, second).priority, 5)
})

test('changing the protocol of a shared provider needs --force-shared-provider', async t => {
  const dir = tempDir(t)
  const [id] = await seed(dir, ['Pool Model', 'Sibling Model'])
  const args = ['--profile-id', id, '--protocol', 'chat-completions']
  await assertRefused(t, dir, args, /Sibling Model.*--force-shared-provider/)
  // The blast radius is the protocol only: other fields of a shared-provider profile update freely.
  const same = await run(t, dir, [
    '--profile-id',
    id,
    '--protocol',
    'responses',
    '--priority',
    '130',
  ])
  assert.equal(same.status, 0, same.stderr)
  const forced = await run(t, dir, [...args, '--force-shared-provider'])
  assert.equal(forced.status, 0, forced.stderr)
  assert.deepEqual(
    (await snapshot(dir)).profiles.map(p => [p.name, p.protocol, p.priority]),
    [
      ['Pool Model', 'chat-completions', 130],
      ['Sibling Model', 'chat-completions', 120],
    ],
  )
})

test('invalid values and flag mixes are refused before the protocol change commits', async t => {
  const dir = tempDir(t)
  const [id] = await seed(dir, ['Pool Model'])
  const target = ['--profile-id', id]
  const protocol = [...target, '--protocol', 'chat-completions']
  const cases: Array<[string[], RegExp]> = [
    [[...protocol, '--provider-routing', '{"unknown_field":1}'], /providerRouting/],
    [[...protocol, '--provider-routing', '{oops'], /JSON object or "none"/],
    [[...protocol, '--priority', '5000'], /priority/],
    [[...protocol, '--priority', 'high'], /--priority must be/],
    [[...protocol, '--enabled', 'yes'], /--enabled must be/],
    [[...protocol, '--thinking-level', 'extreme'], /--thinking-level must be/],
    [[...target, '--protocol', 'messages'], /--protocol must be/],
    [[...protocol, '--retention', 'some'], /--retention must be one of: none, allowed/],
    [[...protocol, '--region', 'ca'], /--region must be one of: any, us, eu/],
    // Another provider would ignore the setting, so it is refused instead of saved as a false promise.
    [[...protocol, '--retention', 'allowed'], /--retention applies to OpenRouter only/],
    [[...protocol, '--region', 'eu'], /provider-a\.example\/v1 offers --region any, not eu/],
    [target, /nothing to update/],
    [[...target, '--name', 'Pool Model', '--priority', '1'], /mutually exclusive/],
    [[...target, '--priority', '1', '--vercel'], /--vercel cannot be combined/],
    [['--list', '--priority', '1'], /cannot be combined with --list/],
    [['--priority', '1'], /requires a target/],
  ]
  // One at a time: each process takes the data dir's exclusive lock.
  for (const [args, message] of cases) await assertRefused(t, dir, args, message)

  const override = join(dir, 'override-credentials')
  mkdirSync(override, { mode: 0o700 })
  await assertRefused(t, dir, protocol, /KOVO_CREDENTIALS_DIR/, { KOVO_CREDENTIALS_DIR: override })

  const absent = join(dir, 'absent')
  const missing = await run(t, absent, ['--list'])
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /no kovo\.sqlite/)
  assert.ok(!existsSync(absent), 'a mistyped data dir is not created')
})

test('a data dir held by a running server is refused, and the update works once it is free', async t => {
  const dir = tempDir(t)
  const [id] = await seed(dir, ['Pool Model'])
  const args = ['--profile-id', id, '--protocol', 'chat-completions']
  await withStore(dir, async storage => {
    const held = await run(t, dir, args)
    assert.equal(held.status, 1)
    assert.match(held.stderr, /Another Kovo server is using this data directory/)
    assert.equal(only(listModelProfiles(storage), id).protocol, 'responses')
  })
  const freed = await run(t, dir, args)
  assert.equal(freed.status, 0, freed.stderr)
  assert.equal(only((await snapshot(dir)).profiles, id).protocol, 'chat-completions')
})

test('--verify dials the new protocol first; a rejection keeps the old one and hides the key', async t => {
  const dir = tempDir(t)
  const paths: string[] = []
  const server = createServer((req, res) => {
    paths.push(req.url ?? '')
    res.writeHead(401, { 'content-type': 'application/json' })
    // A hostile upstream that echoes the credential it was sent.
    res.end(JSON.stringify({ error: { message: `bad credential ${req.headers.authorization}` } }))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(async () => {
    const closed = new Promise<void>(done => server.close(() => done()))
    server.closeAllConnections()
    await closed
  })
  const endpoint = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
  const [id] = await seed(dir, ['Loopback Model'], endpoint)
  await assertRefused(
    t,
    dir,
    ['--profile-id', id, '--protocol', 'chat-completions', '--verify'],
    /configure-model-pool failed: .*(?:401|credential|API key)/i,
    { KOVO_ALLOW_LOCAL_MODEL: '1' },
  )
  assert.ok(paths.length > 0)
  assert.ok(
    paths.every(path => path === '/v1/chat/completions'),
    paths.join(', '),
  )
})
