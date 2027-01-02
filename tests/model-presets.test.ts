/**
 * Named model presets (`<data-dir>/model-presets.json`): the one resolver, the stores and gateways built on it, and the
 * mirror of the file onto pool nodes. The scripts that take `--model-preset`: model-presets-cli.test.ts.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { prepareIsolatedDataDir } from '../scripts/benchmark-realistic-data-dir.ts'
import { presetProfiles } from '../scripts/lib/eval-model-custody.mts'
import {
  readModelPreset,
  readModelPresets,
  resolvePresetRows,
} from '../scripts/lib/model-presets.mts'
import { openLiveEvalProvider } from '../scripts/lib/open-live-eval-provider.mts'
import {
  buildCredsPayload,
  classifyCreds,
  parseCredsResult,
  readLocalProfiles,
  REMOTE_CREDS_PROGRAM,
} from '../scripts/lib/pool-sync-creds.mts'
import { Store } from '../src/server/store.ts'
import {
  fileOf,
  KEY,
  LOCKED,
  OTHER,
  presetOperator,
  PRESETS,
  rowsOf,
  writePresets,
} from './helpers/model-preset-operator.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'

const ROOT = join(import.meta.dirname, '..')

const env = withEnv({
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_CREDENTIALS_DIR: undefined,
  KOVO_MERGE_GATE: undefined,
  KOVO_OFFLINE: undefined,
  // No script may read it: every live run below happens with it set.
  KOVO_MODEL_PRESET: 'other',
})
const scratch = mkdtempSync(join(tmpdir(), 'kovo-model-presets-'))
after(() => {
  rmSync(scratch, { recursive: true, force: true })
  env[Symbol.dispose]()
})

const dirWith = (file: unknown): string => {
  const dir = mkdtempSync(join(scratch, 'file-'))
  writePresets(dir, file)
  return dir
}

describe('model presets', { concurrency: true }, () => {
  test('a file that is not exactly a preset file is refused, and an unknown name lists the others', () => {
    const many = Array.from({ length: 51 }, (_, i) => `p${i}`)
    const refused: readonly (readonly [unknown, RegExp])[] = [
      ['{', /not JSON/],
      [{ ...fileOf({}), schema: 'kovo.model-presets/v2' }, /schema/],
      [{ ...fileOf({}), default: 'a' }, /default/],
      [fileOf({ 'Upper Case': { profiles: ['a'] } }), /Upper Case/],
      [fileOf({ [`a${'b'.repeat(64)}`]: { profiles: ['a'] } }), /invalid/],
      [fileOf({ a: { profiles: [] } }), /profiles/],
      [fileOf({ a: { profiles: [' '] } }), /blank/],
      [fileOf({ a: { profiles: many } }), /profiles/],
      [fileOf({ a: { profiles: ['a'], providerRouting: { only: ['x'] } } }), /providerRouting/],
    ]
    for (const [file, message] of refused)
      assert.throws(() => readModelPresets(dirWith(file)), message, JSON.stringify(file))

    const dir = dirWith(PRESETS)
    assert.throws(
      () => readModelPreset(dir, 'nope'),
      /unknown model preset "nope" \(available: other, locked\)/,
    )
    assert.throws(() => readModelPreset(dir, 'constructor'), /unknown model preset/)
    assert.throws(
      () => readModelPresets(mkdtempSync(join(scratch, 'none-'))),
      /model-presets\.json does not exist/,
    )
    const linked = mkdtempSync(join(scratch, 'link-'))
    symlinkSync(join(dir, 'model-presets.json'), join(linked, 'model-presets.json'))
    assert.throws(() => readModelPresets(linked), /must not be a symbolic link/)
    const folder = mkdtempSync(join(scratch, 'folder-'))
    mkdirSync(join(folder, 'model-presets.json'))
    assert.throws(() => readModelPresets(folder), /not a regular file/)
  })

  test('an entry is an id, else an exact name, else a unique name in any case; the order sets the priority', () => {
    const rows = [
      { id: 'id-1', name: 'Alpha' },
      { id: 'id-2', name: 'ALPHA ' },
      { id: 'id-3', name: 'id-1' },
      { id: 'id-4', name: 'Beta' },
      { id: 'id-5', name: 'Twin' },
      { id: 'id-6', name: 'Twin' },
    ]
    const resolve = (...profiles: string[]) =>
      resolvePresetRows({ name: 'p', description: null, profiles }, rows).map(r => [
        r.id,
        r.priority,
      ])
    assert.deepEqual(resolve(' beta ', 'id-1', 'ALPHA '), [
      ['id-4', 500],
      ['id-1', 490],
      ['id-2', 480],
    ])
    assert.throws(() => resolve('gamma'), /no stored profile "gamma"/)
    assert.throws(() => resolve('alpha'), /"alpha" is ambiguous; use one of the ids id-1, id-2/)
    assert.throws(() => resolve('Twin'), /ambiguous/)
    assert.throws(() => resolve('Beta', 'id-4'), /names profile "Beta" twice/)
    const full = Array.from({ length: 50 }, (_, i) => ({ id: `i${i}`, name: `n${i}` }))
    const preset = { name: 'p', description: null, profiles: full.map(r => r.id) }
    assert.equal(resolvePresetRows(preset, full).at(-1)?.priority, 10)
  })

  test('an isolated cell gets the preset, switched-off profiles included, and the source is not changed', async () => {
    const { dataDir } = await presetOperator(scratch)
    const source = new Store(dataDir, { autoRecover: false })
    const [other] = source.modelProfileRows.list().filter(r => r.name === 'Other')
    assert.ok(other)
    const health = { healthState: 'open', cooldownUntil: Date.now() + 3_600_000 } as const
    source.modelProfileRows.setHealth(other.id, health)
    source.close()
    const before = rowsOf(dataDir)

    const cell = join(mkdtempSync(join(scratch, 'cell-')), 'data')
    const made = prepareIsolatedDataDir({
      ...{ sourceDataDir: dataDir, targetDir: cell, modelPreset: 'other' },
    })
    assert.deepEqual([made.presetName, made.profileNames], ['other', ['Other', 'Locked']])
    const usable = { enabled: 1, health_state: 'closed', cooldown_until: null }
    assert.deepEqual(rowsOf(cell), [
      { name: 'Other', priority: 500, ...usable },
      { name: 'Locked', priority: 490, ...usable },
    ])
    assert.deepEqual(rowsOf(dataDir), before)

    const plain = prepareIsolatedDataDir({ sourceDataDir: dataDir, targetDir: `${cell}-plain` })
    assert.deepEqual([plain.presetName, plain.profileNames], [undefined, ['Locked']])
    assert.deepEqual(rowsOf(`${cell}-plain`), [{ name: 'Locked', priority: 100, ...usable }])
  })

  test('both stores refuse a preset with one unusable key or an unknown name', async () => {
    const breaks: readonly (readonly [string, (key: string) => void])[] = [
      ['missing', key => rmSync(key)],
      ['readable by others', key => chmodSync(key, 0o644)],
      ['not mode 600', key => chmodSync(key, 0o400)],
      ['empty', key => writeFileSync(key, '')],
      [
        'a symlink',
        key => {
          renameSync(key, `${key}.real`)
          symlinkSync(`${key}.real`, key)
        },
      ],
    ]
    const refuses = async (dataDir: string, modelPreset: string, why: RegExp, what: string) => {
      const targetDir = join(mkdtempSync(join(scratch, 'cell-')), 'data')
      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: dataDir, targetDir, modelPreset }),
        { name: 'PreflightError', message: why },
        what,
      )
      const custody = mkdtempSync(join(scratch, 'custody-'))
      await assert.rejects(presetProfiles(dataDir, custody, modelPreset), why, what)
    }
    const { dataDir, keyOf } = await presetOperator(scratch)
    const key = keyOf('Other')
    for (const [what, breakKey] of breaks) {
      breakKey(key)
      await refuses(dataDir, 'other', /the key of "Other" is unusable/, what)
      rmSync(key, { force: true })
      writeFileSync(key, `${KEY}-1`, { mode: 0o600 })
    }
    await refuses(dataDir, 'nope', /available: other, locked/, 'unknown')
    await presetProfiles(dataDir, mkdtempSync(join(scratch, 'custody-')), 'other')
  })

  test('presetProfiles loads every profile with its key, in the order of the preset', async () => {
    const { dataDir } = await presetOperator(scratch)
    const loaded = await presetProfiles(dataDir, mkdtempSync(join(scratch, 'custody-')), 'other')
    assert.deepEqual(
      loaded.map(({ name, model, key, priority }) => [name, model, key, priority]),
      [
        ['Other', OTHER, `${KEY}-1`, 500],
        ['Locked', LOCKED, `${KEY}-0`, 490],
      ],
    )
  })

  test('a merge gate refuses a preset before its data dir is read', async () => {
    const where = { dataDir: '/nonexistent', presetName: 'x', budgetUsd: 1, routing: null }
    const opening = openLiveEvalProvider({
      mode: { kind: 'preset', ...where },
      ...{ trigger: { kind: 'always' }, env: { KOVO_MERGE_GATE: '1' }, print: () => undefined },
    })
    await assert.rejects(opening, /live_provider_refused/)
  })

  test('a preset canary sends OpenCode its session header', async t => {
    for (const method of ['log', 'error'] as const) t.mock.method(console, method, () => undefined)
    const { dataDir } = await presetOperator(scratch, 'https://opencode.ai/inference/go/openai/v1')
    const { main, productionInvoke } = (await import(
      '../scripts/preflight-provider-canary.mjs' as string
    )) as {
      main: (argv: readonly string[], deps: object) => Promise<number>
      productionInvoke: (o: object) => unknown
    }
    const sessions: (string | null)[] = []
    const fetchSeam: typeof fetch = async (_url, init) => {
      sessions.push(new Headers(init?.headers).get('x-opencode-session'))
      return new Response('{}', { status: 402 })
    }
    const invoke = productionInvoke({ testSeams: { fetch: fetchSeam }, transportRetryBaseMs: 0 })
    const args = ['--data-dir', dataDir, '--model-preset', 'locked', '--json']
    assert.equal(await main(args, { invoke }), 1)
    assert.ok(sessions.length > 0)
    for (const session of sessions) assert.match(session ?? '', /^kovo:/)
  })

  test('pool sync mirrors the file, repairs drift, refuses a symlink, and leaves a node alone without one', async t => {
    const { dataDir } = await presetOperator(scratch)
    const remoteDir = join(mkdtempSync(join(scratch, 'node-')), 'data')
    const remoteFile = join(remoteDir, 'model-presets.json')
    const local = () => readLocalProfiles(dataDir, { home: scratch })
    const remote = async (mode: 'check' | 'apply', payload: string) => {
      const argv = ['--input-type=module', '-e', REMOTE_CREDS_PROGRAM, remoteDir, mode]
      const at = { cwd: ROOT, input: payload, signal: t.signal }
      const child = await spawnAsync(t, process.execPath, argv, at)
      assert.equal(child.status, 0, child.stderr)
      return classifyCreds(parseCredsResult(child.stdout), { changed: mode === 'apply' })
    }
    const check = () => remote('check', buildCredsPayload(local()))
    const withKeys = buildCredsPayload(local(), new Set(local().profiles.map(p => p.row.id)))
    const sentFile = readFileSync(join(dataDir, 'model-presets.json'), 'utf8')
    const isMirrored = () => {
      assert.equal(readFileSync(remoteFile, 'utf8'), sentFile)
      assert.equal(statSync(remoteFile).mode & 0o777, 0o600)
    }

    const applied = await remote('apply', withKeys)
    assert.deepEqual([applied.state, applied.presets, applied.error], ['synced', 'ok', null])
    isMirrored()

    writeFileSync(remoteFile, '{}')
    const drift = await check()
    assert.deepEqual([drift.state, drift.presets], ['drift', 'mismatch'])
    assert.equal((await remote('apply', buildCredsPayload(local()))).state, 'synced')
    isMirrored()

    const real = join(scratch, 'elsewhere.json')
    writeFileSync(real, 'mine')
    rmSync(remoteFile)
    symlinkSync(real, remoteFile)
    const unsafe = await remote('apply', buildCredsPayload(local()))
    assert.deepEqual([unsafe.state, unsafe.error], ['error', 'model_presets_unsafe'])
    assert.equal(readFileSync(real, 'utf8'), 'mine')

    const forged = JSON.parse(withKeys) as { modelPresets: { b64: string } }
    forged.modelPresets.b64 = Buffer.from('{}').toString('base64')
    assert.equal((await remote('apply', JSON.stringify(forged))).error, 'model_presets_corrupt')

    rmSync(join(dataDir, 'model-presets.json'))
    assert.equal(local().modelPresets, null)
    const skipped = await check()
    assert.deepEqual([skipped.state, skipped.presets], ['ok', 'skip'])
  })
})
