/**
 * Rung-1 guard: every `scripts/configure-model-pool.ts` preset declares a real, finite context window, and a
 * re-provision run (real process) upgrades a stale conservative-floor row in place. An omitted window falls back to
 * the 32K unknown-model floor, which checkpoint-resets a 1M-context model every few turns.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { POOL_TIER_PRESETS, VERCEL_GATEWAY_PRESETS } from '../scripts/configure-model-pool.ts'
import { listModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const POOL_SCRIPT = join(REPO_ROOT, 'scripts', 'configure-model-pool.ts')
const MIN_PRESET_CONTEXT_WINDOW = 65_536
const ONE_MIB_TOKENS = 1_048_576
const STALE_FLOOR_WINDOW = 32_768

const ALL_PRESETS = [...POOL_TIER_PRESETS, ...VERCEL_GATEWAY_PRESETS]
const tmpDirs: string[] = []

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tmpDirs.push(dir)
  return dir
}

after(() => {
  for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true })
})

function runPoolScript(
  args: readonly string[],
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise(done => {
    execFile(
      process.execPath,
      [POOL_SCRIPT, ...args],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, HOME: tempDir('kovo-pool-cw-home-') },
        encoding: 'utf8',
      },
      (err, stdout, stderr) => {
        done({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr })
      },
    )
  })
}

describe('configure-model-pool context windows', () => {
  it('every preset declares a finite contextWindow >= 64K', () => {
    assert.ok(ALL_PRESETS.length >= 4)
    for (const preset of ALL_PRESETS) {
      const window: unknown = preset.contextWindow
      assert.equal(typeof window, 'number', `${preset.idKey} contextWindow must be a number`)
      assert.ok(Number.isFinite(window), `${preset.idKey} contextWindow must be finite`)
      assert.ok(
        (window as number) >= MIN_PRESET_CONTEXT_WINDOW,
        `${preset.idKey} contextWindow ${String(window)} < ${MIN_PRESET_CONTEXT_WINDOW}`,
      )
    }
  })

  it('Vercel AI Gateway presets carry the gateway-attested 1M window and Ergo pricing', () => {
    const byKey = new Map(ALL_PRESETS.map(p => [p.idKey, p]))
    const ergo = byKey.get('vercel-ergo')
    const muse = byKey.get('vercel-muse-ember')
    assert.ok(ergo && muse)
    assert.equal(ergo.contextWindow, ONE_MIB_TOKENS)
    assert.equal(muse.contextWindow, ONE_MIB_TOKENS)
    assert.deepEqual(
      [ergo.inputCostPerMtok, ergo.outputCostPerMtok, ergo.cachedInputCostPerMtok],
      [1, 3, 0.03],
    )
  })

  it('re-provisioning (real process) upgrades a stale 32K gateway row to 1M in place', async () => {
    const dataDir = tempDir('kovo-pool-cw-data-')
    const ergo = VERCEL_GATEWAY_PRESETS.find(p => p.idKey === 'vercel-ergo')!
    const seed = new Store(dataDir, { autoRecover: false })
    try {
      await saveModelProfile(
        {
          name: ergo.name,
          endpoint: ergo.endpoint,
          model: ergo.model,
          protocol: ergo.protocol,
          key: 'vck-stale-seed-key-0123456789',
          priority: ergo.priority,
          contextWindow: STALE_FLOOR_WINDOW,
        },
        seed,
        { skipConnectionCheck: true },
      )
      const stale = listModelProfiles(seed).find(p => p.model === ergo.model)
      assert.equal(stale?.contextWindow, STALE_FLOOR_WINDOW)
    } finally {
      seed.close()
    }

    const keyFile = join(tempDir('kovo-pool-cw-key-'), 'vercel.key')
    writeFileSync(keyFile, 'vck-synthetic-gateway-key-abcdef0123\n', { mode: 0o600 })
    const run = await runPoolScript(['--vercel-key-file', keyFile, '--data-dir', dataDir])
    assert.equal(run.code, 0, run.stderr)
    assert.match(run.stdout, /Upserted: 2 \| Skipped: 2 \| Total profiles: 2/)

    const store = new Store(dataDir, { autoRecover: false })
    try {
      const gateway = listModelProfiles(store).filter(p => p.endpoint === ergo.endpoint)
      assert.equal(gateway.length, 2, 'stale row updated in place, not duplicated')
      for (const profile of gateway) {
        assert.equal(profile.contextWindow, ONE_MIB_TOKENS, `${profile.model} window upgraded`)
      }
    } finally {
      store.close()
    }
  })
})
