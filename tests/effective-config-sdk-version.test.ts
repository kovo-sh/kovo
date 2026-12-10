// `run.effective_config` records the worker verification SDK version from the orchestration layer; the realistic
// bench defaults its declared `sdkVersion` to the same constant. Both must match the worker SDK's own version and
// neither may reach into the legacy `verify/rpc/` layer.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { VERIFY_RPC_SDK_VERSION } from '../src/server/orchestration/execution-lanes.ts'
import { KOVO_VERIFY_SDK_VERSION } from '../worker/kovo_verify/kovo_verify.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

test('effective-config sdkVersion matches the worker verification SDK version', () => {
  assert.equal(VERIFY_RPC_SDK_VERSION, KOVO_VERIFY_SDK_VERSION)
})

test('effective-config recorders import no legacy verify/rpc or verify/script module', () => {
  for (const rel of [
    'src/server/orchestration/execution-lanes.ts',
    'src/server/orchestration/browser-lifecycle.ts',
    'src/server/execution.ts',
    'src/server/verify/replay/replay-verifier.ts',
    'scripts/benchmark-realistic-artifacts.ts',
  ]) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.doesNotMatch(src, /from '[^']*verify\/(?:rpc|script)\/[^']*'/, rel)
    assert.doesNotMatch(src, /from '\.\.\/(?:rpc|script)\/[^']*'/, rel)
  }
})

test('benchmark artifacts module resolves observed effective config with the worker SDK version in a real process', () => {
  const script = [
    "const m = await import('./scripts/benchmark-realistic-artifacts.ts')",
    'const r = m.resolveObservedEffectiveConfigForRunner({',
    "  observed: { deterministicOnly: true, environment: 'local-lab' },",
    "  deterministicOnly: true, verifierBackend: 'local', mode: 'no-llm', env: {},",
    '})',
    'process.stdout.write(JSON.stringify({ observed: r.observed, sdkVersion: r.effectiveConfig?.sdkVersion ?? null }))',
  ].join('\n')
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(child.status, 0, child.stderr)
  assert.deepEqual(JSON.parse(child.stdout), {
    observed: true,
    sdkVersion: KOVO_VERIFY_SDK_VERSION,
  })
})
