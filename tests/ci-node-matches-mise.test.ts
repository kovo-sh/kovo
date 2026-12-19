// CI runs exactly the repo's pinned Node (mise.toml), the runtime every merge-gate worker runs. A drift (CI on Node 24
// while workers ran 26.14.0) made ci-auto-heal discard a passing worker re-run as `worker_environment_differs_from_ci`
// and lock main red on GitHub-runner-only timing failures (lock rl-695bb00238814dbda65a0317, NO-FALSE-RED: a).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

const misePin = (): string => {
  const m = /^\s*node\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$/m.exec(readFileSync('mise.toml', 'utf8'))
  assert.ok(m, 'mise.toml pins node = "<major>.<minor>.<patch>"')
  return m[1]!
}

test('every verify.yml setup-node step pins exactly the mise.toml node version', () => {
  const yml = readFileSync('.github/workflows/verify.yml', 'utf8')
  const pins = [...yml.matchAll(/^\s*node-version:\s*'?([^'\s]+)'?\s*$/gm)].map(m => m[1]!)
  assert.ok(pins.length >= 1, 'verify.yml has setup-node steps')
  assert.deepEqual(
    pins.filter(p => p !== misePin()),
    [],
    `verify.yml node-version must equal mise.toml node ${misePin()}`,
  )
})

test('verify.yml cache keys name the pinned node major', () => {
  const yml = readFileSync('.github/workflows/verify.yml', 'utf8')
  const major = misePin().split('.')[0]
  const keyed = [...yml.matchAll(/-node([0-9]+)-/g)].map(m => m[1]!)
  assert.deepEqual(
    keyed.filter(k => k !== major),
    [],
    'cache keys must not restore another Node major',
  )
})
