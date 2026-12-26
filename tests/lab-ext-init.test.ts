/**
 * The lab's fakes container (`packages/cli/src/lab-ext.mjs`) runs under the engine's own init, whichever way it starts: a
 * bare Node as PID 1 ignores the stop signal it has no handler for, so a teardown would sit in `Stopping`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { labExtRunArgs, labExtService } from '../packages/cli/src/lab-ext.mjs'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const RUN = labExtRunArgs({
  image: 'node:24-bookworm-slim',
  name: 'kovo-lab-ext-abc',
  network: 'kovo-lab-net-abc',
  dir: '/srv/ext',
  hostArgs: bind => ['--user', '1000:1000', '--mount', bind],
  labels: { 'dev.kovo.lab': '1' },
})

test('the compose service of a booted lab has an init', () => {
  const service = labExtService({ image: 'i', volume: 'v', subpath: 's', signIn: null })
  assert.equal(service.init, true)
})

test('`docker run` passes --init to the engine, never to the program in the container', () => {
  assert.ok(RUN.includes('--init'))
  assert.ok(RUN.indexOf('--init') < RUN.indexOf('--'))
})

test('the sandbox rule admits the engine init alone, not one the caller names', () => {
  assert.equal(assertSandboxRuleArgv(RUN, 'relay'), 'run')
  const named = RUN.toSpliced(RUN.indexOf('--init'), 1, '--init-path', '/srv/init')
  assert.throws(() => assertSandboxRuleArgv(named, 'relay'), /flag_not_allowlisted/)
})
