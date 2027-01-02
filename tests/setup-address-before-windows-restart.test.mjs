// An address that an older Kovo took, while setup waits for the restart of Windows.
// Hermetic: the real commands over temp homes with the fake Windows of the setup harness.
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import test from 'node:test'
import { parkedWindows } from './helpers/cli-setup-harness.ts'

const URL_APP = 'http://localhost:3000'
const WHY = /this setup had the address of a running app/

/** Setup waits for the restart; `old` is what an older Kovo had noted about the app by then. */
async function waiting(t, old) {
  const h = parkedWindows(t)
  const parked = await h.cli(['setup', '--json', '--skip-model-key', '--app-folder', h.repo])
  assert.equal(parked.data.next.kind, 'restart', parked.stdout)
  const { namedApp: _, ...state } = JSON.parse(readFileSync(h.stateFile, 'utf8'))
  writeFileSync(h.stateFile, JSON.stringify({ ...state, ...old(h) }), { mode: 0o600 })
  return h
}
const named = h => ({ kind: 'running_url', url: URL_APP, cwd: h.repo })

test('the folder the user changed to stays chosen, although the address named before it is still noted', async t => {
  // `setup --app-url …`, then `setup --app-folder <repo>` before the restart: the change of app left `namedApp` as it was.
  const h = await waiting(t, h => ({ app: { kind: 'repo', path: h.repo }, namedApp: named(h) }))
  const told = await h.cli(['status', '--json', '--full'])
  assert.deepEqual(told.data.app, { kind: 'repo', path: h.repo }, told.stdout)
  h.state.rebooted = true
  const after = await h.cli(['setup', '--json', '--full'])
  assert.equal(after.data.complete, true, after.data.message)
})

test('setup that asks for the app again before the restart says why', async t => {
  const h = await waiting(t, h => ({ app: { kind: 'url', url: URL_APP }, namedApp: named(h) }))
  const told = await h.cli(['setup', '--json'])
  assert.match(told.data.message, /Which app should Kovo test\?/)
  assert.match(told.data.message, WHY)
})

test('once the user has chosen a folder before the restart, setup does not speak of the address after it', async t => {
  const h = await waiting(t, h => ({ app: { kind: 'url', url: URL_APP }, namedApp: named(h) }))
  await h.cli(['setup', '--json', '--app-folder', h.repo])
  h.state.rebooted = true
  const after = await h.cli(['setup'])
  assert.equal(after.code, 0, after.stderr)
  assert.doesNotMatch(after.stderr, WHY)
})
