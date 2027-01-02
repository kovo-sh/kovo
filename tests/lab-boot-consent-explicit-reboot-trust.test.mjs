/**
 * `kovo setup` lab boot consent after setup's first boot: a later successful explicit `kovo lab boot` is the lab's
 * new last successful boot, so setup may re-boot exactly those files on its own (after `kovo lab down`); a failed
 * explicit boot leaves the earlier trust standing, and a file edited after the explicit boot still waits. Temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const consent = await import(pathToFileURL(join(PKG_SRC, 'lab-boot-consent.mjs')).href)
const setupState = await import(pathToFileURL(join(PKG_SRC, 'setup-state.mjs')).href)

const T0 = Date.parse('2026-12-01T00:00:00.000Z')
const MIN = 60_000

/** A home whose setup booted `repo` at T0 + 1 min, and a repo whose compose file the user edited at T0 + 5 min. */
function bootedSetup(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-boot-trust-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const compose = join(repo, '.kovo', 'lab.compose.yml')
  writeFileSync(compose, 'services:\n  app:\n    image: app-a\n')
  const done = { kind: 'done', details: {} }
  for (const step of ['preflight', 'runtime', 'start', 'model_key'])
    setupState.advance(home, step, done, T0)
  setupState.advance(
    home,
    'app',
    { kind: 'done', app: { kind: 'repo', path: repo }, details: {} },
    T0,
  )
  setupState.advance(home, 'lab_boot', { kind: 'done', details: { projectId: 'proj-1' } }, T0 + MIN)
  const edited = new Date(T0 + 5 * MIN)
  utimesSync(compose, edited, edited)
  return { home, repo, compose }
}

const load = home => setupState.loadSetupState(home, T0)

test('files edited after setup booted the lab wait for an explicit boot', t => {
  const { home, repo } = bootedSetup(t)
  assert.equal(consent.labBootConsent(load(home), repo).kind, 'ask')
})

test('a successful explicit `kovo lab boot` makes setup trust exactly those files', t => {
  const { home, repo } = bootedSetup(t)
  consent.recordLabBoot(
    home,
    { kind: 'done', details: { projectId: 'proj-1' } },
    () => T0 + 10 * MIN,
  )
  const state = load(home)
  assert.equal(state.steps.lab_boot.at, new Date(T0 + 10 * MIN).toISOString())
  assert.equal(setupState.labProjectId(state, repo), 'proj-1')
  assert.deepEqual(consent.labBootConsent(state, repo), { kind: 'boot' })
})

test('a failed explicit boot keeps the earlier success and the files still wait', t => {
  const { home, repo } = bootedSetup(t)
  const failed = { kind: 'failed', reason: 'app exited', remediation: [] }
  consent.recordLabBoot(home, failed, () => T0 + 10 * MIN)
  const state = load(home)
  assert.equal(state.steps.lab_boot.status, 'done')
  assert.equal(state.steps.lab_boot.at, new Date(T0 + MIN).toISOString())
  assert.equal(consent.labBootConsent(state, repo).kind, 'ask')
})

test('a file edited after the explicit boot still waits', t => {
  const { home, repo, compose } = bootedSetup(t)
  consent.recordLabBoot(
    home,
    { kind: 'done', details: { projectId: 'proj-1' } },
    () => T0 + 10 * MIN,
  )
  const later = new Date(T0 + 15 * MIN)
  utimesSync(compose, later, later)
  assert.equal(consent.labBootConsent(load(home), repo).kind, 'ask')
})

test('while setup waits on the lab boot step, any explicit boot outcome settles it', t => {
  const { home, repo } = bootedSetup(t)
  const before = load(home)
  const steps = { ...before.steps, lab_boot: { status: 'pending' }, ready: { status: 'pending' } }
  setupState.saveSetupState(home, { ...before, steps })
  consent.recordLabBoot(
    home,
    { kind: 'failed', reason: 'app exited', remediation: [] },
    () => T0 + 10 * MIN,
  )
  assert.equal(load(home).steps.lab_boot.status, 'failed')
  assert.equal(consent.labBootConsent(load(home), repo).kind, 'ask')
})
