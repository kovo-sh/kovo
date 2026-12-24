/**
 * `kovo setup` lab boot consent: the `.kovo/.env` secrets Kovo's own lab boot writes (sign-in clients, Supabase keys)
 * before a failed boot never count as the user's unfinished edit, so setup still retries the boot; a lab file the
 * user changed since setup started still waits for `kovo lab boot`. Temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const consent: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot-consent.mjs')).href)
const vendors: any = await import(pathToFileURL(join(PKG_SRC, 'lab-vendors.mjs')).href)
const setupState: any = await import(pathToFileURL(join(PKG_SRC, 'setup-state.mjs')).href)

const STARTED_MS = Date.parse('2026-12-01T00:00:00.000Z')

function repoWithLab(t: test.TestContext): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-boot-consent-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const compose = join(repo, '.kovo', 'lab.compose.yml')
  writeFileSync(compose, 'services:\n  app:\n    image: app-a\n')
  const before = new Date(STARTED_MS - 60_000)
  utimesSync(compose, before, before)
  return repo
}

test('the .kovo/.env a failed lab boot wrote leaves setup free to retry the boot', t => {
  const repo = repoWithLab(t)
  vendors.saveLabSecret(repo, 'LAB_SIGNIN_CLIENT_SECRET', 'lab-only-value')
  const state = setupState.initialSetupState(STARTED_MS)
  assert.deepEqual(consent.labBootConsent(state, repo), { kind: 'boot' })
})

test('a lab compose file changed since setup started still waits for `kovo lab boot`', t => {
  const repo = repoWithLab(t)
  vendors.saveLabSecret(repo, 'LAB_SIGNIN_CLIENT_SECRET', 'lab-only-value')
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  app:\n    image: app-b\n')
  const got = consent.labBootConsent(setupState.initialSetupState(STARTED_MS), repo)
  assert.equal(got.kind, 'ask')
  assert.match(got.reason, /\(\.kovo\/lab\.compose\.yml\)/)
})
