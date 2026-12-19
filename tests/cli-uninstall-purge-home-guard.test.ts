/**
 * `kovo uninstall --purge` refuses any KOVO_HOME that is, contains or resolves to the user's home directory or a
 * filesystem root, before anything is deleted. Every case runs against a scratch HOME; the refusal path is pure
 * (`purgeTarget`), and `uninstallLocal` only ever receives scratch paths plus a ctx that throws on any use past the
 * guard, so a broken guard fails the test instead of deleting anything.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, parse, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const mod: any = await import(
  pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'uninstall.mjs')).href
)
const { purgeTarget, uninstall, uninstallLocal, defaultRemoveTree } = mod

function scratchHome(t: { after: (fn: () => void) => void }): string {
  const parent = mkdtempSync(join(tmpdir(), 'kovo-purge-guard-'))
  t.after(() => rmSync(parent, { recursive: true, force: true }))
  const home = join(parent, 'home')
  mkdirSync(join(home, '.kovo', 'bin'), { recursive: true })
  writeFileSync(join(home, '.kovo', 'docker-compose.yml'), 'services: {}\n')
  writeFileSync(join(home, 'keep.txt'), 'user file\n')
  symlinkSync(home, join(parent, 'home-link'))
  return home
}

const refusals = (home: string): Array<[string, string]> => [
  ['home with a trailing slash', `${home}/`],
  ['home with a doubled slash', `${home}//`],
  ['home through a .. segment', join(home, '.kovo', '..')],
  ['home through a relative segment', `${home}/./`],
  ['a symlink to home', join(dirname(home), 'home-link')],
  ['a symlink to home with a trailing slash', `${join(dirname(home), 'home-link')}/`],
  ['an ancestor of home', dirname(home)],
  ['the filesystem root', parse(home).root],
  ['the filesystem root as //', '//'],
]

test('purgeTarget refuses home, its ancestors, links to it and the filesystem root', t => {
  const home = scratchHome(t)
  for (const [label, target] of refusals(home)) {
    const verdict = purgeTarget(target, home, process.platform)
    assert.equal(verdict.kind, 'refused', `${label}: ${JSON.stringify(verdict)}`)
  }
  assert.ok(existsSync(join(home, 'keep.txt')), 'nothing was deleted')
})

test('purgeTarget refuses a dangling KOVO_HOME symlink (fail closed)', t => {
  const home = scratchHome(t)
  const link = join(home, 'dangling')
  symlinkSync(join(home, 'missing'), link)
  assert.equal(purgeTarget(link, home, process.platform).kind, 'refused')
})

test('purgeTarget accepts a dedicated Kovo home, existing or not', t => {
  const home = scratchHome(t)
  assert.equal(purgeTarget(join(home, '.kovo'), home, process.platform).kind, 'dedicated')
  assert.equal(purgeTarget(join(home, '.kovo-not-yet'), home, process.platform).kind, 'dedicated')
})

/** A ctx that fails the test on any use beyond the guard (homedir / platform), so nothing can run past a refusal. */
function guardOnlyCtx(home: string) {
  return new Proxy(
    { homedir: home, platform: process.platform },
    {
      get(target, key) {
        if (key === 'homedir' || key === 'platform') return target[key]
        throw new Error(`uninstallLocal used ctx.${String(key)} past the purge guard`)
      },
    },
  )
}

test('uninstallLocal --purge throws exit 8 for a trailing-slash or symlinked home before touching anything', async t => {
  const home = scratchHome(t)
  for (const target of [`${home}/`, `${home}//`, join(dirname(home), 'home-link'), dirname(home)]) {
    await assert.rejects(uninstallLocal(guardOnlyCtx(home), target, true), (error: any) => {
      assert.equal(error.exitCode, 8, String(error?.message))
      assert.match(error.message, /dedicated Kovo directory/)
      return true
    })
  }
  assert.ok(existsSync(join(home, 'keep.txt')))
  assert.ok(existsSync(join(home, '.kovo', 'docker-compose.yml')))
})

test('a dedicated scratch $HOME/.kovo passes the guard and purges cleanly', async t => {
  const home = scratchHome(t)
  const kovoHome = join(home, '.kovo')
  assert.equal(purgeTarget(kovoHome, home, process.platform).kind, 'dedicated')
  const done = async () => ({ kind: 'done', detail: 'ok' })
  const result = await uninstall(
    {
      kovoHome,
      userHome: home,
      platform: 'linux',
      stopBackground: done,
      stopStack: done,
      stopLabs: done,
      removeImages: done,
      runtimeCleanup: [],
      removeWindowsUserPath: done,
      removeTree: defaultRemoveTree,
    },
    { purge: true },
  )
  assert.equal(result.kind, 'uninstalled')
  assert.ok(!existsSync(kovoHome), 'the Kovo home is gone')
  assert.ok(existsSync(join(home, 'keep.txt')), 'the user home is untouched')
})
