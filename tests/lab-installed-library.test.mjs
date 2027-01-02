/**
 * Which version of a library the lockfiles of an app name, and what a boot says of an old Better Auth. Temp folders only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  installedVersions,
  oldBetterAuthWarnings,
} from '../packages/cli/src/lab-installed-library.mjs'

const noGit = async () => assert.fail('a plain folder never runs git')

function repoWith(t, files) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-installed-library-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, name)), { recursive: true })
    writeFileSync(join(repo, name), text)
  }
  return repo
}

/** Each lockfile names a neighbour with a like name too, which is another library. */
const LOCKFILES = {
  'package-lock.json': version =>
    JSON.stringify({
      packages: {
        '': { dependencies: { 'better-auth': '^1.0.0' } },
        'node_modules/better-auth': { version },
        'node_modules/@app-a/better-auth': { version: '0.0.1' },
        'node_modules/better-auth-ui': { version: '0.0.2' },
      },
    }),
  'npm-shrinkwrap.json': version =>
    JSON.stringify({
      lockfileVersion: 1,
      dependencies: { 'better-auth': { version }, 'better-auth-ui': { version: '0.0.2' } },
    }),
  'pnpm-lock.yaml': version =>
    `packages:\n\n  '@app-a/better-auth@0.0.1':\n    resolution: {}\n\n  better-auth-ui@0.0.2:\n    resolution: {}\n\n` +
    `  better-auth@${version}:\n    resolution: {}\n\nsnapshots:\n\n  better-auth@${version}(next@15.0.0):\n    dependencies: {}\n`,
  'yarn.lock': version =>
    `"@app-a/better-auth@^0.0.1":\n  version "0.0.1"\n\nbetter-auth-ui@^0.0.2:\n  version "0.0.2"\n\n` +
    `better-auth@^1.0.0:\n  version "${version}"\n`,
  'bun.lock': version =>
    `{ "packages": {\n  "@app-a/better-auth": ["@app-a/better-auth@0.0.1", ""],\n` +
    `  "better-auth-ui": ["better-auth-ui@0.0.2", ""],\n  "better-auth": ["better-auth@${version}", ""],\n} }\n`,
}

const warned = async (t, files) =>
  (await oldBetterAuthWarnings(repoWith(t, files), noGit)).map(w => w.message)
const says = versions => [
  `This app has Better Auth ${versions}. Security problems in it were repaired in 1.7.16. ` +
    'A finding may come from the library: update it first.',
]

test('every kind of lockfile names the installed version, and only of the library asked for', async t => {
  for (const [file, text] of Object.entries(LOCKFILES)) {
    const found = await installedVersions(
      repoWith(t, { [file]: text('1.7.12') }),
      noGit,
      'better-auth',
    )
    assert.deepEqual(
      [...new Set(found.map(f => `${f.version} in ${f.file}`))],
      [`1.7.12 in ${file}`],
    )
    assert.deepEqual(await warned(t, { [file]: text('1.7.12') }), says('1.7.12'), file)
    for (const version of ['1.7.16', '1.7.31', '1.10.0', '2.0.0'])
      assert.deepEqual(await warned(t, { [file]: text(version) }), [], `${version} in ${file}`)
  }
})

test('with two versions in one repository the old ones are named, each once', async t => {
  const [npm, yarn] = [LOCKFILES['package-lock.json'], LOCKFILES['yarn.lock']]
  const two = (one, other) => ({ 'package-lock.json': npm(one), 'apps/web/yarn.lock': yarn(other) })
  assert.deepEqual(await warned(t, two('1.7.31', '1.7.12')), says('1.7.12'))
  assert.deepEqual(await warned(t, two('1.7.12', '1.7.4')), says('1.7.4 and 1.7.12'))
  assert.deepEqual(await warned(t, two('1.7.12', '1.7.12')), says('1.7.12'))
  assert.deepEqual(await warned(t, two('1.7.16', '1.7.16-beta.1')), says('1.7.16-beta.1'))
})

test('with Neon Auth in the lab the warning comes only when the app makes a Better Auth server of its own', async t => {
  const lab = auth =>
    JSON.stringify({ neon: { database: 'postgres://app:lab@db:5432/app', ...(auth && { auth }) } })
  const app = {
    'pnpm-lock.yaml': LOCKFILES['pnpm-lock.yaml']('1.4.6'),
    '.kovo/lab.json': lab({}),
    'lib/auth.ts': `import { createNeonAuth } from '@neon/auth/next/server'`,
    'lib/client.tsx': `import { createAuthClient } from 'better-auth/react'`,
    'README.md': `import { betterAuth } from 'better-auth'`,
  }
  assert.deepEqual(await warned(t, app), [])
  for (const own of [
    `import { betterAuth } from "better-auth"`,
    `import {\n  APIError,\n  betterAuth as make,\n} from 'better-auth'`,
    `const { betterAuth } = require('better-auth')`,
    `import { betterAuth } from 'better-auth/minimal'`,
  ])
    assert.deepEqual(await warned(t, { ...app, 'server/own.ts': own }), says('1.4.6'), own)
  assert.deepEqual(await warned(t, { ...app, '.kovo/lab.json': lab(null) }), says('1.4.6'))
})

test('without a lockfile that names Better Auth nothing is said', async t => {
  const wants = JSON.stringify({ dependencies: { 'better-auth': '1.7.12' } })
  for (const files of [
    {},
    { 'package.json': wants },
    { 'yarn.lock': '' },
    { 'package-lock.json': '<<<' },
  ])
    assert.deepEqual(await warned(t, files), [], JSON.stringify(files))
})
