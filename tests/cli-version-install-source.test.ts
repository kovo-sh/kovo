/**
 * `kovo --version` on an installer (branch / tag) install: the package version alone hides which ref is running, so
 * install.sh / install.ps1 metadata beside package.json is shown too. Pure functions, no filesystem.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const version: any = await import(pathToFileURL(join(PKG_DIR, 'src', 'version.mjs')).href)
const SHA = '0123456789abcdef0123456789abcdef01234567'

test('a branch install shows the package version plus the installed ref and short commit', () => {
  const source = version.parseInstallMetadata({
    json: JSON.stringify({ ref: 'agents/onboarding-proto', commit: SHA }),
    ref: 'agents/onboarding-proto\n',
  })
  assert.deepEqual(source, { kind: 'installed', ref: 'agents/onboarding-proto', commit: SHA })
  assert.equal(
    version.versionLabel(source),
    `${version.CLI_VERSION} (installed from agents/onboarding-proto @ ${SHA.slice(0, 12)})`,
  )
})

test('install.ps1 records install.json with the commit from the GitHub zip comment, like install.sh', () => {
  const ps1 = readFileSync(
    join(resolve(import.meta.dirname, '..'), 'install', 'install.ps1'),
    'utf8',
  )
  assert.match(ps1, /\$commit = Get-ZipCommit \$srcZip/)
  assert.match(
    ps1,
    /Join-Path \$cliDir 'install\.json'\) -Value "\{`"ref`":`"\$ref`",`"commit`":`"\$commit`"\}"/,
  )
  assert.match(ps1, /\$comment -cmatch '\^\[0-9a-f\]\{40\}\$'/)
  assert.doesNotMatch(ps1, /'\.install-ref'/, 'one metadata file')
})

test('an older install.ps1 install (plain .install-ref): the ref is still shown, without a commit', () => {
  const source = version.parseInstallMetadata({ json: null, ref: 'main\n' })
  assert.deepEqual(source, { kind: 'installed', ref: 'main', commit: null })
  assert.equal(version.versionLabel(source), `${version.CLI_VERSION} (installed from main)`)
})

test('the exact release tag without a commit prints just the version; no metadata means a package install', () => {
  const release = version.parseInstallMetadata({ json: null, ref: version.DEFAULT_IMAGE_TAG })
  assert.equal(version.versionLabel(release), version.CLI_VERSION)
  assert.deepEqual(version.parseInstallMetadata({ json: null, ref: null }), { kind: 'package' })
  assert.equal(version.versionLabel({ kind: 'package' }), version.CLI_VERSION)
})

test('malformed metadata is never echoed: bad refs and non-hex commits are dropped', () => {
  assert.deepEqual(version.parseInstallMetadata({ json: '{not json', ref: null }), {
    kind: 'package',
  })
  assert.deepEqual(
    version.parseInstallMetadata({ json: JSON.stringify({ ref: 'x;rm -rf ~' }), ref: null }),
    {
      kind: 'package',
    },
  )
  assert.deepEqual(
    version.parseInstallMetadata({
      json: JSON.stringify({ ref: 'main', commit: 'zzz' }),
      ref: null,
    }),
    {
      kind: 'installed',
      ref: 'main',
      commit: null,
    },
  )
})

test('this source checkout has no installer metadata, so `kovo --version` is the package version', () => {
  assert.deepEqual(version.installSource(), { kind: 'package' })
})
