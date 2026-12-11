import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { publicSuffixRules } from '../src/server/public-suffix-list.ts'
import {
  icannRegistrableDomain,
  isMultiTenantPublicSuffix,
  publicSuffixSection,
  registrableDomain,
} from '../src/server/public-suffix.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const PRIVATE_MARKER = '===BEGIN PRIVATE DOMAINS==='

const FIXTURE_PSL = `// header comment
// ===BEGIN ICANN DOMAINS===
uk
co.uk
*.kawasaki.jp
!city.kawasaki.jp
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
github.io
*.compute.example-cloud.com
// ===END PRIVATE DOMAINS===
`

async function runVendorAgainstLoopback(
  t: TestContext,
  pslBody: string,
  out: string,
): Promise<{ code: number | null; stderr: string }> {
  const listener = await listenDisposable(
    t,
    (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(pslBody)
    },
    { host: '127.0.0.1' },
  )
  const source = `${listener.origin}/public_suffix_list.dat`
  const { child } = spawnDisposable(
    t,
    process.execPath,
    ['scripts/vendor-public-suffix.ts', '--source', source, '--out', out],
    {
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let stderr = ''
  child.stderr?.on('data', chunk => (stderr += String(chunk)))
  const code = await new Promise<number | null>(resolve => child.on('close', resolve))
  return { code, stderr }
}

function vendoredRuleLines(text: string): string[] {
  const body = text.split('export const publicSuffixRules = `')[1] ?? ''
  return body
    .split('\n')
    .map(line => line.trim())
    .filter(line => line && line !== '`')
}

test('vendor-public-suffix preserves the upstream PRIVATE DOMAINS marker between sorted sections', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'psl-vendor-'))
  try {
    const out = join(dir, 'list.ts')
    const result = await runVendorAgainstLoopback(t, FIXTURE_PSL, out)
    assert.equal(result.code, 0, result.stderr)
    assert.deepEqual(vendoredRuleLines(readFileSync(out, 'utf8')), [
      '!city.kawasaki.jp',
      '*.kawasaki.jp',
      'co.uk',
      PRIVATE_MARKER,
      '*.compute.example-cloud.com',
      'github.io',
    ])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('vendor-public-suffix fails closed when the source lacks PSL section markers', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'psl-vendor-'))
  try {
    const out = join(dir, 'list.ts')
    const result = await runVendorAgainstLoopback(t, 'co.uk\ngithub.io\n', out)
    assert.notEqual(result.code, 0)
    assert.match(result.stderr, /BEGIN ICANN DOMAINS/)
    assert.equal(existsSync(out), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('vendored list carries exactly one PRIVATE DOMAINS marker', () => {
  const lines = vendoredRuleLines(`export const publicSuffixRules = \`${publicSuffixRules}`)
  assert.equal(lines.filter(line => line === PRIVATE_MARKER).length, 1)
})

test('publicSuffixSection follows the upstream PSL section, not label shape', () => {
  // ICANN section rules (geographic wildcard + exception) stay ICANN.
  assert.equal(publicSuffixSection('a.b.kawasaki.jp'), 'icann')
  assert.equal(publicSuffixSection('www.city.kawasaki.jp'), 'icann')
  assert.equal(publicSuffixSection('shop.acme.co.uk'), 'icann')
  // PRIVATE section rules under ccTLD / gov-shaped parents are PRIVATE.
  assert.equal(publicSuffixSection('tenant.api.gov.uk'), 'private')
  assert.equal(publicSuffixSection('tenant.0am.jp'), 'private')
  assert.equal(isMultiTenantPublicSuffix('my-site.github.io'), true)
  assert.equal(isMultiTenantPublicSuffix('acme.example.com'), false)
  assert.equal(publicSuffixSection('127.0.0.1'), null)
})

test('registrable vs ICANN-only registrable domain split on PRIVATE rules', () => {
  assert.equal(registrableDomain('app.tenant.github.io'), 'tenant.github.io')
  assert.equal(icannRegistrableDomain('app.tenant.github.io'), 'github.io')
  assert.equal(registrableDomain('api.acme.co.uk'), 'acme.co.uk')
  assert.equal(icannRegistrableDomain('api.acme.co.uk'), 'acme.co.uk')
})
