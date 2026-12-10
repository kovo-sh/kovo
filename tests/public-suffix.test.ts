import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { publicSuffixRules } from '../src/server/public-suffix-list.ts'
import {
  icannRegistrableDomain,
  isMultiTenantPublicSuffix,
  publicSuffixSection,
  registrableDomain,
} from '../src/server/public-suffix.ts'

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

async function withLoopback(body: string, run: (url: string) => Promise<void>): Promise<void> {
  const server: Server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(body)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  try {
    await run(`http://127.0.0.1:${port}/public_suffix_list.dat`)
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

function runVendor(args: string[]): Promise<{ code: number | null; stderr: string }> {
  return new Promise(resolve => {
    const child = spawn(process.execPath, ['scripts/vendor-public-suffix.ts', ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', chunk => (stderr += String(chunk)))
    child.on('close', code => resolve({ code, stderr }))
  })
}

function vendoredRuleLines(text: string): string[] {
  const body = text.split('export const publicSuffixRules = `')[1] ?? ''
  return body
    .split('\n')
    .map(line => line.trim())
    .filter(line => line && line !== '`')
}

test('vendor-public-suffix preserves the upstream PRIVATE DOMAINS marker between sorted sections', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'psl-vendor-'))
  try {
    const out = join(dir, 'list.ts')
    await withLoopback(FIXTURE_PSL, async url => {
      const result = await runVendor(['--source', url, '--out', out])
      assert.equal(result.code, 0, result.stderr)
    })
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

test('vendor-public-suffix fails closed when the source lacks PSL section markers', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'psl-vendor-'))
  try {
    const out = join(dir, 'list.ts')
    await withLoopback('co.uk\ngithub.io\n', async url => {
      const result = await runVendor(['--source', url, '--out', out])
      assert.notEqual(result.code, 0)
      assert.match(result.stderr, /BEGIN ICANN DOMAINS/)
    })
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
