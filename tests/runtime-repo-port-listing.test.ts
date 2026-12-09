import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createRuntimeRepoPort } from '../src/server/app/kovo-scan-runtime-ports.ts'

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-repo-port-'))
  const put = (rel: string, body: string | Buffer) => {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  put('src/app.ts', 'export const a = 1\n')
  put('config/routes.xml', '<routes><route path="/a"/></routes>\n')
  put('web/Page.svelte', '<script>let x = 1</script>\n')
  put('web/View.vue', '<template><div/></template>\n')
  put('lib/router.ex', 'defmodule R do\nend\n')
  put('Cargo.toml', '[package]\nname = "x"\n')
  put('.env', 'SECRET=1\n')
  put('.env.production', 'SECRET=2\n')
  put('.env.example', 'SECRET=\n')
  put('certs/server.pem', '-----BEGIN PRIVATE KEY-----\n')
  put('.ssh/config', 'Host x\n')
  put('assets/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x00, 0x01]))
  put('node_modules/dep/index.js', 'module.exports = 1\n')
  return root
}

test('repo.listFiles returns every text file by NUL-byte sniff and excludes secrets and binaries', async () => {
  const root = fixtureRepo()
  try {
    const counters = new Map<string, number>()
    const bump = (name: string, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta)
    const port = createRuntimeRepoPort(root, bump, () => {})
    assert.ok(port)
    const files = await port.listFiles()
    assert.deepEqual(files, [
      '.env.example',
      'Cargo.toml',
      'config/routes.xml',
      'lib/router.ex',
      'src/app.ts',
      'web/Page.svelte',
      'web/View.vue',
    ])
    assert.equal(counters.get('repo.list_binary_skipped'), 1)
    assert.ok((counters.get('repo.list_sensitive_skipped') ?? 0) >= 4)
    assert.deepEqual(await port.listFiles('config'), ['config/routes.xml'])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('repo.readSlice reads listed text files and refuses secret-bearing paths', async () => {
  const root = fixtureRepo()
  try {
    const counters = new Map<string, number>()
    const bump = (name: string, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta)
    const port = createRuntimeRepoPort(root, bump, () => {})
    assert.ok(port)
    assert.equal(
      await port.readSlice('config/routes.xml', 1, 1),
      '<routes><route path="/a"/></routes>',
    )
    await assert.rejects(port.readSlice('.env', 1, 1), { code: 'SENSITIVE_PATH' })
    await assert.rejects(port.readSlice('certs/server.pem', 1, 1), { code: 'SENSITIVE_PATH' })
    assert.equal(counters.get('repo.sensitive_refused'), 2)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
