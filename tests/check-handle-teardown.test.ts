/**
 * Rung-1 (<5s) guard for `scripts/check-handle-teardown.ts`: every rule (incl. named-alias, namespace
 * and default import forms), the teardown exemptions, the allowlist/exclusion paths, and the 0-growth
 * ratchet (real-process CLI against a hermetic temp root: newly added leak fails, down-ratchet only).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { scanHandleTeardownSource } from '../scripts/check-handle-teardown.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-handle-teardown.ts')

function rules(source: string, file = 'src/server/x.ts'): string[] {
  return scanHandleTeardownSource(file, source).map(h => h.rule)
}

describe('HT-SERVER', () => {
  test('named, aliased, namespace and default imports from node:http|https|http2|net', () => {
    assert.deepEqual(
      rules("import { createServer } from 'node:http'\nconst s = createServer()\n"),
      ['HT-SERVER'],
    )
    assert.deepEqual(rules("import { createServer as mk } from 'https'\nexport const s = mk()\n"), [
      'HT-SERVER',
    ])
    assert.deepEqual(rules("import * as net from 'node:net'\nnet.createServer().listen(0)\n"), [
      'HT-SERVER',
    ])
    assert.deepEqual(
      rules("import http2 from 'node:http2'\nconst s = http2.createSecureServer({})\n"),
      ['HT-SERVER'],
    )
    assert.deepEqual(rules("import { Server } from 'node:http'\nconst s = new Server()\n"), [
      'HT-SERVER',
    ])
    assert.deepEqual(
      rules("import { WebSocketServer } from 'ws'\nconst w = new WebSocketServer({ port: 0 })\n"),
      ['HT-SERVER'],
    )
  })
  test('closeAllConnections on the bound identifier (incl. this.x) exempts; other modules ignored', () => {
    assert.deepEqual(
      rules(
        "import { createServer } from 'node:http'\nconst s = createServer()\ns.closeAllConnections()\n",
      ),
      [],
    )
    const cls =
      "import http from 'node:http'\nclass A { srv = http.createServer()\n stop() { this.srv.closeAllConnections?.() } }\n"
    assert.deepEqual(rules(cls), [])
    assert.deepEqual(
      rules(
        "import { createServer } from 'node:http'\nconst s = createServer()\nother.closeAllConnections()\n",
      ),
      ['HT-SERVER'],
    )
    assert.deepEqual(rules("import { createServer } from 'vite'\nconst s = createServer()\n"), [])
    assert.deepEqual(rules('const s = createServer()\n'), [])
  })
})

describe('HT-SPAWN', () => {
  test('async spawn/fork/exec/execFile through every import form; *Sync exempt', () => {
    assert.deepEqual(rules("import { spawn } from 'node:child_process'\nspawn('x')\n"), [
      'HT-SPAWN',
    ])
    assert.deepEqual(rules("import { execFile as ef } from 'child_process'\nef('x')\n"), [
      'HT-SPAWN',
    ])
    assert.deepEqual(
      rules("import * as cp from 'node:child_process'\ncp.fork('x'); cp.exec('y')\n"),
      ['HT-SPAWN', 'HT-SPAWN'],
    )
    assert.deepEqual(rules("import cp from 'node:child_process'\ncp.spawn('x')\n"), ['HT-SPAWN'])
    assert.deepEqual(
      rules(
        "import { spawnSync, execFileSync } from 'node:child_process'\nspawnSync('x'); execFileSync('y')\n",
      ),
      [],
    )
    assert.deepEqual(rules("import type { spawn } from 'node:child_process'\nspawn('x')\n"), [])
  })
})

describe('HT-TIMER', () => {
  test('bare, globalThis and node:timers setInterval leak', () => {
    assert.deepEqual(rules('setInterval(() => {}, 10)\n'), ['HT-TIMER'])
    assert.deepEqual(rules('const h = globalThis.setInterval(() => {}, 10)\n'), ['HT-TIMER'])
    assert.deepEqual(rules("import { setInterval as si } from 'node:timers'\nsi(() => {}, 10)\n"), [
      'HT-TIMER',
    ])
  })
  test('chained unref, clearInterval/unref on the binding, defer/t.after, ternary binding exempt', () => {
    assert.deepEqual(rules('setInterval(() => {}, 10).unref()\n'), [])
    assert.deepEqual(rules('const h = setInterval(() => {}, 10)\nclearInterval(h)\n'), [])
    assert.deepEqual(
      rules('class A { t = setInterval(() => {}, 1)\n stop() { clearInterval(this.t) } }\n'),
      [],
    )
    assert.deepEqual(rules('let h\nh = setInterval(() => {}, 10)\nh.unref()\n'), [])
    assert.deepEqual(rules('defer(setInterval(() => {}, 10))\n'), [])
    assert.deepEqual(rules('t.after(setInterval(() => {}, 10))\n'), [])
    assert.deepEqual(
      rules('const h = on ? setInterval(() => {}, 10) : undefined\nclearInterval(h)\n'),
      [],
    )
    assert.deepEqual(rules('const h = setInterval(() => {}, 10)\nclearInterval(other)\n'), [
      'HT-TIMER',
    ])
  })
})

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

function cli(root: string, ...args: string[]): { status: number | null; out: string } {
  const r = spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], { encoding: 'utf8' })
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

const LEAK = "import { spawn } from 'node:child_process'\nexport const go = () => spawn('x')\n"

describe('0-growth ratchet (real-process CLI, hermetic root)', () => {
  test('init seeds; new leak fails; allowlist/exclusion ignored; update only ratchets down', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-handle-teardown-'))
    try {
      writeTree(root, {
        'src/server/a.ts': LEAK,
        'src/server/runtime/disposable-handles.ts': LEAK,
        'tests/helpers/disposable.ts': LEAK,
        'tests/fixtures/multihop-compat/apps/app/server.ts': LEAK,
        'scripts/.keep': '',
      })
      assert.equal(cli(root, '--init-baseline').status, 0)
      const baselinePath = join(root, 'scripts', 'handle-teardown-baseline.json')
      const seeded = JSON.parse(readFileSync(baselinePath, 'utf8'))
      assert.deepEqual(seeded, {
        'HT-SERVER': {},
        'HT-SPAWN': { 'src/server/a.ts': 1 },
        'HT-TIMER': {},
      })
      assert.equal(cli(root).status, 0)

      writeTree(root, { 'tests/new-leak.test.ts': 'setInterval(() => {}, 5)\n' })
      const grown = cli(root)
      assert.equal(grown.status, 1)
      assert.match(grown.out, /HT-TIMER tests\/new-leak\.test\.ts: 1 exceeds 0-growth baseline 0/)
      assert.equal(cli(root, '--update-baseline').status, 1, 'update never raises the baseline')
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')), seeded)

      writeTree(root, {
        'tests/new-leak.test.ts': 'setInterval(() => {}, 5).unref()\n',
        'src/server/a.ts': 'export {}\n',
      })
      assert.equal(cli(root, '--update-baseline').status, 0)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')), {
        'HT-SERVER': {},
        'HT-SPAWN': {},
        'HT-TIMER': {},
      })
      writeTree(root, { 'src/server/a.ts': LEAK })
      assert.equal(cli(root).status, 1, 'retired budget cannot be re-spent')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('missing or malformed baseline fails closed (exit 2)', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-handle-teardown-'))
    try {
      writeTree(root, { 'src/server/a.ts': 'export {}\n' })
      assert.equal(cli(root).status, 2)
      writeTree(root, { 'scripts/handle-teardown-baseline.json': '{"HT-SPAWN": {}}' })
      assert.equal(cli(root).status, 2)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
