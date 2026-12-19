import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadParityCaseIndex, selectOracleGate } from '../scripts/lib/parity-case-index.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(ROOT, 'scripts/run-oracle-gate.mts')
const CORPUS = 'tests/parity/corpus'
const LEAF = 'src/server/kernel/leaf.ts'
const ORACLE = 'src/server/kernel/contract.ts'
const DRIFT = `${CORPUS}/misleading-name.json`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(ROOT, '.oracle-gate-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const put = (file: string, content: string) => {
    const path = join(root, file)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, content)
  }
  put('package.json', '{"type":"module"}')
  put(LEAF, 'export const value = 42\n')
  put(ORACLE, "export { bridge as value } from './bridge.ts'\n")
  put(
    'src/server/kernel/bridge.ts',
    "import type {} from './contract.ts'\nexport { value as bridge } from './leaf.ts'\n",
  )
  put('src/server/kernel/other.ts', 'export const other = 0\n')
  put(
    'tests/contract.test.ts',
    `
    import assert from 'node:assert/strict'
    import { test } from 'node:test'
    import { value } from '../src/server/kernel/contract.ts'
    test('contract import closure', () => assert.equal(value, 42))
  `,
  )
  put(
    'tests/other.test.ts',
    `
    import '../src/server/kernel/other.ts'
    throw new Error('unrelated test must never run')
  `,
  )
  put(
    DRIFT,
    JSON.stringify({
      id: 'embedded-tp',
      oracleId: 'contract',
      canonicalLabel: { vulnClass: 'contract' },
      side: 'tp',
      covers: { files: [ORACLE], classes: ['descriptive-class'] },
      expected: { confirmed: true },
    }),
  )
  put(
    `${CORPUS}/embedded-fp.json`,
    JSON.stringify({
      id: 'embedded-fp',
      proofReceipt: { vulnClass: 'contract' },
      side: 'fp',
      covers: { files: [ORACLE] },
      expected: { confirmed: false },
    }),
  )
  put(
    `${CORPUS}/other-case.json`,
    JSON.stringify({
      id: 'other-case',
      canonicalLabel: { vulnClass: 'other' },
      side: 'fp',
      covers: { files: ['src/server/kernel/other.ts'] },
    }),
  )
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  return { root, put, env }
}

test('indexes embedded case and oracle IDs, recording filename drift separately', t => {
  const { root, put } = fixture(t)
  const index = loadParityCaseIndex(root)
  assert.equal(index.byId.size, 3)
  assert.equal(index.byId.get('embedded-tp')?.file, DRIFT)
  assert.equal(index.byId.has('misleading-name'), false)
  assert.equal(index.byOracle.has('descriptive-class'), false)
  assert.deepEqual(
    index.byOracle
      .get('contract')
      ?.map(c => c.id)
      .sort(),
    ['embedded-fp', 'embedded-tp'],
  )
  assert.deepEqual(index.filenameDrift, [
    { file: DRIFT, filenameId: 'misleading-name', caseId: 'embedded-tp' },
  ])

  put(
    `${CORPUS}/duplicate.json`,
    JSON.stringify({ id: 'embedded-tp', vulnClass: 'contract', side: 'tp' }),
  )
  assert.throws(() => loadParityCaseIndex(root), /Duplicate case id embedded-tp/)
})

test('traverses transitive imports and re-exports to select fast tests and covered cases', t => {
  const { root, put } = fixture(t)
  const index = loadParityCaseIndex(root)
  const changed = selectOracleGate(root, index, {
    mode: 'changed',
    changedFiles: [join(root, LEAF), LEAF],
  })
  const oracle = selectOracleGate(root, index, { mode: 'oracle', oracleId: 'contract' })
  assert.deepEqual(changed.changedFiles, [LEAF])
  for (const result of [changed, oracle]) {
    assert.deepEqual(result.testFiles, ['tests/contract.test.ts'])
    assert.deepEqual(
      result.cases.map(c => c.id),
      ['embedded-fp', 'embedded-tp'],
    )
  }
  assert.deepEqual(
    selectOracleGate(root, index, { mode: 'changed', changedFiles: [DRIFT] }).cases.map(c => c.id),
    ['embedded-tp'],
  )
  const signature = 'tests/parity/pin-signatures/mismatched-pin-name.json'
  put(signature, '{"id":"embedded-fp","signature":"fixture/rejection"}')
  assert.deepEqual(
    selectOracleGate(root, index, { mode: 'changed', changedFiles: [signature] }).cases.map(
      c => c.id,
    ),
    ['embedded-fp'],
  )
})

test('the real CLI runs the selected suites and emits one JSON result on success or failure', t => {
  const { root, put, env } = fixture(t)
  put(
    'tests/kernel-parity-pin.test.ts',
    `
    import assert from 'node:assert/strict'
    import { readFileSync } from 'node:fs'
    import { test } from 'node:test'
    test('fixture pin replay', () => {
      const entry = JSON.parse(readFileSync('${DRIFT}', 'utf8'))
      assert.equal(entry.id, 'embedded-tp')
      assert.equal(entry.expected.confirmed, true)
    })
  `,
  )
  put(
    'tests/path-parity.test.ts',
    `
    import assert from 'node:assert/strict'
    import { once } from 'node:events'
    import { createServer } from 'node:http'
    import { test } from 'node:test'
    test('fixture parity loopback', async t => {
      const server = createServer((req, res) => res.end('fixture'))
      t.after(() => new Promise(resolve => server.close(resolve)))
      server.listen(0, '127.0.0.1')
      await once(server, 'listening')
      const url = 'http://127.0.0.1:' + server.address().port
      const response = await fetch(url)
      assert.equal(await response.text(), 'fixture')
    })
  `,
  )
  const pass = spawnSync(process.execPath, [CLI, '--json', '--oracle', 'contract'], {
    cwd: root,
    env,
    encoding: 'utf8',
  })
  assert.equal(pass.status, 0, pass.stderr)
  const result = JSON.parse(pass.stdout)
  assert.equal(result.ok, true)
  assert.equal(result.mode, 'oracle')
  assert.equal(result.oracleId, 'contract')
  assert.deepEqual(result.caseIds, ['embedded-fp', 'embedded-tp'])
  assert.deepEqual(result.sideCounts, { tp: 1, fp: 1, retest: 0 })
  assert.deepEqual(result.filenameDrift, [
    { file: DRIFT, filenameId: 'misleading-name', caseId: 'embedded-tp' },
  ])
  assert.deepEqual(result.testFiles, [
    'tests/contract.test.ts',
    'tests/kernel-parity-pin.test.ts',
    'tests/path-parity.test.ts',
  ])
  assert.equal(result.parityReplay, 'corpus-batches')
  assert.equal(result.landingRequiresFullParity, true)
  assert.ok(result.selectionMs >= 0 && result.testMs > 0 && result.elapsedMs >= result.testMs)
  assert.match(pass.stderr, /fixture pin replay/)
  assert.match(pass.stderr, /fixture parity loopback/)

  put(LEAF, 'export const value = 41\n')
  const fail = spawnSync(process.execPath, [CLI, '--changed', LEAF, '--json'], {
    cwd: root,
    env,
    encoding: 'utf8',
  })
  assert.equal(fail.status, 1, fail.stderr)
  assert.equal(JSON.parse(fail.stdout).ok, false)
  assert.match(fail.stderr, /contract import closure/)
})

test('the CLI reports SIGTERM during a real test subprocess', t => {
  const { root, put, env } = fixture(t)
  const running = 'tests/running.test.ts'
  const timeoutMs = 4_000
  put(
    running,
    `
    import assert from 'node:assert/strict'
    import { once } from 'node:events'
    import { existsSync } from 'node:fs'
    import { createServer } from 'node:net'
    import { test } from 'node:test'
    import { setTimeout as delay } from 'node:timers/promises'
    test('running subprocess', { timeout: ${timeoutMs} }, async t => {
      // The CLI launches this test file as its direct child.
      const gatePid = process.ppid
      assert.ok(gatePid > 1)
      const server = createServer()
      t.after(() => new Promise(resolve => server.close(resolve)))
      server.listen(0, '127.0.0.1')
      await once(server, 'listening')
      assert.ok(existsSync(process.env.TMPDIR))
      console.log('subprocess ready ' + JSON.stringify(process.env.TMPDIR))
      await delay(1_000)
      assert.equal(process.ppid, gatePid)
      process.kill(gatePid, 'SIGTERM')
      await once(server, 'close')
    })
  `,
  )
  const gate = spawnSync(process.execPath, [CLI, '--changed', running, '--json'], {
    cwd: root,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    killSignal: 'SIGKILL',
  })
  assert.ifError(gate.error)
  assert.deepEqual([gate.status, gate.signal], [143, null], gate.stderr)
  const ready = /subprocess ready ("[^"\n]+")/.exec(gate.stderr)
  assert.ok(ready, gate.stderr)
  const scratch = JSON.parse(ready[1]!)
  const result = JSON.parse(gate.stdout)
  assert.equal(result.ok, false)
  assert.equal(result.signal, 'SIGTERM')
  assert.deepEqual(result.testFiles, [running])
  assert.equal(existsSync(scratch), false)
})
