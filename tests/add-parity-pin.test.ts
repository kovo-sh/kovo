/**
 * `scripts/add-parity-pin.mts` — real-process tests against a scratch repo mirror (a copy of
 * `tests/kernel-parity-pin.test.ts`, symlinked `src/` + `tests/v4-tier-helpers.ts`, one corpus case).
 */
import assert from 'node:assert/strict'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { suite, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { registerPinEntry } from '../scripts/add-parity-pin.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO, 'scripts', 'add-parity-pin.mts')
const CORPUS = join(REPO, 'tests', 'parity', 'corpus')
const PINS = join(REPO, 'tests', 'parity', 'pin-signatures')

interface Run {
  code: number
  stdout: string
  stderr: string
}

async function run(t: TestContext, args: readonly string[]): Promise<Run> {
  const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString()))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
  return { code: code ?? -1, stdout, stderr }
}

/** Scratch repo: real harness copy + one corpus case (optionally re-id'd / patched). */
function mirror(
  t: TestContext,
  caseId: string,
  patch?: (c: Record<string, unknown>) => void,
): { dir: string; casePath: string; id: string } {
  const dir = mkdtempSync(join(tmpdir(), 'add-parity-pin-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'tests', 'parity', 'corpus'), { recursive: true })
  mkdirSync(join(dir, 'tests', 'parity', 'pin-signatures'), { recursive: true })
  copyFileSync(
    join(REPO, 'tests', 'kernel-parity-pin.test.ts'),
    join(dir, 'tests', 'kernel-parity-pin.test.ts'),
  )
  symlinkSync(join(REPO, 'tests', 'v4-tier-helpers.ts'), join(dir, 'tests', 'v4-tier-helpers.ts'))
  symlinkSync(join(REPO, 'tests', 'helpers'), join(dir, 'tests', 'helpers'))
  symlinkSync(join(REPO, 'src'), join(dir, 'src'))
  const c = JSON.parse(readFileSync(join(CORPUS, `${caseId}.json`), 'utf8')) as Record<
    string,
    unknown
  >
  patch?.(c)
  const id = String(c.id)
  const casePath = join(dir, 'tests', 'parity', 'corpus', `${id}.json`)
  writeFileSync(casePath, `${JSON.stringify(c, null, 2)}\n`)
  return { dir, casePath, id }
}

const FIELD_SCOPE_CONFIG = {
  canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6',
  objectId: 'emp-42',
  fieldPath: 'salary',
  mint: 'mint',
  privileged: 'priv',
  witness: 'witness',
}

suite('add-parity-pin CLI', { concurrency: true }, () => {
  test('--check reports a missing pin; write mode emits a file byte-identical to the committed repo pin', async t => {
    const m = mirror(t, 'anon-control-authz-fp')
    const pinFile = join(m.dir, 'tests', 'parity', 'pin-signatures', 'anon-control-authz-fp.json')
    const check = await run(t, ['--case', m.casePath, '--repo', m.dir, '--check'])
    assert.equal(check.code, 1, check.stderr)
    assert.match(
      check.stdout,
      /^add-parity-pin: FAIL anon-control-authz-fp .* pin=missing register=-\n$/,
    )
    assert.equal(existsSync(pinFile), false, '--check never writes')

    const r = await run(t, ['--case', m.casePath, '--repo', m.dir])
    assert.equal(r.code, 0, r.stderr)
    assert.match(
      r.stdout,
      /^add-parity-pin: OK anon-control-authz-fp side=fp signature=\S+ pin=written register=-\n$/,
    )
    assert.equal(
      readFileSync(pinFile, 'utf8'),
      readFileSync(join(PINS, 'anon-control-authz-fp.json'), 'utf8'),
    )
  })

  test('fails closed when the case asserts no live entry point (R2-11) and writes nothing', async t => {
    const m = mirror(t, 'anon-control-authz-fp', c => {
      c.paths = { replay: true, evaluateClaims: true, composite: false, proofReceipt: false }
    })
    const r = await run(t, ['--case', m.casePath, '--repo', m.dir])
    assert.equal(r.code, 1)
    assert.match(r.stderr, /FAIL .*R2-11: corpus case must assert at least 1 live entry point/)
    assert.equal(
      existsSync(join(m.dir, 'tests', 'parity', 'pin-signatures', 'anon-control-authz-fp.json')),
      false,
    )
  })

  test('registers a specialized pin exactly once across repeated runs', async t => {
    const id = 'zz-add-parity-pin-field-scope-copy-fp'
    const m = mirror(t, 'k2a-field-scope-rls-anon-veto-fp', c => {
      c.id = id
    })
    const pinTest = join(m.dir, 'tests', 'kernel-parity-pin.test.ts')
    const pinFile = join(m.dir, 'tests', 'parity', 'pin-signatures', `${id}.json`)
    const reg = [
      '--register',
      'FIELD_SCOPE_PINS',
      '--pin-config',
      JSON.stringify(FIELD_SCOPE_CONFIG),
    ]
    const first = await run(t, ['--case', m.casePath, '--repo', m.dir, ...reg])
    assert.equal(first.code, 0, first.stderr)
    assert.match(first.stdout, /pin=written register=FIELD_SCOPE_PINS:added/)
    const afterFirst = readFileSync(pinTest, 'utf8')
    assert.equal(afterFirst.split(`'${id}':`).length - 1, 1)
    const want = JSON.parse(
      readFileSync(join(PINS, 'k2a-field-scope-rls-anon-veto-fp.json'), 'utf8'),
    ) as { signature: string }
    assert.deepEqual(JSON.parse(readFileSync(pinFile, 'utf8')), { id, signature: want.signature })

    const second = await run(t, ['--case', m.casePath, '--repo', m.dir, ...reg])
    assert.equal(second.code, 0, second.stderr)
    assert.match(second.stdout, /pin=unchanged register=FIELD_SCOPE_PINS:present/)
    assert.equal(readFileSync(pinTest, 'utf8'), afterFirst)
  })
})

test('registerPinEntry inserts in sorted key position above the next entry comment and wraps long entries', () => {
  const src = [
    'const DEMO_PINS: Readonly<Record<string, DemoPin>> = {',
    "  'a-case': { mode: 'read' },",
    '  // comment owned by c-case',
    "  'c-case': { mode: 'write' },",
    '}',
    '',
  ].join('\n')
  const added = registerPinEntry(src, 'DEMO_PINS', 'b-case', { mode: 'read', anon: ['denied'] })
  assert.equal(added.status, 'added')
  assert.deepEqual(added.source.split('\n').slice(1, 5), [
    "  'a-case': { mode: 'read' },",
    "  'b-case': { mode: 'read', anon: ['denied'] },",
    '  // comment owned by c-case',
    "  'c-case': { mode: 'write' },",
  ])
  assert.deepEqual(registerPinEntry(added.source, 'DEMO_PINS', 'b-case', undefined), {
    source: added.source,
    status: 'present',
  })
  const long = registerPinEntry(src, 'DEMO_PINS', 'z-case', {
    ...FIELD_SCOPE_CONFIG,
    note: 'x'.repeat(60),
  }).source
  assert.ok(
    long.split('\n').every(l => l.length <= 140),
    'wrapped entry stays within 140 chars',
  )
  assert.match(long, /^ {2}'z-case': \{\n {4}canary: /m)
  assert.throws(
    () => registerPinEntry(src, 'MISSING_PINS', 'b-case', {}),
    /declares no "const MISSING_PINS/,
  )
})
