// `npm run typecheck` is the canonical incremental typecheck: it must stay in lockstep with the
// worker gate's `tsc` invocation (same flags + buildinfo path) and run tsc with an 8 GiB heap.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const GATE_TSC_FLAGS = ['--noEmit', '--incremental', '--tsBuildInfoFile', '.kovo/tsc.tsbuildinfo']

const readTypecheckScript = (): string => {
  const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8')) as {
    scripts: Record<string, string>
  }
  const cmd = pkg.scripts.typecheck
  assert.equal(typeof cmd, 'string', 'package.json must define scripts.typecheck')
  return cmd!
}

test('package.json scripts.typecheck runs incremental tsc --noEmit with an 8 GiB heap', () => {
  const argv = readTypecheckScript().split(/\s+/)
  assert.equal(argv[0], 'node')
  assert.ok(
    argv.includes('--max-old-space-size=8192'),
    'typecheck must raise the tsc heap to 8 GiB',
  )
  const tscAt = argv.indexOf('node_modules/typescript/bin/tsc')
  assert.ok(tscAt > 0, 'typecheck must invoke the repo-pinned tsc binary')
  assert.deepEqual(argv.slice(tscAt + 1), GATE_TSC_FLAGS)
})

test('scripts.typecheck flags match the worker gate tsc invocation', () => {
  const gate = readFileSync(resolve(ROOT, 'scripts/worker-gate.sh'), 'utf8')
  assert.ok(
    gate.includes(`tsc+=(${GATE_TSC_FLAGS.join(' ')}`),
    'worker-gate.sh tsc flags drifted from scripts.typecheck',
  )
})

test('scripts.typecheck tsc binary resolves and executes', () => {
  const argv = readTypecheckScript().split(/\s+/)
  const bin = resolve(
    ROOT,
    argv.find(a => a.endsWith('/tsc'))!,
  )
  assert.ok(existsSync(bin), `${bin} must exist`)
  const out = execFileSync(process.execPath, [bin, '--version'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.match(out, /^Version \d+\.\d+/)
})
