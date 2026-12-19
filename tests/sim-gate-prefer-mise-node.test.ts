// Real-process: scripts/sim-gate.sh selects the mise.toml-pinned node (scripts/lib/prefer-mise-node.sh) before the
// boundary check and `node --test`, and fails closed when the selector cannot be sourced. Fixture: an off-pin
// `node` first on PATH and a fake pinned mise install, both logging wrappers around this test's own node.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const FAKE_PIN = '1.2.3'
const REQUIRED = [
  'tests/sim/recall-default-on-replay.test.ts',
  'tests/sim/synth-llm-ideal-and-schema.test.ts',
  'tests/sim/synth-llm-property.test.ts',
]

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'sim-gate-node-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const log = join(root, 'node.log')
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body, { mode: 0o755 })
  }
  const wrapper = (bin: string, tag: string) => {
    mkdirSync(bin, { recursive: true })
    const body = `#!/bin/sh\nprintf '${tag} %s\\n' "$*" >> '${log}'\nexec '${process.execPath}' "$@"\n`
    writeFileSync(join(bin, 'node'), body, { mode: 0o755 })
  }
  const offPin = join(root, 'off-pin-bin')
  wrapper(offPin, 'offpin')
  const mise = join(root, 'mise')
  wrapper(join(mise, 'installs', 'node', FAKE_PIN, 'bin'), 'pinned')

  for (const rel of [
    'scripts/sim-gate.sh',
    'scripts/lib/prefer-mise-node.sh',
    'scripts/lib/node-runtime-pin.mts',
  ])
    write(rel, readFileSync(join(REPO_ROOT, rel), 'utf8'))
  write('mise.toml', `[tools]\nnode = "${FAKE_PIN}"\n`)
  write('package.json', '{"type":"module"}\n')
  write('scripts/check-boundaries-fast.ts', "console.log('boundaries ok')\n")
  for (const rel of REQUIRED) write(rel, "import { it } from 'node:test'\nit('ok', () => {})\n")

  const run = () => {
    rmSync(log, { force: true })
    const r = spawnSync('bash', ['scripts/sim-gate.sh'], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: { PATH: [offPin, '/usr/bin', '/bin'].join(':'), HOME: root, MISE_DATA_DIR: mise },
    })
    let calls: string[] = []
    try {
      calls = readFileSync(log, 'utf8').trim().split('\n')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    }
    return { code: r.status, out: r.stdout + r.stderr, calls }
  }
  return { repo, run }
}

describe('scripts/sim-gate.sh node selection (real process)', { concurrency: true }, () => {
  it('the boundary check and every zero-LLM suite run under the pinned install', t => {
    const r = fixture(t).run()
    assert.equal(r.code, 0, r.out)
    assert.match(r.out, /\[prefer-mise-node\] node: upgraded \S+ -> pinned /)
    const offPin = r.calls.filter(c => c.startsWith('offpin '))
    assert.equal(offPin.length, 1, r.calls.join('\n'))
    assert.match(offPin[0]!, /node-runtime-pin\.mts --select$/)
    const pinned = r.calls.filter(c => c.startsWith('pinned '))
    assert.ok(
      pinned.some(c => /check-boundaries-fast\.ts$/.test(c)),
      r.calls.join('\n'),
    )
    assert.ok(
      pinned.some(c => c.startsWith(`pinned --test ${REQUIRED.join(' ')}`)),
      r.calls.join('\n'),
    )
    assert.match(r.out, /sim-gate: PASS/)
  })

  it('a missing selector fails closed before any node step runs', t => {
    const fx = fixture(t)
    rmSync(join(fx.repo, 'scripts/lib/prefer-mise-node.sh'))
    const r = fx.run()
    assert.notEqual(r.code, 0, r.out)
    assert.match(r.out, /sim-gate: FAIL — cannot source scripts\/lib\/prefer-mise-node\.sh/)
    assert.deepEqual(r.calls, [])
  })
})
