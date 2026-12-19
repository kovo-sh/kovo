// Real-process: scripts/worker-self-check.sh selects the mise.toml-pinned node (scripts/lib/prefer-mise-node.sh)
// before every node step, and fails closed when the selector cannot be sourced (never silently running the
// inherited, possibly distro, node). Fixture: an off-pin `node` first on PATH, a fake pinned mise install, both
// logging wrappers around this test's own node.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const FAKE_PIN = '1.2.3'

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'self-check-node-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const log = join(root, 'node.log')
  const write = (rel: string, body: string, mode = 0o644) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body, { mode })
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
    'scripts/worker-self-check.sh',
    'scripts/self-check-kernel-parity.sh',
    'scripts/lib/prefer-mise-node.sh',
    'scripts/lib/node-runtime-pin.mts',
  ])
    write(rel, readFileSync(join(REPO_ROOT, rel), 'utf8'), 0o755)
  write('mise.toml', `[tools]\nnode = "${FAKE_PIN}"\n`)
  write('package.json', '{"type":"commonjs"}\n')
  write('scripts/check-oxfmt-changed.mjs', '')
  write('scripts/check-contract-change.ts', '')
  write('node_modules/typescript/bin/tsc', '')
  // Step 6 (static ratchets) is covered end to end by tests/worker-self-check-static-ratchets.test.ts; a pass stub
  // keeps the node-selection assertions below independent of the real ratchet registry.
  write('scripts/lib/pre-enqueue-static-ratchets.mts', 'process.exitCode = 0\n')
  write(
    'scripts/lib/preflight-test-select.ts',
    "console.log(JSON.stringify({ mode: 'scoped', reason: 'r', selectedTests: ['tests/a.test.ts'], deferredTests: [] }))\n",
  )
  write('tests/a.test.ts', "require('node:test').it('ok', () => {})\n")
  write('scripts/kernel-manifest.json', JSON.stringify({ files: [] }))
  write('src/other.ts', 'o\n')
  write('.gitignore', 'node_modules\n.kovo\n')
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: repo,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'agents/x')
  writeFileSync(join(repo, 'src/other.ts'), 'o2\n')

  const run = () => {
    rmSync(log, { force: true })
    const r = spawnSync('bash', ['scripts/worker-self-check.sh'], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        PATH: [offPin, '/usr/bin', '/bin'].join(':'),
        HOME: root,
        MISE_DATA_DIR: mise,
        KOVO_GATE_BASE_REF: 'main',
      },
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

describe(
  'scripts/worker-self-check.sh node selection (real process)',
  { concurrency: true },
  () => {
    it('every node step after the selector runs under the pinned install, never the off-pin node', t => {
      const r = fixture(t).run()
      assert.equal(r.code, 0, r.out)
      assert.match(r.out, /\[prefer-mise-node\] node: upgraded \S+ -> pinned /)
      const offPin = r.calls.filter(c => c.startsWith('offpin '))
      assert.deepEqual(offPin.length, 1, r.calls.join('\n'))
      assert.match(offPin[0]!, /node-runtime-pin\.mts --select$/)
      const pinned = r.calls.filter(c => c.startsWith('pinned ')).join('\n')
      for (const step of [
        /check-oxfmt-changed\.mjs/,
        /typescript\/bin\/tsc/,
        /preflight-test-select\.ts/,
        /--test tests\/a\.test\.ts/,
      ])
        assert.match(pinned, step)
      assert.match(r.out, /worker-self-check: OK/)
    })

    it('a missing selector fails closed before any node step runs', t => {
      const fx = fixture(t)
      rmSync(join(fx.repo, 'scripts/lib/prefer-mise-node.sh'))
      const r = fx.run()
      assert.equal(r.code, 1, r.out)
      assert.match(r.out, /worker-self-check: cannot source scripts\/lib\/prefer-mise-node\.sh/)
      assert.deepEqual(r.calls, [])
    })
  },
)
