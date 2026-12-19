// The fleet's ONE Node runtime pin (mise.toml): enforced only on hosts that have the pinned mise install (an
// env-independent signal, so CI and minimal-env fixtures get one warning line instead of a failure); the shared
// selection helper upgrades an off-pin node to that install; the gate runner's off-pin exit maps to a distinct,
// non-repairable `node-runtime` pre-enqueue reason; and a docs-only branch takes worker-gate's docs lane.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { PASSING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import {
  checkNodePin,
  NODE_RUNTIME_MISMATCH_EXIT,
  readNodePin,
} from '../scripts/lib/node-runtime-pin.mts'
import {
  formatPreEnqueueFailure,
  parseTreeResult,
  runPreEnqueueCheck,
} from '../scripts/lib/pre-enqueue-check.mts'
import { preEnqueueVerdict } from '../scripts/lib/merge-gate-phases.mts'
// These cases pin the opt-in impacted-suite runner path (the check is static-only by default).
process.env.KOVO_PRE_ENQUEUE_RUN_TESTS = '1'

const PINNED = `v${readNodePin()}`
const OFF_PIN = PINNED === 'v26.12.0' ? 'v26.11.0' : 'v26.12.0'
/** A pin no real node runs, so every spawned node is off it. */
const FAKE_PIN = '1.2.3'
const scratch = mkdtempSync(join(tmpdir(), 'kovo-node-pin-'))
const repo = preEnqueueRepo()
after(() => {
  rmSync(scratch, { recursive: true, force: true })
  repo.dispose()
})

let seq = 0
const dir = (name: string): string => {
  const d = join(scratch, `${seq++}-${name}`)
  mkdirSync(d, { recursive: true })
  return d
}

/** Executable `node` in `bin` that exec's this test's node (same version), so it can stand in for any install. */
function nodeWrapper(bin: string): string {
  mkdirSync(bin, { recursive: true })
  const path = join(bin, 'node')
  writeFileSync(path, `#!/bin/sh\nexec '${process.execPath}' "$@"\n`, { mode: 0o755 })
  return path
}

/** A mise data dir holding an executable `installs/node/<pin>/bin/node`; returns [dataDir, binDir]. */
function miseInstall(pin: string): [string, string] {
  const data = dir('mise')
  const bin = join(data, 'installs', 'node', pin, 'bin')
  nodeWrapper(bin)
  return [data, bin]
}

/** A throwaway checkout holding the pin CLI, the selection helper and a mise.toml pinning `pin`. */
function pinCheckout(pin: string): string {
  const root = dir('repo')
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  for (const rel of ['scripts/lib/node-runtime-pin.mts', 'scripts/lib/prefer-mise-node.sh'])
    copyFileSync(join(REPO_ROOT, rel), join(root, rel))
  writeFileSync(join(root, 'mise.toml'), `[tools]\nnode = "${pin}"\n`)
  return root
}

/** The env a gate fixture hands a child: PATH + HOME only (no CI vars, no MISE_DATA_DIR unless given). */
const minimalEnv = (path: string, extra: Record<string, string> = {}) => ({
  PATH: path,
  HOME: dir('home'),
  ...extra,
})

describe('node runtime pin', () => {
  it('the repo pins one exact node version in mise.toml', () => {
    assert.match(readNodePin(), /^\d+\.\d+\.\d+$/)
  })

  it('off the pin with the pinned install present is NODE_RUNTIME_MISMATCH naming versions + binary', () => {
    const [data, bin] = miseInstall(PINNED.slice(1))
    const check = checkNodePin({ version: OFF_PIN, execPath: '/opt/n/bin/node', miseDataDir: data })
    assert.deepEqual(check, {
      kind: 'mismatch',
      line: `NODE_RUNTIME_MISMATCH running=${OFF_PIN} pinned=${PINNED} node=/opt/n/bin/node`,
      pinnedBin: bin,
    })
  })

  it('off the pin on a host without the pinned install is unenforced, never a mismatch', () => {
    const data = dir('no-install')
    const check = checkNodePin({ version: OFF_PIN, execPath: '/opt/n/bin/node', miseDataDir: data })
    assert.equal(check.kind, 'unenforced')
    assert.match(
      check.kind === 'unenforced' ? check.line : '',
      /^NODE_RUNTIME_PIN_UNENFORCED running=v26\.1[12]\.0 pinned=v\S+ node=\/opt\/n\/bin\/node: no pinned mise install at /,
    )
  })

  it('the pinned runtime passes whether or not the install exists', () => {
    const rt = { version: PINNED, execPath: process.execPath }
    assert.deepEqual(checkNodePin({ ...rt, miseDataDir: dir('none') }), { kind: 'pinned' })
    assert.deepEqual(checkNodePin({ ...rt, miseDataDir: miseInstall(PINNED.slice(1))[0] }), {
      kind: 'pinned',
    })
  })

  it('CLI under a PATH+HOME-only env: 78 with the install, ONE warning line and 0 without, silent on the pin', () => {
    const path = [dir('empty-bin'), '/usr/bin', '/bin'].join(delimiter)
    const run = (pin: string, extra: Record<string, string> = {}) =>
      spawnSync(process.execPath, ['scripts/lib/node-runtime-pin.mts'], {
        cwd: pinCheckout(pin),
        env: minimalEnv(path, extra),
        encoding: 'utf8',
      })
    const enforced = run(FAKE_PIN, { MISE_DATA_DIR: miseInstall(FAKE_PIN)[0] })
    assert.equal(enforced.status, NODE_RUNTIME_MISMATCH_EXIT, enforced.stderr)
    assert.match(
      enforced.stderr,
      new RegExp(`^NODE_RUNTIME_MISMATCH running=${process.version} pinned=v1\\.2\\.3 node=`),
    )
    const unenforced = run(FAKE_PIN)
    assert.equal(unenforced.status, 0, unenforced.stderr)
    const lines = unenforced.stderr.trim().split('\n')
    assert.equal(lines.length, 1, unenforced.stderr)
    assert.match(lines[0] ?? '', /^NODE_RUNTIME_PIN_UNENFORCED running=\S+ pinned=v1\.2\.3 /)
    const on = run(process.version.slice(1))
    assert.equal(on.status, 0, on.stderr)
    assert.equal(on.stderr, '')
  })

  it('importing the pin from `node -e` with a not-yet-existing path argument never throws', () => {
    const missing = join(scratch, 'absent', 'merge-queue.lock')
    const src = `await import(${JSON.stringify(join(REPO_ROOT, 'scripts/lib/node-runtime-pin.mts'))}); console.log('ok')`
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', src, missing], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'ok')
  })
})

describe('prefer-mise-node.sh (the shared gate-runner node selection, real bash)', () => {
  /** Source the helper from `root` under a PATH+HOME env; report the resolved node and final PATH. */
  const select = (root: string, path: string, extra: Record<string, string> = {}) => {
    const script =
      '. scripts/lib/prefer-mise-node.sh && prefer_mise_node && ' +
      'printf "%s\\n%s\\n" "$(command -v node)" "$PATH"'
    const r = spawnSync('bash', ['-c', script], {
      cwd: root,
      env: minimalEnv(path, extra),
      encoding: 'utf8',
    })
    const [node = '', finalPath = ''] = r.stdout.split('\n')
    return { status: r.status, stderr: r.stderr, node, path: finalPath }
  }

  it('an off-pin node is upgraded to the pinned install, spliced right before its own PATH dir', () => {
    const fake = dir('fake-bin')
    writeFileSync(join(fake, 'npm'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    const offPin = dir('off-pin-bin')
    nodeWrapper(offPin)
    const [data, bin] = miseInstall(FAKE_PIN)
    const r = select(pinCheckout(FAKE_PIN), [fake, offPin, '/usr/bin', '/bin'].join(delimiter), {
      MISE_DATA_DIR: data,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.node, join(bin, 'node'))
    assert.ok(r.path.startsWith([fake, bin, offPin].join(delimiter)), r.path)
    assert.match(r.stderr, /node: upgraded \S+\/node -> pinned \S+ \(inserted before /)
  })

  it('without the pinned install, or already on the pin, PATH is kept and nothing is logged', () => {
    const injected = dir('injected-bin')
    const injectedNode = nodeWrapper(injected)
    const path = [injected, '/usr/bin', '/bin'].join(delimiter)
    const noInstall = select(pinCheckout(FAKE_PIN), path)
    assert.deepEqual(noInstall, { status: 0, stderr: '', node: injectedNode, path })
    const [data] = miseInstall(process.version.slice(1))
    const onPin = select(pinCheckout(process.version.slice(1)), path, { MISE_DATA_DIR: data })
    assert.deepEqual(onPin, { status: 0, stderr: '', node: injectedNode, path })
  })
})

/** `agents/<stream>` forked from main with `files` committed (main stays checked out). */
function branch(stream: string, files: Record<string, string>): string {
  repo.git('checkout', '-q', '-b', `agents/${stream}`, 'main')
  repo.commit(files)
  repo.git('checkout', '-q', 'main')
  return `agents/${stream}`
}

describe('pre-enqueue check runtime + docs lane', () => {
  it("the gate runner's off-pin exit is reason node-runtime, never a test failure", () => {
    // tests/b.test.ts imports the changed module: the preflight selection hands the runner one suite.
    const fx = branch('runtime', {
      'src/b.ts': 'export const b = 1\n',
      'tests/b.test.ts': `import '../src/b.ts'\n${PASSING_TEST}`,
    })
    const line = `NODE_RUNTIME_MISMATCH running=${OFF_PIN} pinned=${PINNED} node=/opt/n/bin/node`
    let runnerCalls = 0
    const spawn = ((cmd: string, args: string[], opts: Record<string, unknown>) => {
      if (!args.some(a => a.endsWith('run-fast-tests.sh'))) return spawnSync(cmd, args, opts)
      runnerCalls++
      return { status: NODE_RUNTIME_MISMATCH_EXIT, signal: null, stdout: '', stderr: `${line}\n` }
    }) as never
    const r = runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: fx, skip: false },
      { env: process.env, spawnSync: spawn },
    )
    assert.equal(runnerCalls, 1)
    assert.equal(r.ok, false, JSON.stringify(r))
    if (r.ok) return
    assert.equal(r.reason, 'node-runtime')
    assert.equal(r.detail, line)
    assert.deepEqual(r.failedFiles, [])
    const text = formatPreEnqueueFailure('runtime', r)
    assert.doesNotMatch(text, /FAILED_PHASES|fast behavioral/)
    assert.match(text, /PRE_ENQUEUE_FAIL job=runtime reason=node-runtime /)
    // Structured verdict: an infra reason is never auto-repaired.
    assert.equal(preEnqueueVerdict(r.reason).repairable, false)
    // The pool node's tree-mode verdict line round-trips the reason.
    assert.deepEqual(parseTreeResult(JSON.stringify(r)), r)
  })

  it('a docs-only branch takes the gate docs lane: no tsc, no suites', () => {
    const calls: string[] = []
    const spawn = ((cmd: string, args: string[], opts: Record<string, unknown>) => {
      calls.push([cmd, ...args].join(' '))
      return spawnSync(cmd, args, opts)
    }) as never
    const docs = branch('docs', {
      'docs/guide.md': '# Guide\n',
      '.agents/skills/x/SKILL.md': '# Skill\n',
    })
    const r = runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: docs, skip: false },
      { env: process.env, spawnSync: spawn },
    )
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.selected, 0)
    assert.match(r.selection, /^docs-only: /)
    assert.ok(r.ok && r.tsc === 'skipped:docs-only')
    // Only the commit-trailer guards (every lane) and the gate's lane plan ran: no tsc, no runner.
    const merged = calls.filter(
      c => !/scripts\/check-(?:contract-change|verdict-flip|fix-provenance)\.ts /.test(c),
    )
    assert.deepEqual(merged, ['bash scripts/worker-gate.sh --print-plan'])
  })
})
