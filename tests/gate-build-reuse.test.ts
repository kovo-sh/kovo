/**
 * GATE-25S-FIX a: warm gate slots keep build/ and the gate reuses it ONLY on an unchanged build-input digest.
 * Real processes: scripts/lib/gate-build-reuse.sh under bash (with the real `build-inputs.mts --digest` CLI) in a
 * fixture checkout, and scripts/lib/remote-checkout-enter.sh's `kovo_gate_slot_checkout` under sh (keep-build reuse).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { dropForeignBundle, stampBundle } from '../scripts/lib/production-bundle.mts'

const REUSE_LIB = resolve('scripts/lib/gate-build-reuse.sh')
const ENTER_LIB = resolve('scripts/lib/remote-checkout-enter.sh')
const root = mkdtempSync(join(resolveKovoTmpDir(), 'gate-build-reuse-'))
after(() => rmSync(root, { recursive: true, force: true }))
const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', '-c', 'commit.gpgsign=false', ...args],
    { cwd, encoding: 'utf8' },
  ).trim()

const repo = join(root, 'repo')
mkdirSync(join(repo, 'src'), { recursive: true })
mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
copyFileSync(resolve('scripts/lib/build-inputs.mts'), join(repo, 'scripts/lib/build-inputs.mts'))
writeFileSync(join(repo, '.gitignore'), '/build/\n/.kovo/\n')
writeFileSync(join(repo, 'package.json'), '{"name":"fixture"}\n')
writeFileSync(join(repo, 'src', 'app.ts'), 'export const v = 1\n')
writeFileSync(join(repo, 'NOTES.md'), 'not a build input\n')
git(repo, 'init', '--quiet')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'one')

/** One gate run's prebuild decision: source the lib, run `steps`, print the outcome lines. */
function gate(steps: string): string {
  const r = spawnSync(
    'bash',
    ['-c', `set -uo pipefail; source ${JSON.stringify(REUSE_LIB)}; ${steps}`],
    {
      cwd: repo,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}
/** A "successful npm run build": a complete bundle, then the stamp. */
const BUILD =
  'mkdir -p build/server build/client && : > build/server/server.js && build_reuse_stamp'

test('an unchanged checkout reuses its stamped build/; a changed build input rebuilds cleanly', () => {
  gate(`build_reuse_check; ${BUILD}`)
  assert.ok(existsSync(join(repo, 'build/.kovo-build-inputs.sha256')))
  assert.match(gate('build_reuse_check'), /build\/ reused \(build inputs unchanged/)
  assert.ok(existsSync(join(repo, 'build/server/server.js')))

  // A non-build-input commit keeps the digest.
  writeFileSync(join(repo, 'NOTES.md'), 'still not a build input\n')
  git(repo, 'commit', '--quiet', '-am', 'notes')
  assert.match(gate('build_reuse_check'), /build\/ reused/)

  writeFileSync(join(repo, 'src', 'app.ts'), 'export const v = 2\n')
  git(repo, 'commit', '--quiet', '-am', 'two')
  assert.match(gate('build_reuse_check'), /build\/ discarded \(build inputs changed\)/)
  assert.equal(existsSync(join(repo, 'build')), false)
})

test('the pre-queue check and the gate judge a kept build/ alike, and each keeps what the other stamped', () => {
  const server = join(repo, 'build/server/server.js')
  gate(`build_reuse_check; ${BUILD}`)
  dropForeignBundle(repo)
  assert.ok(existsSync(server))

  rmSync(join(repo, 'build/.kovo-build-inputs.sha256'))
  stampBundle(repo)
  assert.match(gate('build_reuse_check'), /build\/ reused/)

  writeFileSync(join(repo, 'src', 'app.ts'), "export const v = 'newer'\n")
  git(repo, 'commit', '--quiet', '-am', 'newer')
  dropForeignBundle(repo)
  assert.equal(existsSync(join(repo, 'build')), false)

  mkdirSync(join(root, 'shared/server'), { recursive: true })
  writeFileSync(join(root, 'shared/server/server.js'), '')
  symlinkSync(join(root, 'shared'), join(repo, 'build'))
  dropForeignBundle(repo)
  assert.ok(existsSync(server), 'a link to the shared bundle stays')
  rmSync(join(repo, 'build'))
})

test('fail closed: a dirty build input, a missing stamp or an incomplete bundle is never reused', () => {
  gate(`build_reuse_check; ${BUILD}`)
  writeFileSync(join(repo, 'src', 'app.ts'), 'export const v = 3\n') // uncommitted
  assert.match(gate('build_reuse_check'), /discarded \(no build-input digest/)
  git(repo, 'checkout', '--quiet', '--', 'src/app.ts')

  gate(`build_reuse_check; ${BUILD}`)
  rmSync(join(repo, 'build/.kovo-build-inputs.sha256'))
  assert.match(gate('build_reuse_check'), /discarded \(no build-input stamp\)/)

  gate(`build_reuse_check; ${BUILD}`)
  rmSync(join(repo, 'build/server/server.js')) // a killed build (worker-gate prebuild_harvest)
  assert.match(gate('build_reuse_check'), /discarded \(incomplete build\/\)/)
  assert.equal(existsSync(join(repo, 'build')), false)
})

test('a merge-stream prepare_build bundle (built in another checkout) is stamped there and reused by worker-gate', () => {
  rmSync(join(repo, 'build'), { recursive: true, force: true })
  // prepare_build runs from the merge-stream process (cwd elsewhere) and builds the merge worktree, stamping only
  // build/.kovo-build-sha before the parallel early Layer-1 leg boots build/server (pmr-409b9a1d987b).
  const r = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail; source ${JSON.stringify(REUSE_LIB)}; build_reuse_check_in "$WT"; ` +
        `mkdir -p "$WT/build/server" "$WT/build/client"; : > "$WT/build/server/server.js"; ` +
        `git -C "$WT" rev-parse HEAD > "$WT/build/.kovo-build-sha"; build_reuse_stamp_in "$WT"`,
    ],
    { cwd: root, env: { ...process.env, WT: repo }, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
  // worker-gate (cwd = the merge worktree) must reuse it, never `rm -rf build` under the parallel leg.
  assert.match(gate('build_reuse_check'), /build\/ reused \(build inputs unchanged/)
  assert.ok(existsSync(join(repo, 'build/server/server.js')))
  // The real producer wires both: merge-stream.sh sources this lib and stamps every prepare_build bundle.
  const ms = readFileSync(resolve('scripts/merge-stream.sh'), 'utf8')
  assert.match(ms, /source "\$\{SCRIPT_DIR\}\/lib\/gate-build-reuse\.sh"/)
  assert.match(
    ms,
    /BUILD_STAMP_NAME\}" 2>\/dev\/null \|\| true\n\s+build_reuse_stamp_in "\$WORKTREE_DIR"/,
  )
  rmSync(join(repo, 'build'), { recursive: true, force: true })
})

test('a build/ symlink (remote shared build) is never judged nor stamped here', () => {
  const shared = join(root, 'shared-build')
  mkdirSync(shared, { recursive: true })
  symlinkSync(shared, join(repo, 'build'))
  assert.equal(gate(`build_reuse_check; build_reuse_stamp`), '')
  assert.ok(lstatSync(join(repo, 'build')).isSymbolicLink())
  assert.equal(existsSync(join(shared, '.kovo-build-inputs.sha256')), false)
  rmSync(join(repo, 'build'))
})

test('kovo_gate_slot_checkout keeps a real build/ across slot reuse and drops a build symlink', () => {
  const slot = join(root, 'slot-wt')
  const sha = git(repo, 'rev-parse', 'HEAD')
  const enter = (extra = '') =>
    spawnSync(
      'sh',
      [
        '-c',
        `. ${JSON.stringify(ENTER_LIB)}; remote_worktree() { git -C "$REMOTE_REPO" worktree "$@"; }; ` +
          `kovo_gate_slot_checkout "$SLOT" "$SHA"${extra}`,
      ],
      { env: { ...process.env, REMOTE_REPO: repo, SLOT: slot, SHA: sha }, encoding: 'utf8' },
    )
  assert.match(enter().stderr, /pool_slot=fresh/)
  mkdirSync(join(slot, 'build', 'server'), { recursive: true })
  writeFileSync(join(slot, 'build', 'server', 'server.js'), 'kept\n')
  writeFileSync(join(slot, 'stray.txt'), 'wiped\n')
  assert.match(enter().stderr, /pool_slot=reuse/)
  assert.equal(readFileSync(join(slot, 'build', 'server', 'server.js'), 'utf8'), 'kept\n')
  assert.equal(existsSync(join(slot, 'stray.txt')), false)

  rmSync(join(slot, 'build'), { recursive: true })
  symlinkSync(join(root, 'shared-build'), join(slot, 'build'))
  assert.match(enter().stderr, /pool_slot=reuse/)
  assert.equal(existsSync(join(slot, 'build')), false)
})

const GATE_SRC = readFileSync(resolve('scripts/worker-gate.sh'), 'utf8')
/** One real worker-gate.sh function definition (`name() {` .. its closing `}` line), to run under bash. */
const gateFn = (name: string): string => {
  const m = new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?\\n\\}$`, 'm').exec(GATE_SRC)
  assert.ok(m, `worker-gate.sh defines ${name}()`)
  return m[0]
}

test('a role that neither builds nor scans build/ (tests shard, NEED_PREBUILD=0) skips the reuse check', () => {
  mkdirSync(join(repo, 'build', 'server'), { recursive: true }) // unstamped: build_reuse_check would wipe it
  assert.match(gate('build_reuse_gate 0 0'), /reuse check skipped/)
  assert.ok(existsSync(join(repo, 'build/server')), 'never digested nor wiped')
  assert.match(
    gate('build_reuse_gate 0 1'),
    /discarded \(no build-input stamp\)/,
    'a checks role still judges it',
  )
  assert.equal(existsSync(join(repo, 'build')), false)
  assert.match(GATE_SRC, /build_reuse_gate "\$NEED_PREBUILD" "\$GATE_RUNS_CHECKS"/)
})

test('a reused build/ records a 0s span: GATE_TIMING reports prebuild-reuse:0.0', () => {
  const tf = join(root, 'prebuild-reuse.t')
  const rows = join(root, 'phase-rows.tsv')
  gate(`build_reuse_check; ${BUILD}`)
  const out = gate(
    `${gateFn('phase_secs')}\nbuild_reuse_gate 1 0; ` +
      `build_reuse_span 0 ${JSON.stringify(tf)} && echo unexpected-span; ` +
      `build_reuse_span 1 ${JSON.stringify(tf)} && ` +
      `printf 'PASS\\t%s\\tprebuild reuse\\t\\n' "$(phase_secs ${JSON.stringify(tf)})" > ${JSON.stringify(rows)}`,
  )
  assert.match(out, /build\/ reused/)
  assert.doesNotMatch(out, /unexpected-span/, 'a gate that needs no bundle records no reuse')
  const line = spawnSync(
    process.execPath,
    [resolve('scripts/lib/gate-timing-report.mts'), 'line', '--rows', rows],
    { encoding: 'utf8' },
  )
  assert.equal(line.status, 0, line.stderr)
  assert.match(line.stdout, /GATE_TIMING phases=prebuild-reuse:0\.0 /)
  assert.match(
    GATE_SRC,
    /build_reuse_span "\$NEED_PREBUILD" "\$GATE_LOG_DIR\/prebuild-reuse\.t"; then\n\s+phase_record PASS "prebuild reuse"/,
  )
  rmSync(join(repo, 'build'), { recursive: true, force: true })
})

test('an interrupted background prebuild (fail-fast / signal exit) drops its partial, unstamped build/', () => {
  const abandon = gateFn('prebuild_abandon')
  gate(`mkdir -p build/server build/client; : > build/client/half.js`)
  gate(`${abandon}\nPREBUILD_STATE=done; prebuild_abandon`)
  assert.ok(existsSync(join(repo, 'build/client/half.js')), 'a finished prebuild is never dropped')
  gate(`${abandon}\nPREBUILD_STATE=running; prebuild_abandon`)
  assert.equal(existsSync(join(repo, 'build')), false, 'the next gate rebuilds: no stamp-less wipe')
  assert.match(GATE_SRC, /trap 'gate_kill_all; prebuild_abandon; rm -rf "\$GATE_LOG_DIR"' EXIT/)
  assert.match(GATE_SRC, /PREBUILD_RC="KILLED"\n\s+\[\[ -L build \]\] \|\| rm -rf -- build/)

  const shared = join(root, 'shared-build-2')
  mkdirSync(shared, { recursive: true })
  symlinkSync(shared, join(repo, 'build'))
  gate(`${abandon}\nPREBUILD_STATE=running; prebuild_abandon`)
  assert.ok(
    lstatSync(join(repo, 'build')).isSymbolicLink(),
    'a remote shared-build link is never removed',
  )
  rmSync(join(repo, 'build'))
})
