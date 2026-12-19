/**
 * Real process: `pool-scheduler.mjs remote-exec` end to end (runRemoteJob) over PATH-shim `ssh` / `scp`
 * (KOVO_SSH_BIN / KOVO_SCP_BIN) that run the "remote" side on this host. Pins the concurrent bundle + tsc-seed ship
 * (Promise.all over the shared mux) and the seeds -> buildRemoteJobScript({ tscSeedNames }) handoff: the seed tar and
 * the bundle both arrive, the delivered job script carries the dispatch-base pin and the seed install lines, and the
 * job's worktree starts with the shipped seed installed warm at "$WT/.kovo/tsc.tsbuildinfo".
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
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
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const TS = '7.1.1-fixture'
const PIN_LINE = 'export KOVO_GATE_BASE_REF="$BASE_SHA" KOVO_CONTRACT_BASE="$BASE_SHA"'

function tsCheckout(dir: string): string {
  mkdirSync(join(dir, 'node_modules', 'typescript'), { recursive: true })
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'node_modules/typescript/package.json'), JSON.stringify({ version: TS }))
  writeFileSync(join(dir, 'src/a.ts'), 'export const a = 1\n')
  return dir
}

function sandbox(t: TestContext, withSeed: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'pool-remote-exec-seeds-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  // Local checkout: a TS source + a committed `scripts` link to this repo's scripts (the job worktree runs the real
  // tsc-seed CLI from "$WT/scripts/lib/tsc-seed.mts").
  const local = join(dir, 'local')
  mkdirSync(join(local, 'src'), { recursive: true })
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'src/a.ts'), 'export const a = 1\n')
  writeFileSync(join(local, '.gitignore'), 'node_modules\n')
  symlinkSync(join(ROOT, 'scripts'), join(local, 'scripts'))
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  // The "remote" checkout holds the base only: the candidate commit must ride in the bundle.
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  tsCheckout(remote) // untracked node_modules, linked into the job worktree by REMOTE_WORKTREE_DEPS_LINES
  writeFileSync(join(local, 'b.txt'), 'candidate\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'candidate')
  const sha = git(local, 'rev-parse', 'HEAD')

  // Host tsc seed (buildinfo + origin sidecar + stamp), published through the real tsc-seed CLI.
  const seed = join(dir, 'cache', 'main.tsbuildinfo')
  if (withSeed) {
    const host = tsCheckout(join(dir, 'host'))
    mkdirSync(join(host, '.kovo'))
    writeFileSync(
      join(host, '.kovo/tsc.tsbuildinfo'),
      JSON.stringify({ version: TS, fileNames: ['../src/a.ts'] }),
    )
    const from = join(host, '.kovo/tsc.tsbuildinfo')
    const publish = ['publish', '--root', host, '--from', from, '--to', seed, '--sha', sha]
    execFileSync(process.execPath, [join(ROOT, 'scripts/lib/tsc-seed.mts'), ...publish])
  }

  const capture = join(dir, 'capture')
  mkdirSync(capture)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // ssh <opts> -- <host> <cmd>: run <cmd> here; the job bootstrap's stdin (the delivered job script) is also captured.
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift 2',
      `case "$*" in *job.sh*) tee '${capture}/job.sh' | sh -c "$*"; exit ;; esac`,
      'exec sh -c "$*"',
      '',
    ].join('\n'),
  )
  // scp <opts> -- <src> <dst>: strip `host:`; every upload is also kept in the capture dir.
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift',
      `src=\${1#${NODE}:}; dst=\${2#${NODE}:}`,
      `case "$2" in ${NODE}:*) cp "$src" "${capture}/\${dst##*/}" ;; esac`,
      'exec cp "$src" "$dst"',
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_TSC_CACHE_FILE: seed,
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_GATE_BASE_REF
  delete env.KOVO_CONTRACT_BASE
  delete env.KOVO_GATE_TSC_CACHE
  // The job records what its worktree saw: the base pin, the seed env, the installed buildinfo.
  const cmd = [
    `printf '%s\\n' "$KOVO_GATE_BASE_REF" "$KOVO_CONTRACT_BASE" "\${KOVO_GATE_TSC_CACHE:-}" > '${capture}/env'`,
    `if [ -s .kovo/tsc.tsbuildinfo ]; then cp .kovo/tsc.tsbuildinfo '${capture}/installed.tsbuildinfo'; fi`,
  ].join('; ')
  const run = () =>
    spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/pool-scheduler.mjs'),
        'remote-exec',
        '--host',
        NODE,
        '--node-name',
        NODE,
        '--cmd',
        cmd,
        '--json',
      ],
      { cwd: local, env, encoding: 'utf8' },
    )
  return { run, capture, sha }
}

const lastJson = (stdout: string) =>
  JSON.parse(stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>

test('real process: remote-exec ships bundle + tsc seed concurrently and the job starts pinned and warm', t => {
  const { run, capture, sha } = sandbox(t, true)
  const r = run()
  const out = lastJson(r.stdout)
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.equal(out.reason, 'pass', r.stderr)
  assert.match(r.stderr, /remote job tsc seeds: shipped=\[seed-tsc\.tsbuildinfo\]/)
  assert.ok(existsSync(join(capture, 'in.bundle')), 'the bundle arrived')
  assert.ok(existsSync(join(capture, 'tsc-seeds.tar')), 'the seed tar arrived')
  const script = readFileSync(join(capture, 'job.sh'), 'utf8').split('\n')
  assert.ok(script.includes(PIN_LINE), 'delivered script pins the dispatch base')
  assert.ok(
    script.some(l => l.includes('tar -xf "$REMOTE_TMP/tsc-seeds.tar"')),
    'delivered script unpacks seeds',
  )
  assert.ok(
    script.some(
      l => l.includes('scripts/lib/tsc-seed.mts" install') && l.includes('"$KOVO_GATE_TSC_CACHE"'),
    ),
    'delivered script installs the shipped seed (tscSeedNames handed off)',
  )
  const [baseRef, contractBase, seedEnv] = readFileSync(join(capture, 'env'), 'utf8').split('\n')
  assert.equal(baseRef, sha)
  assert.equal(contractBase, sha)
  assert.match(seedEnv ?? '', /\/seed-tsc\.tsbuildinfo$/)
  const installed = JSON.parse(readFileSync(join(capture, 'installed.tsbuildinfo'), 'utf8')) as {
    version: string
  }
  assert.equal(installed.version, TS, 'the worktree starts with the warm seed installed')
})

test('real process: remote-exec with no host seed still pins the base and ships no seed lines', t => {
  const { run, capture, sha } = sandbox(t, false)
  const r = run()
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, /remote job tsc seeds: shipped=\[\] skipped=\[main:missing/)
  assert.ok(existsSync(join(capture, 'in.bundle')))
  assert.equal(existsSync(join(capture, 'tsc-seeds.tar')), false)
  const script = readFileSync(join(capture, 'job.sh'), 'utf8')
  assert.ok(script.split('\n').includes(PIN_LINE))
  assert.ok(!script.includes('tsc-seed.mts'), 'no seed shipped: no install line')
  assert.equal(readFileSync(join(capture, 'env'), 'utf8').split('\n')[0], sha)
  assert.equal(existsSync(join(capture, 'installed.tsbuildinfo')), false)
})
