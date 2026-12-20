/**
 * Real process: a merge-train registry row tool offloaded to a pool node (merge-train-manifest-conflict.mts
 * `runGeneratedJsonCheck` -> post-job-remote-offload.mts -> the real `pool-scheduler.mjs remote-exec` over PATH-shim
 * `ssh` / `scp` that run the "remote" side on this host) reads the caller's `KOVO_GATE_BASE_REF`, not the offload
 * snapshot the remote job script pins: a raised shrink-only baseline returns the check's real verdict (exit 1), a
 * clean twin passes, and the failing tool's stderr reaches the outcome detail. A base that does not resolve here
 * stays a fault (never a pass), and a generated-reset ledger line keeps every line of its reason.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatGeneratedResetFailedLine } from '../scripts/lib/merge-train-generated-reset.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const lib = (rel: string) => pathToFileURL(join(ROOT, 'scripts/lib', rel)).href

function sandbox(t: TestContext, tipCount: number) {
  const dir = mkdtempSync(join(tmpdir(), 'row-tool-remote-base-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  // main: the baseline at 1. The "remote" clone holds main only; the branch commit rides the offload bundle.
  const local = join(dir, 'local')
  mkdirSync(local, { recursive: true })
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'baseline.json'), '{"n":1}\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const mainSha = git(local, 'rev-parse', 'HEAD')
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  git(local, 'checkout', '-qb', 'agents/feat')
  writeFileSync(join(local, 'a.txt'), 'feat\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'feat')
  // The regenerated (uncommitted) baseline the row's check judges: the offload snapshots the working tree.
  writeFileSync(join(local, 'baseline.json'), `{"n":${tipCount}}\n`)

  // The row check: the shared base ratchet (ratchet-base-compare.ts) over `baseline.json`.
  const check = join(dir, 'check.mts')
  writeFileSync(
    check,
    [
      `import { readFileSync } from 'node:fs'`,
      `const { enforceBaseRatchet } = await import(${JSON.stringify(lib('ratchet-base-compare.ts'))})`,
      `const r = enforceBaseRatchet({`,
      `  root: process.cwd(),`,
      `  baselineRel: 'baseline.json',`,
      `  candidate: JSON.parse(readFileSync('baseline.json', 'utf8')),`,
      `  parse: (text) => JSON.parse(text),`,
      `  compare: (b, c) => (c.n > b.n ? [\`n \${b.n} -> \${c.n}\`] : []),`,
      `})`,
      `if (r.messages.length) process.stderr.write(r.messages.join('\\n') + '\\n')`,
      `process.stdout.write('checked\\n')`,
      `process.exitCode = r.exitCode`,
    ].join('\n'),
  )

  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    ['#!/bin/sh', 'while [ "$1" != -- ]; do shift; done', 'shift 2', 'exec sh -c "$*"', ''].join(
      '\n',
    ),
  )
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift',
      `exec cp "\${1#${NODE}:}" "\${2#${NODE}:}"`,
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
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_TSC_CACHE_FILE: join(dir, 'no-tsc-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
    KOVO_MANIFEST_BL_CHECK_CMD: JSON.stringify([process.execPath, check]),
    KOVO_GATE_BASE_REF: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_CONTRACT_BASE
  delete env.KOVO_MERGE_STREAM_BASE
  delete env.KOVO_POOL_OFF
  delete env.CI

  const driver = join(dir, 'driver.mts')
  writeFileSync(
    driver,
    [
      `const m = await import(${JSON.stringify(lib('merge-train-manifest-conflict.mts'))})`,
      `const row = m.generatedJsonRegenCommands(process.env).find(r => r.path === 'scripts/bl-heuristic-baseline.json')`,
      `const say = line => void process.stderr.write(line + '\\n')`,
      `const out = m.runGeneratedJsonCheck(row, ${JSON.stringify(local)}, process.env, say)`,
      `process.stdout.write(JSON.stringify(out) + '\\n')`,
    ].join('\n'),
  )
  const run = (over: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync(process.execPath, [driver], {
      cwd: local,
      env: { ...env, ...over },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as {
      kind: string
      detail?: string
      exit?: { kind: string; code?: number }
    }
    return { out, stderr: r.stderr }
  }
  return { run, mainSha }
}

test('offloaded row check compares against the caller base, not the snapshot: a raised baseline is exit 1', t => {
  const { run, mainSha } = sandbox(t, 2)
  const { out, stderr } = run()
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed', JSON.stringify(out))
  assert.deepEqual(out.exit, { kind: 'exited', code: 1 })
  // The tool's own stderr (not the transport's JSON or the attest line) names the cause.
  assert.match(out.detail ?? '', new RegExp(`stderr: baseline raised above ${mainSha}: n 1 -> 2`))
  assert.doesNotMatch(out.detail ?? '', /KOVO_ROW_TOOL_EXIT_/)
})

test('clean twin: the same offloaded check passes on an unraised baseline', t => {
  const { out } = sandbox(t, 1).run()
  assert.deepEqual(out, { kind: 'passed' })
})

test('a gate base that does not resolve here stays a setup fault on the remote: the tool never runs, never a pass', t => {
  const { out, stderr } = sandbox(t, 1).run({ KOVO_GATE_BASE_REF: 'no-such-base' })
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed')
  assert.deepEqual(out.exit, { kind: 'exited', code: 75 })
  assert.match(
    out.detail ?? '',
    /gate base unresolved: KOVO_GATE_BASE_REF no-such-base does not resolve/,
  )
  assert.doesNotMatch(out.detail ?? '', /checked/)
})

test('generated-reset ledger line keeps every line of a reason (the stderr tail after the exit)', () => {
  const line = formatGeneratedResetFailedLine(
    'x.json',
    'no_verdict: x check: exited 2\nbase unreadable\n',
  )
  assert.equal(
    line,
    'GENERATED_RESET_FAILED path=x.json reason=no_verdict: x check: exited 2 | base unreadable',
  )
})
