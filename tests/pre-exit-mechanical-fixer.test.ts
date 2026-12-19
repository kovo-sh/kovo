/**
 * Pre-exit mechanical fixer (scripts/lib/pre-exit-mechanical-fixer.mts) + `--extra-ref` remote bundle transport
 * (kovo-dispatch -> run-batch -> pool-scheduler remote-exec). Failure classes: ~25% of implement retries were a
 * missing `Fixes:` trailer, a ticket-prefixed test filename, or a remote worker unable to resolve a local-only ref
 * (`fatal: Not a valid object name`).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatPreExitMechanicalFix,
  runPreExitMechanicalFixer,
  type PreExitMechAction,
} from '../scripts/lib/pre-exit-mechanical-fixer.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(ROOT, rel)).href)) as Record<string, any>
const { normalizeJob, parseDispatchArgs } = await load('scripts/kovo-dispatch.mjs')
const { buildRemoteExecArgs, resolveRemoteBundleConfig } = await load('scripts/run-batch.mjs')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix = 'kovo-pre-exit-'): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()
function write(repo: string, rel: string, text: string) {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), text)
}
function commitAll(repo: string, msg: string) {
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', msg)
  return git(repo, 'rev-parse', 'HEAD')
}

/** A minimal checkout: kernel manifest (src/kern.ts) and a base commit. */
function repoFixture() {
  const repo = join(tmp(), 'wt')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t')
  git(repo, 'config', 'core.hooksPath', '/dev/null')
  write(
    repo,
    'scripts/kernel-manifest.json',
    JSON.stringify({ version: 1, files: ['src/kern.ts'] }),
  )
  write(repo, 'src/kern.ts', 'export const k = 1\n')
  write(repo, 'tests/existing.test.ts', 'export {}\n')
  return { repo, base: commitAll(repo, 'base') }
}
const find = <K extends PreExitMechAction['kind']>(as: PreExitMechAction[], kind: K) =>
  as.find((a): a is Extract<PreExitMechAction, { kind: K }> => a.kind === kind)

describe('pre-exit mechanical fixer: Fixes: provenance report', () => {
  it('a kernel commit without a Fixes: trailer is reported, never stamped: HEAD untouched', () => {
    const { repo, base } = repoFixture()
    write(repo, 'src/kern.ts', 'export const k = 3\n')
    const before = commitAll(repo, 'feat: kernel tweak')
    const r = runPreExitMechanicalFixer({ worktree: repo, base })
    const needed = find(r.actions, 'fixes_needed')
    assert.ok(needed, JSON.stringify(r.actions))
    assert.deepEqual(needed.commits, [before.slice(0, 12)])
    assert.match(
      needed.reason,
      /missing_fixes_trailer: .*touches 1 confirmation-kernel file\(s\): src\/kern\.ts/,
    )
    assert.equal(r.headAfter, before)
    assert.match(r.repairBrief ?? '', /Fixes: provenance fails on .*ticket trailer/)
    const lines = formatPreExitMechanicalFix(r)
    assert.ok(
      lines.some(l => /^PRE_EXIT_MECH_FIX action=fixes_needed commits=/.test(l)),
      lines.join('\n'),
    )
  })

  it('a well-formed Fixes: ticket passes; a malformed one is reported', () => {
    const { repo, base } = repoFixture()
    write(repo, 'src/kern.ts', 'export const k = 2\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'feat: kernel tweak\n\nFixes: FOO-BAR')
    const ok = runPreExitMechanicalFixer({ worktree: repo, base })
    assert.equal(find(ok.actions, 'fixes_needed'), undefined, JSON.stringify(ok.actions))
    write(repo, 'src/kern.ts', 'export const k = 4\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'feat: kernel tweak again\n\nFixes: typo')
    const bad = runPreExitMechanicalFixer({ worktree: repo, base })
    assert.match(find(bad.actions, 'fixes_needed')?.reason ?? '', /malformed_fixes_id: .*: typo/)
  })

  it('clean twin: a non-kernel commit needs no Fixes: and stays byte-identical', () => {
    const { repo, base } = repoFixture()
    write(repo, 'src/other.ts', 'export const o = 1\n')
    const before = commitAll(repo, 'feat: other')
    const r = runPreExitMechanicalFixer({ worktree: repo, base })
    assert.equal(find(r.actions, 'fixes_needed'), undefined)
    assert.equal(r.headAfter, before)
  })

  it('a plans/ doc never resolves a Fixes: ID: the kernel commit still needs its own trailer', () => {
    const { repo, base } = repoFixture()
    write(repo, 'plans/FOO-BAR.md', '# FOO-BAR\n')
    write(repo, 'src/kern.ts', 'export const k = 5\n')
    const before = commitAll(repo, 'feat: kernel tweak with plan doc')
    const r = runPreExitMechanicalFixer({ worktree: repo, base })
    const provenanceFailed = r.actions.filter(
      a => a.kind === 'check_failed' && a.check === 'fix-provenance',
    )
    assert.deepEqual(provenanceFailed, [], JSON.stringify(r.actions))
    assert.match(find(r.actions, 'fixes_needed')?.reason ?? '', /missing_fixes_trailer/)
    assert.equal(r.headAfter, before)
  })
})

describe('pre-exit mechanical fixer: ticket-prefixed test filenames', () => {
  it('renames an unreferenced tests/c65-foo.test.ts to tests/foo.test.ts and folds it into HEAD', () => {
    const { repo, base } = repoFixture()
    write(repo, 'tests/c65-foo.test.ts', "import 'node:test'\n")
    write(repo, 'tests/kernel-c65-baz.test.ts', "import 'node:test'\n")
    const before = commitAll(repo, 'test: foo')
    const r = runPreExitMechanicalFixer({ worktree: repo, base })
    const renamed = r.actions.filter(a => a.kind === 'test_renamed')
    assert.deepEqual(
      renamed.map(a => a.kind === 'test_renamed' && [a.from, a.to]),
      [
        ['tests/c65-foo.test.ts', 'tests/foo.test.ts'],
        ['tests/kernel-c65-baz.test.ts', 'tests/kernel-baz.test.ts'],
      ],
    )
    assert.notEqual(r.headAfter, before)
    assert.equal(git(repo, 'rev-parse', 'HEAD~1'), base, 'amended in place, no extra commit')
    const files = git(repo, 'show', '--name-only', '--format=', 'HEAD').split('\n').sort()
    assert.deepEqual(files, ['tests/foo.test.ts', 'tests/kernel-baz.test.ts'])
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('a referenced ticket-prefixed test is reported with its exact rename, never moved', () => {
    const { repo, base } = repoFixture()
    write(repo, 'tests/c66-bar.test.ts', "import 'node:test'\n")
    write(repo, 'scripts/test-list.txt', 'tests/c66-bar.test.ts\n')
    const before = commitAll(repo, 'test: bar')
    const r = runPreExitMechanicalFixer({ worktree: repo, base })
    const needed = find(r.actions, 'test_rename_needed')
    assert.ok(needed, JSON.stringify(r.actions))
    assert.equal(needed.to, 'tests/bar.test.ts')
    assert.match(needed.reason, /referenced by scripts\/test-list\.txt/)
    assert.equal(r.headAfter, before)
    assert.ok(existsSync(join(repo, 'tests/c66-bar.test.ts')))
    assert.match(r.repairBrief ?? '', /Rename tests\/c66-bar\.test\.ts -> tests\/bar\.test\.ts/)
  })

  it('summarises the worktree check scripts (unwired keys, missing Contract-change IDs) for the repair brief', () => {
    const { repo, base } = repoFixture()
    const unwired = { ok: false, newUnwiredExports: [{ key: 'src/server/a.ts::b' }], newCycles: [] }
    const contract = { ok: false, committed: { ok: false, missingTrailerIds: ['FOO_BUDGET'] } }
    write(
      repo,
      'scripts/check-unwired.ts',
      `console.log(${JSON.stringify(JSON.stringify(unwired))}); process.exitCode = 1\n`,
    )
    write(
      repo,
      'scripts/check-contract-change.ts',
      `console.log(${JSON.stringify(JSON.stringify(contract))})\n`,
    )
    commitAll(repo, 'chore: checks')
    const r = runPreExitMechanicalFixer({ worktree: repo, base })
    assert.deepEqual(find(r.actions, 'unwired_exports')?.keys, ['src/server/a.ts::b'])
    assert.deepEqual(find(r.actions, 'contract_change_missing')?.ids, ['FOO_BUDGET'])
    assert.match(r.repairBrief ?? '', /wire or un-export src\/server\/a\.ts::b/)
    assert.match(r.repairBrief ?? '', /Contract-change: <ID>` trailers for FOO_BUDGET/)
    assert.ok(formatPreExitMechanicalFix(r).includes('PRE_EXIT_MECH_FIX action=repair_brief'))
  })
})

describe('--extra-ref: kovo-dispatch -> run-batch -> pool-scheduler remote-exec bundle', () => {
  it('parses repeatable --extra-ref and DAG "extraRef", rejecting option-like / range refs', () => {
    const dir = tmp()
    const prompt = join(dir, 'p.md')
    writeFileSync(prompt, 'brief\n')
    const base = ['--stream', 's', '--prompt-file', prompt]
    const opts = parseDispatchArgs(
      [...base, '--extra-ref', 'agents/side', '--extra-ref', 'refs/tags/v1'],
      { cwd: dir },
    )
    assert.deepEqual(opts.jobs[0].extraRef, ['agents/side', 'refs/tags/v1'])
    assert.deepEqual(
      normalizeJob({ stream: 's', promptFile: prompt, extraRef: 'agents/x' }).extraRef,
      ['agents/x'],
    )
    assert.throws(
      () => parseDispatchArgs([...base, '--extra-ref', '--upload-pack=x'], { cwd: dir }),
      /invalid extra ref/,
    )
    assert.throws(
      () => normalizeJob({ stream: 's', promptFile: prompt, extraRef: ['main..HEAD'] }),
      /invalid extra ref/,
    )
  })

  it('run-batch forwards remoteExtraRefs as --extra-ref remote-exec args', () => {
    const job = {
      name: 'j',
      cmd: 'true',
      remoteBundle: true,
      remoteExtraRefs: ['agents/side', 'deadbeef'],
    }
    const args = buildRemoteExecArgs(job, { name: 'kovo-worker-1' }, resolveRemoteBundleConfig(job))
    const i = args.indexOf('--extra-ref')
    assert.deepEqual(args.slice(i, i + 4), [
      '--extra-ref',
      'agents/side',
      '--extra-ref',
      'deadbeef',
    ])
    const plain = { name: 'k', cmd: 'true', remoteBundle: true }
    assert.ok(
      !buildRemoteExecArgs(plain, { name: 'n' }, resolveRemoteBundleConfig(plain)).includes(
        '--extra-ref',
      ),
    )
  })

  it('pool-scheduler refuses --extra-ref outside remote-exec (real process)', () => {
    const r = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/pool-scheduler.mjs'), 'status', '--extra-ref', 'agents/x'],
      {
        encoding: 'utf8',
      },
    )
    assert.notEqual(r.status, 0)
    assert.match(r.stderr, /--extra-ref applies to remote-exec only/)
  })

  /** Local repo + a clone as the fake node checkout; `agents/side` exists only locally (created after the clone). */
  function remoteFixture() {
    const root = tmp()
    const local = join(root, 'local')
    mkdirSync(local)
    git(local, 'init', '-q', '-b', 'main')
    git(local, 'config', 'user.name', 't')
    git(local, 'config', 'user.email', 't@t')
    git(local, 'config', 'core.hooksPath', '/dev/null')
    write(local, 'README.md', 'x\n')
    commitAll(local, 'init')
    const remoteHome = join(root, 'remote-home')
    mkdirSync(remoteHome)
    execFileSync('git', ['clone', '-q', local, join(remoteHome, 'repo')])
    git(local, 'checkout', '-q', '-b', 'agents/side')
    write(local, 'side.txt', 'side\n')
    const side = commitAll(local, 'side')
    git(local, 'checkout', '-q', 'main')
    // PATH-style ssh / scp shims: ssh runs the remote command locally (stdin passed through, HOME pinned).
    const bin = join(root, 'bin')
    mkdirSync(bin)
    const argLoop =
      'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
    const remoteEnv = `HOME=${JSON.stringify(remoteHome)} KOVO_TMPDIR=${JSON.stringify(join(remoteHome, 'rtmp'))}`
    writeFileSync(
      join(bin, 'ssh'),
      `#!/usr/bin/env bash\n${argLoop}\nshift\n${remoteEnv} exec /bin/sh -c "$*"\n`,
    )
    writeFileSync(join(bin, 'scp'), `#!/usr/bin/env bash\n${argLoop}\ncp "\${1#*:}" "\${2#*:}"\n`)
    chmodSync(join(bin, 'ssh'), 0o755)
    chmodSync(join(bin, 'scp'), 0o755)
    return { root, local, remoteHome, side, ssh: join(bin, 'ssh'), scp: join(bin, 'scp') }
  }

  function remoteExec(f: ReturnType<typeof remoteFixture>, extra: string[], cmd: string) {
    const env = {
      ...process.env,
      KOVO_SSH_BIN: f.ssh,
      KOVO_SCP_BIN: f.scp,
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
      KOVO_TMPDIR: join(f.root, 'local-tmp'),
    }
    const args = [
      '--host',
      'kovo-worker-1',
      '--repo',
      f.local,
      '--remote-repo',
      join(f.remoteHome, 'repo'),
    ]
    return spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/pool-scheduler.mjs'),
        'remote-exec',
        ...args,
        ...extra,
        '--job-name',
        'x',
        '--cmd',
        cmd,
      ],
      { env, encoding: 'utf8' },
    )
  }

  it('ships a local-only ref inside in.bundle so the remote job can cherry-pick it (clean twin fails)', () => {
    const f = remoteFixture()
    const probe = (sha: string) => `git cat-file -t ${sha} && echo "extra=$KOVO_EXTRA_REFS"`
    const without = remoteExec(f, [], probe(f.side))
    assert.notEqual(
      without.status,
      0,
      'without --extra-ref the remote cannot resolve the local-only commit',
    )
    const shipped = remoteExec(f, ['--extra-ref', 'agents/side'], probe(f.side))
    assert.equal(shipped.status, 0, shipped.stderr)
    assert.match(shipped.stdout, /^commit$/m)
    assert.match(shipped.stdout, new RegExp(`^extra=agents/side=${f.side}$`, 'm'))
    const leftover = git(join(f.remoteHome, 'repo'), 'for-each-ref', 'refs/kovo-transfer')
    assert.equal(leftover, '', 'the per-run extra transfer refs are cleaned up')
  })
})
