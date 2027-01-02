/**
 * A worker is sent only the commits it lacks. Its HEAD is the bundle's prerequisite whether or not it is an ancestor
 * of the commit we send, and every ref the worker fetches is in the bundle.
 *
 * Real repositories and the real remote scripts; only `ssh` and `scp` are stand-ins that run and copy on this machine.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runRemoteCommand } from '../scripts/lib/pool-exec-remote.mts'
import { runRemoteGate } from '../scripts/lib/pool-remote-gate.mts'
import { runRemoteJob } from '../scripts/lib/pool-remote-job.mts'

const HOST = 'kovo-worker-1'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** A repository with one shared commit, and the worker's clone of it. */
function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ship-missing-')))
  roots.push(root)
  const local = join(root, 'local')
  const home = join(root, 'remote-home')
  const remote = join(home, 'repo')
  const bin = join(root, 'bin')
  const sent = join(root, 'sent.bundle')
  for (const d of [local, home, bin]) mkdirSync(d)
  const git = (repo: string, ...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  /** Commit `<name>.txt` on top of `parent`, leaving `repo` detached there. */
  const commit = (repo: string, name: string, parent?: string) => {
    if (parent) git(repo, 'checkout', '-q', '--detach', parent)
    writeFileSync(join(repo, `${name}.txt`), `${name}\n`)
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', name)
    return git(repo, 'rev-parse', 'HEAD')
  }
  git(local, 'init', '-q', '-b', 'main')
  const root0 = commit(local, 'root')
  const shared = commit(local, 'shared')
  git(root, 'clone', '-q', local, remote)

  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const remoteEnv = `HOME='${home}' KOVO_TMPDIR='${join(home, 'rtmp')}'`
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash\n${argLoop}\nshift\n${remoteEnv} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash\n${argLoop}\ncase "$2" in *in.bundle) cp "$1" '${sent}' ;; esac\ncp "\${1#*:}" "\${2#*:}"\n`,
  )
  for (const f of ['ssh', 'scp']) chmodSync(join(bin, f), 0o755)

  let log = ''
  const io = {
    host: HOST,
    repoDir: local,
    remoteRepoDir: remote,
    env: {
      ...process.env,
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_SCP_BIN: join(bin, 'scp'),
      KOVO_CACHE_DIR: join(root, 'cache'),
      KOVO_COMPUTE_POOL: `local,${HOST}`,
    },
    stdout: { write: (c: unknown) => ((log += String(c)), true) },
    stderr: { write: (c: unknown) => ((log += String(c)), true) },
  }
  /** What the bundle says it needs and carries (its header: `-<sha> …` and `<sha> <ref>`). */
  const header = () => {
    const text = readFileSync(sent, 'latin1')
    const lines = text.slice(0, text.indexOf('\n\n')).split('\n')
    return {
      needs: lines.filter(l => l.startsWith('-')).map(l => l.slice(1).split(' ')[0]),
      tips: lines.filter(l => /^[0-9a-f]{40} /.test(l)).map(l => l.split(' ')[0]),
    }
  }
  return {
    local,
    remote,
    root0,
    shared,
    io,
    git,
    commit,
    header,
    log: () => log,
    wasSent: () => existsSync(sent),
    /** The worker's HEAD moves to `sha`, a commit of `local`. */
    workerAt: (sha: string) => {
      git(remote, 'fetch', '-q', local, `+${sha}:refs/heads/synced`)
      git(remote, 'checkout', '-q', '--detach', sha)
    },
  }
}
type Fixture = ReturnType<typeof fixture>
type Outcome = { readonly exitCode?: number | null } | null

/** The command ran on the worker and succeeded, after a transfer of this kind. */
function assertRan(f: Fixture, res: Outcome, bundleMode: 'none' | 'incremental' | 'full') {
  assert.equal(res?.exitCode, 0, f.log())
  assert.equal(res && 'bundleMode' in res ? res.bundleMode : undefined, bundleMode)
}

/** Each caller runs `cmd` in the worker's checkout of `sha`. */
const callers: Record<string, (f: Fixture, sha: string, cmd: string) => Promise<Outcome>> = {
  'pool-exec': (f, sha, cmd) => {
    f.git(f.local, 'checkout', '-q', '--detach', sha)
    return runRemoteCommand({
      ...f.io,
      jobKind: 'generic',
      commandArgs: [cmd],
      shipDirty: false,
      sshTimeoutMs: 5000,
    })
  },
  'remote job': (f, sha, cmd) => runRemoteJob({ ...f.io, baseRef: sha, cmd }),
}

for (const [name, run] of Object.entries(callers)) {
  describe(`${name} sends only what the worker lacks`, () => {
    it('both sides moved on from a shared commit: incremental, and it arrives', async () => {
      const f = fixture()
      f.workerAt(f.commit(f.local, 'worker-only', f.shared))
      const sha = f.commit(f.local, 'job', f.shared)
      const res = await run(f, sha, 'cat shared.txt job.txt')
      assertRan(f, res, 'incremental')
      assert.deepEqual(f.header(), { needs: [f.shared], tips: [sha] })
      assert.match(f.log(), /shared\njob\n/)
      assert.match(f.log(), new RegExp(`bundle cache @${HOST}: status=\\w+ mode=incremental `))
    })

    it("a worker's HEAD unknown here: full, and it arrives", async () => {
      const f = fixture()
      f.commit(f.remote, 'never-pushed')
      const sha = f.commit(f.local, 'job', f.shared)
      const res = await run(f, sha, 'cat shared.txt job.txt')
      assertRan(f, res, 'full')
      assert.deepEqual(f.header(), { needs: [], tips: [sha] })
      assert.match(f.log(), new RegExp(`bundle cache @${HOST}: status=\\w+ mode=full `))
    })
  })
}

describe('a bundle with more than one ref', () => {
  it('a gate base that the worker lacks arrives with the commit', async () => {
    const f = fixture()
    f.workerAt(f.commit(f.local, 'worker-only', f.shared))
    const base = f.commit(f.local, 'base', f.shared)
    const sha = f.commit(f.local, 'job', f.shared)
    const res = await runRemoteGate({
      ...f.io,
      sha,
      baseSha: base,
      gateCmd: `cat job.txt && git show ${base}:base.txt`,
    })
    assertRan(f, res, 'incremental')
    assert.deepEqual(f.header().needs, [f.shared])
    assert.deepEqual(f.header().tips.sort(), [sha, base].sort())
    assert.match(f.log(), /job\nbase\n/)
  })

  it("an extra ref arrives; one in the worker's HEAD is left out", async () => {
    const f = fixture()
    const onWorker = f.commit(f.local, 'worker-only', f.shared)
    f.workerAt(f.commit(f.local, 'worker-tip', onWorker))
    const extra = f.commit(f.local, 'extra', f.shared)
    const sha = f.commit(f.local, 'job', f.shared)
    const res = await runRemoteJob({
      ...f.io,
      baseRef: sha,
      extraRefs: [extra, onWorker],
      cmd: `cat job.txt && git show ${extra}:extra.txt ${onWorker}:worker-only.txt`,
    })
    assertRan(f, res, 'incremental')
    assert.deepEqual(f.header().needs, [f.shared])
    assert.deepEqual(f.header().tips.sort(), [sha, extra].sort())
    assert.match(f.log(), /job\nextra\nworker-only\n/)
  })

  it("the worker's HEAD already reaches the commit: only that commit and the extra one are sent", async () => {
    const f = fixture()
    f.workerAt(f.commit(f.local, 'worker-only', f.shared))
    const extra = f.commit(f.local, 'extra', f.root0)
    const res = await runRemoteJob({
      ...f.io,
      baseRef: f.shared,
      extraRefs: [extra],
      cmd: `cat shared.txt && git show ${extra}:extra.txt`,
    })
    assertRan(f, res, 'incremental')
    assert.deepEqual(f.header().needs, [f.root0])
    assert.deepEqual(f.header().tips.sort(), [f.shared, extra].sort())
    assert.match(f.log(), /shared\nextra\n/)
  })

  it("the worker's HEAD already reaches the commit: one without a parent comes in a full bundle", async () => {
    const f = fixture()
    const extra = f.commit(f.local, 'extra', f.root0)
    const res = await runRemoteJob({
      ...f.io,
      baseRef: f.root0,
      extraRefs: [extra],
      cmd: `cat root.txt && git show ${extra}:extra.txt`,
    })
    assertRan(f, res, 'full')
    assert.deepEqual(f.header().tips.sort(), [f.root0, extra].sort())
    assert.match(f.log(), /root\nextra\n/)
  })

  it('nothing is sent when the worker has the commit', async () => {
    const f = fixture()
    const res = await runRemoteJob({ ...f.io, baseRef: f.shared, cmd: 'cat shared.txt' })
    assertRan(f, res, 'none')
    assert.equal(f.wasSent(), false)
  })
})
