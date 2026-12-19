/**
 * TARGET_SYNC conflict resolver remote placement: the resolver child inherits the parent's `--pool` (never a
 * hardcoded `--pool local`, which exits pool_unavailable on a registry with `local` disabled) and ships the
 * upstream sha it must `git merge` through the remote in.bundle via `--extra-ref`. The real-process case spawns
 * the actual `kovo-dispatch.mjs` resolver child (`--dry-run` plan) through `spawnResolverDispatch` against a
 * hermetic temp repo whose compute pool disables `local`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  resolverArgv,
  resolveTargetSyncConflict,
  spawnResolverDispatch,
  syncTargetBranch,
  type ResolverRequest,
} from '../scripts/lib/kovo-dispatch-target-branch.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const SHA = 'a'.repeat(40)

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}
const flagValues = (argv: string[], flag: string) =>
  argv.flatMap((a, i) => (a === flag ? [argv[i + 1]] : []))

/** agents/int and main both rewrote README.md (TARGET_SYNC conflicts); HEAD carries scripts/kovo-dispatch.mjs. */
function conflictedRepo() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-tsync-remote-')))
  tmpRoots.push(home)
  const repo = join(home, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  sh(repo, 'init', '-q', '-b', 'main')
  const commit = (file: string, text: string) => {
    writeFileSync(join(repo, file), text)
    sh(repo, 'add', file)
    sh(repo, 'commit', '-q', '-m', `edit ${file}`)
  }
  // selfInHead: a remote worktree at the target tip must carry the dispatcher, else placement pins local.
  commit('scripts/kovo-dispatch.mjs', '// placeholder\n')
  commit('README.md', 'x\n')
  sh(repo, 'checkout', '-q', '-b', 'agents/int')
  commit('README.md', 'int\n')
  sh(repo, 'checkout', '-q', 'main')
  commit('README.md', 'main\n')
  const scratchRoot = join(home, 'scratch')
  mkdirSync(scratchRoot)
  const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot })
  assert.equal(s.status, 'conflict', JSON.stringify(s))
  if (s.status !== 'conflict') throw new Error('unreachable')
  return { home, repo, scratchRoot, conflict: s }
}

describe('target-sync resolver placement', () => {
  it('resolverArgv inherits the parent pool and ships the upstream sha as an extra ref', () => {
    const base = {
      script: 'k.mjs',
      ref: 'agents/int',
      stream: 's',
      briefPath: 'b.md',
      allowKernel: false,
    }
    for (const pool of ['auto', 'remote', 'local'] as const) {
      const argv = resolverArgv({ ...base, pool, upstreamSha: SHA })
      assert.deepEqual(flagValues(argv, '--pool'), [pool])
      assert.deepEqual(flagValues(argv, '--extra-ref'), [SHA])
    }
  })

  it('resolveTargetSyncConflict forwards pool=auto and the conflict upstream sha', async () => {
    const { repo, scratchRoot, conflict } = conflictedRepo()
    const seen: ResolverRequest[] = []
    const out = await resolveTargetSyncConflict({
      conflict,
      ref: 'agents/int',
      repoRoot: repo,
      script: KOVO_DISPATCH,
      scratchRoot,
      pool: 'auto',
      run: async req => (seen.push(req), { exit: 0 }),
      resync: async () => ({ ok: true, status: 'merged', sha: SHA, line: 'synced' }),
      say: () => {},
    })
    assert.equal(out.ok, true)
    assert.equal(seen.length, 1)
    assert.ok(!flagValues(seen[0].argv, '--pool').includes('local'))
    assert.deepEqual(flagValues(seen[0].argv, '--extra-ref'), [conflict.upstream.sha])
  })

  it('real resolver child plans remote placement with the upstream sha in the bundle when local is disabled', async () => {
    const { home, repo, scratchRoot, conflict } = conflictedRepo()
    const chunks: string[] = []
    const env: NodeJS.ProcessEnv = {
      PATH: [dirname(process.execPath), process.env.PATH].join(':'),
      HOME: home,
      KOVO_TMPDIR: join(home, 'kovo-tmp'),
      KOVO_STATE_DIR: join(home, 'state'),
      KOVO_COMPUTE_POOL: JSON.stringify([
        { name: 'local', disabled: true },
        { name: 'kovo-worker-1' },
      ]),
      KOVO_POOL_OFF: '',
      KOVO_POOL_LEASES_OFF: '1',
      KOVO_WORKER_REGISTRY: '0',
      KOVO_CYBER_ENV_FILE: join(home, 'no-cyber.env'),
    }
    const real = spawnResolverDispatch({ cwd: repo, env, write: c => chunks.push(c) })
    const out = await resolveTargetSyncConflict({
      conflict,
      ref: 'agents/int',
      repoRoot: repo,
      script: KOVO_DISPATCH,
      scratchRoot,
      pool: 'auto',
      // The real child, plan only: no worker spawns, no ssh.
      run: req => real({ ...req, argv: [...req.argv, '--dry-run'] }),
      resync: async () => ({ ok: true, status: 'merged', sha: SHA, line: 'synced' }),
      say: () => {},
    })
    const text = chunks.join('')
    assert.equal(out.ok, true, `${out.line}\n${text}`)
    const plan = JSON.parse(text.slice(text.indexOf('{'), text.lastIndexOf('}') + 1))
    const job = plan.jobs?.[0] ?? plan
    assert.notEqual(job.placement.pool, 'local', text)
    assert.equal(job.placement.pinnedLocal, null, text)
    assert.ok(job.placement.candidates.includes('remote'), text)
    assert.deepEqual(job.remote.ship.extraRefs, [conflict.upstream.sha])
    assert.deepEqual(job.runBatchJob.remoteExtraRefs, [conflict.upstream.sha])
  })
})
