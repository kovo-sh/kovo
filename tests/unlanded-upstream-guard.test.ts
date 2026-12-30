/**
 * Code of an upstream that has not landed never reaches main inside another branch (unlanded-upstream-guard.mts),
 * through each landing route by its real entry point: merge-batch.mjs, merge-stream.sh (single and --train) and the
 * force-land verb. Real git repos; only the gate command is `true`. Each history is built once and copied per case.
 * merge-stream.sh always runs as an async child, so independent cases overlap. merge-batch and force-land are real
 * processes once per exit code; the other cases call the same entry in this one, as loading either costs ~1 CPU-s.
 */
import assert from 'node:assert/strict'
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { rebaseStreamOntoMain } from '../scripts/lib/kovo-dispatch-auto-repair.mts'
import { plainGit, writeEarlyStart } from '../scripts/lib/kovo-dispatch-dag-early-record.mts'
import { cli as queueCli } from '../scripts/lib/merge-train-queue-cli.mts'
import { enqueueBranch } from '../scripts/lib/merge-train-queue-store.mts'
import ts from 'typescript-v6'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/landing-routes-check-unlanded-upstreams.mts'
import { fixture, gitPort, type Fixture } from './helpers/dag-early-start-fixture.ts'
import { forceLandFixture, X } from './helpers/force-land-fixture.ts'
import { mergeBatchMain } from './helpers/merge-batch-cli.ts'
import { exactEnv, runCliInProcess } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

// Read once: a CLI running in this process swaps TMPDIR for its own case's.
const TMP = tmpdir()
const UP = 'agents/up'
const B = 'agents/down'
const script = (rel: string) => fileURLToPath(new URL(`../scripts/${rel}`, import.meta.url))
const REFUSED = /UNLANDED_UPSTREAM branch=\S+ upstream=agents\/up(?:-r2)?@[0-9a-f]{12} .*fix: /

type Files = Record<string, string>
/** The early-start fixture with a kernel manifest the real review lane can read. */
function repoFixture() {
  const f = fixture()
  const manifest = '{"version":1,"files":["src/server/kernel/k.ts"]}\n'
  const files = {
    'scripts/kernel-manifest.json': manifest,
    'src/server/kernel/k.ts': 'export {}\n',
  }
  return { ...f, base: f.put(f.repo, files, 'kernel manifest') }
}
const UPS: readonly Files[] = [{ 'docs/up.md': 'up\n' }, { 'docs/up2.md': 'up2\n' }]

/** `down` started on the unlanded `up` (one commit per entry of `ups`) and committed its own change. */
function buildStarted(ups: readonly Files[], up: string) {
  const f = repoFixture()
  const git = (...args: string[]) => f.git(f.repo, ...args)
  const wtUp = join(f.root, 'wt/up')
  git('worktree', 'add', '-q', '-b', up, wtUp, f.base)
  let upSha = ''
  ups.forEach((files, i) => (upSha = f.put(wtUp, files, `up ${i}`)))
  const upstreams = [{ id: 'up', branch: up, sha: upSha }]
  const made = writeEarlyStart(gitPort(f), f.repo, { branch: B, composed: upSha, upstreams })
  assert.ok(made.kind === 'recorded')
  const wt = join(f.root, 'wt/down')
  git('worktree', 'add', '-q', '-b', B, wt, made.startBase)
  f.put(wt, { 'docs/down.md': 'down\n' }, 'down')
  return { f, upSha, startBase: made.startBase }
}

const copies: string[] = []
after(() => copies.forEach(r => rmSync(r, { recursive: true, force: true })))

/** An independent copy of `from`: its own repo, worktrees, home, state and tmp dirs. */
function copyFixture(from: Fixture): Fixture {
  const root = realpathSync(mkdtempSync(join(TMP, 'kovo-unlanded-')))
  copies.push(root)
  cpSync(from.root, root, { recursive: true, verbatimSymlinks: true })
  const moved = (text: string) => text.replaceAll(from.root, root)
  const env = Object.fromEntries(Object.entries(from.env).map(([k, v]) => [k, moved(v)]))
  const repo = moved(from.repo)
  // A linked worktree and its repo name each other by absolute path.
  const links = join(repo, '.git/worktrees')
  const trees = readdirSync(links).map(name => {
    const gitdir = join(links, name, 'gitdir')
    const dotGit = moved(readFileSync(gitdir, 'utf8'))
    writeFileSync(gitdir, dotGit)
    writeFileSync(dotGit.trim(), moved(readFileSync(dotGit.trim(), 'utf8')))
    return join(dotGit.trim(), '..')
  })
  // The index caches inodes and ctimes, which the copy changed.
  for (const tree of [repo, ...trees]) from.git(tree, 'update-index', '-q', '--refresh')
  return { ...from, root, env, repo }
}

const templates = new Map<string, ReturnType<typeof buildStarted>>()
/** A case's own copy of the `buildStarted` history, which is built once per test process. */
function started(ups = UPS, up = UP) {
  const key = JSON.stringify([ups, up])
  const template = templates.get(key) ?? buildStarted(ups, up)
  templates.set(key, template)
  const f = { ...copyFixture(template.f), base: template.f.base }
  const git = (...args: string[]) => f.git(f.repo, ...args)
  /** A branch in its own worktree, at `at`. */
  const branch = (name: string, at: string) => {
    const dir = join(f.root, 'wt', name.replace('/', '-'))
    git('worktree', 'add', '-q', '-b', name, dir, at)
    return dir
  }
  const moveMain = () => f.put(f.repo, { 'docs/moved.md': 'moved\n' }, 'main moved')
  const wt = join(f.root, 'wt/down')
  const wtUp = join(f.root, 'wt/up')
  return { ...template, f, git, wt, wtUp, branch, moveMain }
}

function routes(t: TestContext, f: Fixture) {
  const env = {
    ...f.env,
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_GATE_STATE_DIR: join(f.root, 'gate'),
    KOVO_MERGE_BATCH_GATE_CMD: 'true',
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_MERGE_WARM_SLOTS: '0',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_TSC_CACHE_FILE: join(f.root, 'seed.tsbuildinfo'),
  }
  const run = async (cmd: string, ...args: string[]) => {
    const r = await spawnAsync(t, cmd, args, { cwd: f.repo, env, timeout: 110_000 })
    return { code: r.status, out: `${r.stdout}\n${r.stderr}` }
  }
  const stream = (...args: string[]) =>
    run(
      'bash',
      script('merge-stream.sh'),
      ...args,
      '--skip-ci-check',
      '--skip-kernel-review',
      '--verbose',
      '--gate-cmd',
      'true',
    )
  const batchArgs = (branches: readonly string[]) => [...branches, '--remote-gate', 'off']
  return {
    batch: async (...branches: string[]) => {
      const at = { cwd: f.repo, env: exactEnv(env) }
      const r = await runCliInProcess(mergeBatchMain, batchArgs(branches), at)
      return { code: r.status, out: `${r.stdout}\n${r.stderr}` }
    },
    batchProcess: (...branches: string[]) =>
      run(process.execPath, script('merge-batch.mjs'), ...batchArgs(branches)),
    full: (branch: string) => stream(branch, '--full'),
    clearRedLock: (branch: string) => stream(branch, '--clear-red-lock'),
    train: (...branches: string[]) => stream('--train', ...branches),
  }
}
const onMain = (f: Fixture, path: string) =>
  plainGit(f.repo, ['cat-file', '-e', `main:${path}`]).code === 0

type Land = () => Promise<{ code: number | null; out: string }>
/** Refused by `land` with the upstream and the fix named; main is untouched. Returns the output. */
async function refuses(f: Fixture, land: Land) {
  const main = f.git(f.repo, 'rev-parse', 'main')
  const r = await land()
  assert.equal(f.git(f.repo, 'rev-parse', 'main'), main, `main moved\n${r.out}`)
  assert.notEqual(r.code, 0, r.out)
  assert.match(r.out, REFUSED)
  return r.out
}
async function lands(f: Fixture, path: string, land: Land) {
  const r = await land()
  assert.equal(r.code, 0, r.out)
  assert.doesNotMatch(r.out, /UNLANDED_UPSTREAM/)
  assert.ok(onMain(f, path), `${path} is not on main\n${r.out}`)
}

describe('the three ways past', { concurrency: true }, () => {
  it('a copied and rebased retry is admitted by the queue and refused before its gate', async t => {
    const s = started()
    const wt = s.branch(`${B}-r2`, B)
    s.moveMain()
    s.f.git(wt, 'rebase', '-q', 'main')
    const ticket = { branch: `${B}-r2`, sha: s.git('rev-parse', `${B}-r2`), nonKernel: true }
    const file = join(s.f.root, 'queue', 'merge-train-queue.json')
    assert.equal(enqueueBranch(ticket, { file, env: s.f.env }).enqueued, true)
    await refuses(s.f, () => routes(t, s.f).batch(`${B}-r2`))
  })

  for (const route of ['batchProcess', 'full', 'clearRedLock', 'train'] as const)
    it(`a direct landing by ${route === 'batchProcess' ? 'batch' : route}`, async t => {
      const s = started()
      await refuses(s.f, () => routes(t, s.f)[route](B))
    })

  it('auto-repair rebases a branch that merged the early-started one', async t => {
    const s = started()
    const x = 'agents/x'
    const wt = s.branch(x, s.f.base)
    s.f.put(wt, { 'docs/x.md': 'x\n' }, 'x')
    s.f.git(wt, 'merge', '-q', '--no-ff', '-m', 'take down', B)
    s.moveMain()
    const at = { repoRoot: s.f.repo, branch: x, worktree: wt, baseSha: s.f.base, env: s.f.env }
    const v = rebaseStreamOntoMain({
      ...at,
      git: (cwd, args) => gitPort(s.f)(cwd, [...args]),
      say: () => {},
    })
    assert.equal(v.ok, true, v.note ?? '')
    await refuses(s.f, () => routes(t, s.f).batch(x))
  })

  it('the upstream squashed into one commit; the printed command drops only that', async t => {
    const s = started()
    const x = 'agents/x'
    const wt = s.branch(x, s.f.base)
    s.f.put(wt, { 'docs/x.md': 'x\n' }, 'x')
    s.f.git(wt, 'merge', '-q', '--squash', UP)
    s.f.git(wt, 'commit', '-q', '-m', 'all of up')
    s.f.put(wt, { 'docs/x2.md': 'x2\n' }, 'x2')
    const r = await routes(t, s.f).batch(x)
    assert.match(r.out, REFUSED)
    const fix = /drop its commits: (GIT_SEQUENCE_EDITOR=.* agents\/x)/.exec(r.out)![1]!
    const env = { ...s.f.env, GIT_EDITOR: 'true' }
    const done = await spawnAsync(t, 'bash', ['-c', fix], { cwd: wt, env, signal: t.signal })
    assert.equal(done.status, 0, `${fix}\n${done.stderr}`)
    await lands(s.f, 'docs/x.md', () => routes(t, s.f).batch(x))
    assert.ok(onMain(s.f, 'docs/x2.md') && !onMain(s.f, 'docs/up.md'))
  })

  it('the early-started branch itself, squashed with its own change', async t => {
    const s = started()
    s.f.git(s.wt, 'reset', '-q', '--soft', s.f.base)
    s.f.git(s.wt, 'commit', '-q', '-m', 'up and down')
    const r = await routes(t, s.f).batch(B)
    assert.match(r.out, REFUSED)
    assert.match(r.out, /not replayed onto main .*early-resolve\.mts --branch agents\/down/)
  })

  it('an unreadable record is no verdict: nothing lands and no branch is blamed', async t => {
    const s = started()
    s.git('update-ref', `refs/kovo/early-start-patches/${s.startBase}`, s.f.base)
    const main = s.git('rev-parse', 'main')
    const batch = await routes(t, s.f).batch(B)
    assert.match(batch.out, /GATE_UNAVAILABLE .*unreadable early-start record/)
    for (const route of ['clearRedLock', 'train'] as const) {
      const r = await routes(t, s.f)[route](B)
      assert.equal(r.code, 75, r.out)
    }
    assert.equal(s.git('rev-parse', 'main'), main)
  })

  it('force-land of a failed ticket that carries the upstream; the next retry of it passes', async t => {
    const f = forceLandFixture(t)
    const up = `${UP}-r2`
    const next = `${UP}-r3`
    const sha = f.head(up, { 'scripts/up.mts': 'export const up = 1\n' })
    const upstreams = [{ id: 'up', branch: up, sha }]
    const made = writeEarlyStart(plainGit, f.repo, { branch: B, composed: sha, upstreams })
    assert.ok(made.kind === 'recorded')
    f.git(f.repo, 'checkout', '-q', '-b', 'agents/copy', sha)
    f.git(f.repo, 'commit', '-q', '--amend', '-m', 'copied')
    f.git(f.repo, 'branch', next)
    f.git(f.repo, 'checkout', '-q', 'main')
    const ticket = (branch: string, at: string) => ({
      ...{ branch, sha: at, stream: branch, state: 'failed', status: 'GATE_FAILED', reason: 'x' },
      logPath: f.redLog,
      updatedAt: new Date().toISOString(),
    })
    const copy = f.git(f.repo, 'rev-parse', 'agents/copy')
    f.receipt('agents/copy', copy)
    f.receipt(next, copy)
    const entries = [ticket('agents/copy', copy), ticket(next, copy)]
    writeFileSync(
      f.queueFile,
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }),
    )
    const main = f.git(f.repo, 'rev-parse', 'main')
    const refused = f.cli('agents/copy')
    assert.equal(f.git(f.repo, 'rev-parse', 'main'), main, refused.stderr)
    assert.equal(refused.status, 1, refused.stderr)
    assert.match(refused.stderr, /FORCE_LAND_REFUSED .*reason=unlanded_upstream: /)
    assert.match(refused.stderr, REFUSED)
    const verb = [
      'force-land',
      '--repo',
      f.repo,
      '--branch',
      next,
      '--by',
      'oncall',
      '--reason',
      'r',
    ]
    const own = await runCliInProcess(argv => queueCli(argv), verb, {
      cwd: f.repo,
      env: exactEnv(f.env),
    })
    assert.equal(
      own.status,
      0,
      `the next retry of the upstream force-lands (${X} is flaky)\n${own.stderr}`,
    )
  })
})

describe('every landing route', () => {
  const rule = 'landing-routes-check-unlanded-upstreams'
  const root = fileURLToPath(new URL('..', import.meta.url))
  /** The real scripts/ tree, with `path` rewritten by `edit`. */
  const check = (path = '', edit = (s: string) => s) => {
    const ctx = createRepoContext(root)
    const read = (rel: string) => (rel === path ? edit(ctx.read(rel)) : ctx.read(rel))
    const sourceFile = (rel: string) =>
      rel === path
        ? ts.createSourceFile(rel, read(rel), ts.ScriptTarget.Latest, true)
        : ctx.sourceFile(rel)
    return invariant.check({ ...ctx, read, sourceFile })
  }
  it('calls the guard, and a route that stops calling it is named', () => {
    assert.equal(invariant.id, rule)
    assert.deepEqual(check(), [])
    for (const path of ['scripts/merge-batch.mjs', 'scripts/lib/merge-train-force-land.mts'])
      assert.match(
        check(path, s => s.replaceAll('findUnlandedUpstreams', 'other'))[0] ?? '',
        new RegExp(path),
      )
    const sh = 'scripts/merge-stream.sh'
    assert.match(
      check(sh, s => s.replaceAll('unlanded-upstream-guard.mts', 'x'))[0] ?? '',
      new RegExp(sh),
    )
  })
})

describe('what must still land', { concurrency: true }, () => {
  it('the upstream itself, also rebased and as a retry; its dependent once it landed', async t => {
    const s = started()
    const r = routes(t, s.f)
    s.moveMain()
    const wt = s.branch(`${UP}-r2`, UP)
    s.f.git(wt, 'rebase', '-q', 'main')
    await refuses(s.f, () => r.batch(B))
    await lands(s.f, 'docs/up2.md', () => r.batchProcess(`${UP}-r2`))
    // The copies landed under other shas: the dependent still holds the original upstream commits.
    await lands(s.f, 'docs/down.md', () => r.batch(B))
    // The next early start drops the record main caught up with.
    const refs = () =>
      s.git('for-each-ref', '--format=%(refname:lstrip=3)', 'refs/kovo/early-start-patches')
    assert.equal(refs(), s.startBase)
    const sha = s.f.put(s.wtUp, { 'docs/up3.md': 'up3\n' }, 'up 3')
    const upstreams = [{ id: 'up', branch: UP, sha }]
    const next = writeEarlyStart(gitPort(s.f), s.f.repo, {
      branch: 'agents/next',
      composed: sha,
      upstreams,
    })
    assert.equal(refs(), next.kind === 'recorded' ? next.startBase : next.why)
  })

  for (const route of ['batch', 'full', 'train'] as const)
    it(`the next retry of an upstream that is itself a retry, by ${route}; never a similar name`, async t => {
      const s = started(UPS, `${UP}-r2`)
      const r = routes(t, s.f)
      s.moveMain()
      const copy = (name: string) => {
        s.f.git(s.branch(name, `${UP}-r2`), 'rebase', '-q', 'main')
        return name
      }
      if (route === 'batch') {
        const similar = [`${UP}-r2-extra`, `${UP}-rx`, `${UP}-r`, `${UP}per-r3`].map(copy)
        const out = await refuses(s.f, () => r.batch(...similar))
        for (const name of similar) {
          const own = out.split('\n').filter(l => l.includes(`UNLANDED_UPSTREAM branch=${name} `))
          assert.match(own.join('\n'), REFUSED, `${name} is not refused\n${out}`)
        }
      }
      const next = copy(`${UP}-r3`)
      await lands(s.f, 'docs/up2.md', () => r[route](next))
    })

  for (const name of [`${UP}-r2`, UP, `${UP}-r1`, `${UP}-r2-r3`])
    it(`${name} when ${UP}-r2 is recorded: the commits are its own`, async t => {
      const s = started(UPS, `${UP}-r2`)
      s.moveMain()
      const wt = name === `${UP}-r2` ? s.wtUp : s.branch(name, `${UP}-r2`)
      s.f.git(wt, 'rebase', '-q', 'main')
      await lands(s.f, 'docs/up2.md', () => routes(t, s.f).batch(name))
    })

  it('a refused branch leaves the rest of its batch and train alone', async t => {
    const s = started()
    for (const n of ['a', 'b']) {
      const wt = s.branch(`agents/${n}`, s.f.base)
      s.f.put(wt, { [`docs/${n}.md`]: `${n}\n` }, n)
    }
    const batch = await routes(t, s.f).batch('agents/a', B)
    assert.match(batch.out, REFUSED)
    const train = await routes(t, s.f).train('agents/b', B)
    assert.match(train.out, REFUSED)
    assert.deepEqual(
      ['a', 'b', 'up', 'down'].map(n => onMain(s.f, `docs/${n}.md`)),
      [true, true, false, false],
    )
  })

  it('an unrelated branch whose one-line change is the upstream’s, once main has that line', async t => {
    const flag = { 'docs/shared.md': 'one\nTWO\nthree\n' }
    const s = started([flag])
    const wt = s.branch('agents/other', s.f.base)
    s.f.put(wt, flag, 'same line')
    s.f.put(wt, { 'docs/other.md': 'other\n' }, 'other')
    s.f.put(s.f.repo, flag, 'same line, landed by someone else')
    await lands(s.f, 'docs/other.md', () => routes(t, s.f).batch('agents/other'))
  })
})
