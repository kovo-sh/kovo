/**
 * Host checkpoint commits made on behalf of a Gemini Neon agent-docs job carry the
 * `Agent-docs-author: gemini-4-neon` trailer (resume checkpoint + agy implement commit share one
 * message builder); other models never do; a failed `git add` names git's stderr in its reason.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const rescue = await load('scripts/lib/kovo-dispatch-timeout-rescue.mjs')
const agy = await load('scripts/lib/dispatch-agy.mts')
const { defaultGit } = await load('scripts/lib/kovo-dispatch-kernel-overlap.mts')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

/** Fixture repo + `agents/<stream>` worktree with a dirty `.agents/x.md`. */
function dirtyWorktree(stream: string): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-neon-ck-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t')
  git(repo, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const wt = join(root, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', `agents/${stream}`, wt)
  mkdirSync(join(wt, '.agents'))
  writeFileSync(join(wt, '.agents', 'x.md'), '# doc\n')
  return wt
}

function resume(wt: string, stream: string, model: string, say: string[] = []) {
  const ctx = { worktreeByBranch: new Map([[`agents/${stream}`, wt]]), worktreeDirty: () => true }
  return rescue.checkpointDirtyResumes(
    { jobs: [{ stream, mode: 'implement', model }], pool: 'auto' },
    ctx,
    {
      branchPrefix: 'agents/',
      git: defaultGit,
      excludes: rescue.WORKTREE_CHECKPOINT_EXCLUDES,
      claim: () => ({ claim: { release() {} } }),
      isDocsAuthor: agy.isGeminiAgentDocsAuthor,
      say: (l: string) => say.push(l),
    },
  )
}

describe('neon checkpoint author trailer', () => {
  it('resume checkpoint of a Neon job carries the agent-docs author trailer', () => {
    const wt = dirtyWorktree('nd1')
    const [r] = resume(wt, 'nd1', 'neon')
    assert.equal(r.committed, true)
    const body = git(wt, 'log', '-1', '--format=%B')
    assert.match(body, /^wip\(nd1\): resume-checkpoint before placement/)
    assert.equal(
      git(wt, 'log', '-1', '--format=%(trailers:key=Agent-docs-author,valueonly)'),
      'gemini-4-neon',
    )
    assert.equal(
      agy.agyCheckpointMessage('neon', 's').endsWith(`\n\n${agy.AGENT_DOCS_AUTHOR_TRAILER}`),
      true,
    )
  })

  it('resume checkpoint of a Claude/opus job has no trailer', () => {
    const wt = dirtyWorktree('nd2')
    const [r] = resume(wt, 'nd2', 'opus')
    assert.equal(r.committed, true)
    assert.doesNotMatch(git(wt, 'log', '-1', '--format=%B'), /Agent-docs-author/)
    assert.doesNotMatch(agy.agyCheckpointMessage('carbon', 's'), /Agent-docs-author/)
  })

  it('a failed git add surfaces git stderr in the reason', () => {
    const wt = dirtyWorktree('nd3')
    writeFileSync(git(wt, 'rev-parse', '--path-format=absolute', '--git-path', 'index.lock'), '')
    const say: string[] = []
    const [r] = resume(wt, 'nd3', 'neon', say)
    assert.equal(r.committed, false)
    assert.equal(r.error, 'git-add-failed')
    assert.match(r.detail, /index\.lock/)
    assert.match(say[0], /reason=git-add-failed detail=".*index\.lock/)
  })
})
