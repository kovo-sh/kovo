import { execFileSync, spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'
import { branchOwnChanges } from './lib/dispatch-branch-changes.mts'

const AGENT_DOC_FILES = ['AGENTS.md', 'CLAUDE.md']
const AGENT_DOC_DIR = '.agents/'
const AGENT_DOC_PATHS = [...AGENT_DOC_FILES, AGENT_DOC_DIR]
const NEON_AUTHORS = new Set([
  'gemini-4-neon',
  'gemini-4-neon-high',
  'gemini-4-neon-xhigh',
  'gemini-4-neon-medium',
  'gemini-4-neon-low',
])
const AGENT_DOCS_NEON_ONLY =
  'AGENT_DOCS_NEON_ONLY: AGENTS.md, CLAUDE.md, and .agents/** may only be edited by Gemini Neon ' +
  '(include trailer "Agent-docs-author: gemini-4-neon").'

/** True for a resolved model id that may author agent docs (Gemini Neon). */
export function isAgentDocsAuthorModel(modelId: string): boolean {
  return NEON_AUTHORS.has(modelId)
}

export function isAgentDocPath(relPath: string): boolean {
  return AGENT_DOC_FILES.includes(relPath) || relPath.startsWith(AGENT_DOC_DIR)
}

interface AgentDocsChange {
  sha: string
  files: readonly string[]
}

interface AgentDocsCommit extends AgentDocsChange {
  authorTrailers: readonly string[]
}

/** Return uncovered edits from commits outside the trusted base and from the working tree. */
export function checkAgentDocsCommitRange({
  branch,
  commits,
  workingFiles = [],
}: {
  branch: string
  commits: readonly AgentDocsCommit[]
  workingFiles?: readonly string[]
}): AgentDocsChange[] {
  if (/^swarm-.*-neon-|^agents\/.*-neon/.test(branch)) return []
  const changes = commits.filter(
    commit => !commit.authorTrailers.some(author => NEON_AUTHORS.has(author)),
  )
  return [...changes, { sha: 'working tree (including index)', files: workingFiles }]
    .map(({ sha, files }) => ({ sha, files: [...new Set(files.filter(isAgentDocPath))].sort() }))
    .filter(change => change.files.length > 0)
}

/** Reject non-Neon implement leases over agent docs (`isDocsAuthor(job.model)`: the job's model may edit them). */
export function assertAgentDocsDispatchLeases(
  nodes: readonly {
    job?: { mode: string; stream: string; model: string }
    lease?: readonly string[]
  }[],
  overlaps: (left: string, right: string) => boolean,
  UsageError: new (message: string) => Error,
  isDocsAuthor: (model: string) => boolean,
): void {
  const protectedGlobs = [...AGENT_DOC_FILES, `${AGENT_DOC_DIR}**/*`]
  for (const { job, lease } of nodes) {
    if (job?.mode !== 'implement' || !lease || isDocsAuthor(job.model)) continue
    const conflicts = lease.filter(glob => protectedGlobs.some(path => overlaps(glob, path)))
    if (conflicts.length) {
      throw new UsageError(`${AGENT_DOCS_NEON_ONLY} ${job.stream} lease=${conflicts.join(', ')}`)
    }
  }
}

function gitReader(cwd: string) {
  return (...args: string[]) =>
    execFileSync('git', ['--literal-pathspecs', ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
}

function agentDocPaths(output: string): string[] {
  return output.split('\0').filter(isAgentDocPath)
}

/**
 * Git's automatic merge of a two-parent merge (`merge-tree --write-tree`, exit 0 clean / 1 conflicted): the tree it
 * writes plus the paths it could not merge. Octopus merges and any git failure throw (the caller fails closed).
 */
function automaticMerge(cwd: string, sha: string, parents: readonly string[]) {
  if (parents.length !== 2)
    throw new Error(`cannot recompute the automatic merge of ${parents.length}-parent merge ${sha}`)
  const args = ['merge-tree', '--write-tree', '--no-messages', '--name-only', '-z', ...parents]
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  if (r.error || (r.status !== 0 && r.status !== 1))
    throw new Error(
      `git ${args.join(' ')} exited ${r.status}: ${r.error?.message ?? r.stderr.trim()}`,
    )
  const [tree = '', ...conflicted] = r.stdout.split('\0')
  if (!/^[0-9a-f]{40,64}$/.test(tree))
    throw new Error(`git ${args.join(' ')} wrote no tree for ${sha}`)
  return { tree, conflicted: conflicted.filter(isAgentDocPath) }
}

/**
 * The one merge-attribution rule: agent-doc paths `sha` edits. A non-merge edits every path it touches. A merge edits
 * a path only when its result differs from git's automatic merge of its parents, or the automatic merge conflicted
 * there (any resolution is a hand resolution); a clean auto-merge of disjoint hunks is not an edit.
 */
function agentDocEdits(git: ReturnType<typeof gitReader>, cwd: string, sha: string): string[] {
  const diffArgs = [
    '-r',
    '--no-commit-id',
    '--no-renames',
    '--ignore-submodules=none',
    '--name-only',
    '-z',
  ]
  const parents = git('rev-list', '--parents', '-n1', sha, '--').trim().split(' ').slice(1)
  if (parents.length < 2)
    return agentDocPaths(git('diff-tree', '--root', ...diffArgs, sha, '--', ...AGENT_DOC_PATHS))
  const auto = automaticMerge(cwd, sha, parents)
  const differs = agentDocPaths(
    git('diff-tree', ...diffArgs, auto.tree, sha, '--', ...AGENT_DOC_PATHS),
  )
  return [...new Set([...auto.conflicted, ...differs])]
}

function commitChanges(
  git: ReturnType<typeof gitReader>,
  cwd: string,
  revs: readonly string[],
): AgentDocsChange[] {
  const list = (...args: string[]) =>
    git('rev-list', ...args)
      .trim()
      .split('\n')
      .filter(Boolean)
  // Merges are listed unfiltered: one whose agent docs match a parent can still drop the other side's hunks.
  const shas = [
    ...list('--no-merges', ...revs, '--', ...AGENT_DOC_PATHS),
    ...list('--merges', ...revs, '--'),
  ]
  return shas.flatMap(sha => {
    const files = agentDocEdits(git, cwd, sha)
    return files.length ? [{ sha, files }] : []
  })
}

/**
 * Claude and Codex implement jobs have no Neon trailer or branch exemption; a job whose `model` is a Neon agent-docs
 * author (`isDocsAuthor(job.model)`, e.g. dispatch-agy isGeminiAgentDocsAuthor) passes.
 */
export function checkAgentDocsDispatch(
  job: { stream: string; branch: string; baseSha?: string; model: string },
  {
    repoRoot,
    say,
    isDocsAuthor,
  }: { repoRoot: string; say: (line: string) => void; isDocsAuthor: (model: string) => boolean },
): { ok: false; detail: string } | undefined {
  // A ctx missing `model` (or a non-string) never matches a Neon author: fail closed.
  if (typeof job.model === 'string' && isDocsAuthor(job.model)) return
  const base = job.baseSha ?? 'main'
  let detail: string
  try {
    // Only the branch's own commits (and hand-edited merge resolutions) count, so a worker that merged
    // current main is not blamed for agent-doc commits main already landed.
    const files = new Set(
      branchOwnChanges({ repoRoot, branch: job.branch, baseSha: base }).filter(isAgentDocPath),
    )
    if (files.size === 0) return
    detail = `files=${[...files]
      .sort()
      .map(path => JSON.stringify(path))
      .join(', ')}`
  } catch (err) {
    detail = `cannot verify ${base}..${job.branch}: ${err instanceof Error ? err.message.trim() : String(err)}`
  }
  say(`[kovo-dispatch] ${AGENT_DOCS_NEON_ONLY} job=${job.stream} branch=${job.branch} ${detail}`)
  return { ok: false, detail: `AGENT_DOCS_NEON_ONLY ${detail}` }
}

export function main(argv: string[] = process.argv.slice(2)): number {
  try {
    const { values } = parseArgs({
      args: argv,
      options: { base: { type: 'string', default: 'main' } },
    })
    const cwd = process.cwd()
    const git = gitReader(cwd)
    const base = git('rev-parse', '--verify', '--end-of-options', `${values.base}^{commit}`).trim()
    const branch = git('rev-parse', '--abbrev-ref', 'HEAD').trim()
    const commits = commitChanges(git, cwd, [`${base}..HEAD`]).map(change => ({
      ...change,
      authorTrailers: git(
        'show',
        '-s',
        '--format=%(trailers:key=Agent-docs-author,only,valueonly,unfold)',
        change.sha,
      )
        .trim()
        .split('\n'),
    }))
    const workingFiles = [
      ...agentDocPaths(
        git(
          'diff',
          '--cached',
          '--name-only',
          '-z',
          '--no-renames',
          '--ignore-submodules=none',
          '--',
          ...AGENT_DOC_PATHS,
        ),
      ),
      ...agentDocPaths(
        git(
          'diff',
          '--name-only',
          '-z',
          '--no-renames',
          '--ignore-submodules=none',
          '--',
          ...AGENT_DOC_PATHS,
        ),
      ),
      ...agentDocPaths(
        git('ls-files', '--others', '--exclude-standard', '-z', '--', ...AGENT_DOC_PATHS),
      ),
    ]
    const violations = checkAgentDocsCommitRange({ branch, commits, workingFiles })
    if (violations.length === 0) return 0
    console.error(AGENT_DOCS_NEON_ONLY)
    for (const { sha, files } of violations)
      console.error(`  ${sha}: ${files.map(file => JSON.stringify(file)).join(', ')}`)
    return 1
  } catch (err) {
    console.error(AGENT_DOCS_NEON_ONLY)
    console.error(
      `  Could not verify agent-doc changes: ${err instanceof Error ? err.message.trim() : String(err)}`,
    )
    return 1
  }
}

if (import.meta.main) process.exitCode = main()
