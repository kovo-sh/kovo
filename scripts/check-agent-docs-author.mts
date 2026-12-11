import { execFileSync } from 'node:child_process'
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

function commitChanges(
  git: ReturnType<typeof gitReader>,
  revs: readonly string[],
): AgentDocsChange[] {
  const shas = git('rev-list', '--full-history', ...revs, '--', ...AGENT_DOC_PATHS)
    .trim()
    .split('\n')
    .filter(Boolean)
  return shas.flatMap(sha => {
    // Combined diffs attribute merge edits only when the file differs from every parent.
    const files = agentDocPaths(
      git(
        'diff-tree',
        '--root',
        '-c',
        '-r',
        '--no-commit-id',
        '--no-renames',
        '--ignore-submodules=none',
        '--name-only',
        '-z',
        sha,
        '--',
        ...AGENT_DOC_PATHS,
      ),
    )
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
    const git = gitReader(process.cwd())
    const base = git('rev-parse', '--verify', '--end-of-options', `${values.base}^{commit}`).trim()
    const branch = git('rev-parse', '--abbrev-ref', 'HEAD').trim()
    const commits = commitChanges(git, [`${base}..HEAD`]).map(change => ({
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
