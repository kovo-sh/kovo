/**
 * Agent-docs authorship at dispatch time: AGENTS.md, CLAUDE.md and `.agents/**` are authored only by Gemini Neon.
 * The dispatcher refuses a non-Neon implement job whose lease overlaps them (`assertAgentDocsDispatchLeases`) and
 * holds a non-Neon job's merge whose own branch changes touch them (`checkAgentDocsDispatch`).
 */
import { branchOwnChanges } from './dispatch-branch-changes.mts'

const AGENT_DOC_FILES = ['AGENTS.md', 'CLAUDE.md']
const AGENT_DOC_DIR = '.agents/'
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

export function isAgentDocsAuthorModel(modelId: string): boolean {
  return NEON_AUTHORS.has(modelId)
}

export function isAgentDocPath(relPath: string): boolean {
  return AGENT_DOC_FILES.includes(relPath) || relPath.startsWith(AGENT_DOC_DIR)
}

/** Refuse (throw `UsageError`) any non-docs-author implement job whose lease overlaps an agent doc. */
export function assertAgentDocsDispatchLeases(
  nodes: readonly {
    job?: { mode: string; stream: string; model: string }
    lease?: readonly string[]
  }[],
  overlaps: (l: string, r: string) => boolean,
  UsageError: new (m: string) => Error,
  isDocsAuthor: (m: string) => boolean,
): void {
  const protectedGlobs = [...AGENT_DOC_FILES, `${AGENT_DOC_DIR}**/*`]
  for (const { job, lease } of nodes) {
    if (job?.mode !== 'implement' || !lease || isDocsAuthor(job.model)) continue
    const conflicts = lease.filter(glob => protectedGlobs.some(path => overlaps(glob, path)))
    if (conflicts.length)
      throw new UsageError(`${AGENT_DOCS_NEON_ONLY} ${job.stream} lease=${conflicts.join(', ')}`)
  }
}

/** Hold a non-docs-author job whose own branch changes touch agent docs (fail closed when unverifiable). */
export function checkAgentDocsDispatch(
  job: { stream: string; branch: string; baseSha?: string; model: string },
  {
    repoRoot,
    say,
    isDocsAuthor,
  }: { repoRoot: string; say: (l: string) => void; isDocsAuthor: (m: string) => boolean },
): { ok: false; detail: string } | undefined {
  if (typeof job.model === 'string' && isDocsAuthor(job.model)) return
  const base = job.baseSha ?? 'main'
  let detail: string
  try {
    const changes = branchOwnChanges({ repoRoot, branch: job.branch, baseSha: base })
    const files = new Set(changes.filter(isAgentDocPath))
    if (files.size === 0) return
    detail = `files=${[...files]
      .sort()
      .map(p => JSON.stringify(p))
      .join(', ')}`
  } catch (err) {
    detail = `cannot verify ${base}..${job.branch}: ${err instanceof Error ? err.message.trim() : String(err)}`
  }
  say(`[kovo-dispatch] ${AGENT_DOCS_NEON_ONLY} job=${job.stream} branch=${job.branch} ${detail}`)
  return { ok: false, detail: `AGENT_DOCS_NEON_ONLY ${detail}` }
}
