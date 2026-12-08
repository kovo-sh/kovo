/**
 * In-worker subagent velocity helpers for `scripts/dispatch-worker.mjs` (extracted to keep the
 * dispatcher under its size ratchet):
 *  - `SUBAGENT_PARALLELISM_LINES`: the In-Worktree Subagent Parallelism & Checkpointing block of
 *    the implement-mode Worker Velocity & Headroom preamble.
 *  - `WORKER_SPEED_RULE_LINES`: the 4 Worker-Speed Rules (canonical owner:
 *    `.agents/skills/room-manager/cadence-and-autonomy.md` `SPEED-RULES`), appended to the block above.
 *  - `createSubagentInvocationCounter()`: counts DISTINCT subagent invocations seen in Claude Code
 *    `stream-json` frames (root `Agent` / `Task` tool_use ids ∪ subagent `parent_tool_use_id` roots).
 */

/** Built-in tool names that launch a Claude Code subagent. */
export const SUBAGENT_TOOL_NAMES = Object.freeze(['Agent', 'Task'])

/** Fan-out thresholds referenced by the preamble (kept as constants so tests pin the copy). */
export const PARALLEL_FILE_THRESHOLD = 4
export const WIP_CHECKPOINT_FILE_THRESHOLD = 10
export const WIP_CHECKPOINT_MINUTES = 15

/** Worker-Speed Rules (mirrors cadence-and-autonomy.md `SPEED-RULES: a`; targets, not gate-enforced caps). */
export const WORKER_SPEED_RULE_LINES = Object.freeze([
  '- Worker-speed rules (`SPEED-RULES: a`, room-manager/cadence-and-autonomy.md):',
  '  1. One feature = one narrow worker: stay inside one subsystem and aim to finish in under ~8 minutes; never pack ' +
    'several independent features into one session — hand the rest back as follow-up streams.',
  '  2. Never hold a global lock across an LLM call: `.git/kovo-dispatch-merge.lock` covers only mechanical merge gates ' +
    '(`merge-batch.mjs` / `merge-stream.sh`); it is released before any AUTO_REPAIR worker spawns.',
  '  3. New sibling module over monolith editing: to add behavior to a large file (> ~600 lines), put the new logic + ' +
    'tests in fresh sibling files and keep the monolith change to a short (~15-line) wiring call.',
  '  4. Strict targeted verification: run only the 1–2 test files you touched + one incremental `tsc` (plus the ' +
    'preflight/sim-gate above); never full-repo `npm test` sweeps or temporary base-diff worktrees.',
])

export const SUBAGENT_PARALLELISM_LINES = Object.freeze([
  '- In-worktree subagent parallelism & checkpointing:',
  `  - Whenever the task touches >= ${PARALLEL_FILE_THRESHOLD} files, deletes/renames a widely imported symbol or module, or has >= 2 ` +
    'independent implementation/test/debug clusters, fan out 2–4 parallel `Agent` calls in a SINGLE turn.',
  '  - Use built-in `Explore` subagents for parallel read-only caller/import/test mapping BEFORE editing, and `general-purpose` ' +
    'subagents for parallel edits across strictly disjoint file subsets (e.g. core wiring vs. legacy test migration batch A vs. ' +
    'batch B vs. new E2E test) or to diagnose >= 2 independent test failures concurrently.',
  '  - Safety: give each subagent an explicit, disjoint file list; subagents MUST NOT run `git add`, `git commit`, or ' +
    '`git checkout`. You (the root session) integrate, run `tsc --noEmit` + targeted tests + `sim-gate.sh`, and commit — ' +
    'no `index.lock` races or file clobbers.',
  `  - ${WIP_CHECKPOINT_MINUTES}-minute WIP checkpoint: on large refactors (>= ${WIP_CHECKPOINT_FILE_THRESHOLD} files), make a clean, ` +
    'compiling WIP commit once the core production files compile, BEFORE chasing cascading test migrations.',
  ...WORKER_SPEED_RULE_LINES,
])

function contentBlocks(frame) {
  const content = frame?.message?.content
  return Array.isArray(content) ? content : []
}

/**
 * Stateful counter. `observe(frame)` accepts one parsed stream-json frame; `count()` returns the
 * number of distinct subagent invocations (0 when none). An `Agent` tool_use id and the
 * `parent_tool_use_id` its subagent frames carry are the same id, so they dedupe.
 */
export function createSubagentInvocationCounter() {
  const ids = new Set()
  function observe(frame) {
    if (!frame || typeof frame !== 'object') return
    const parent = frame.parent_tool_use_id
    if (typeof parent === 'string' && parent.length > 0) ids.add(parent)
    if (frame.type !== 'assistant') return
    for (const block of contentBlocks(frame)) {
      if (
        block?.type === 'tool_use' &&
        SUBAGENT_TOOL_NAMES.includes(block.name) &&
        typeof block.id === 'string' &&
        block.id
      ) {
        ids.add(block.id)
      }
    }
  }
  return { observe, count: () => ids.size }
}
