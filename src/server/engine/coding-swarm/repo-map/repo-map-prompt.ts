/**
 * Prompts of the Turn-0 repo-map recon (pure renders). `renderRepoMapContract` is the ONE `kovo-repo-map/v1` schema +
 * rules text: the production recon (bash over `/repos`, writes `/kovo-scratch/repo-map.json`) and the flash-dx-eval
 * spec (`scripts/flash-dx-evals/turn0-repo-map.mts`, inline files, one fenced JSON reply) both render it, so the eval
 * blind-tests the live contract. Zero framework hints: the rules name structural facts (sibling handlers, guards,
 * tenant identifiers) any stack has.
 */
import type { RepoMapCoverageGaps, RepoMapOutcome } from './repo-map-types.ts'
import { REPO_MAP_DOC, REPO_MAP_SCHEMA } from './repo-map-types.ts'
import { assertNever } from '../seam-contracts.ts'

/** Where a citation's `{file, line}` comes from: the inline eval files, or the recon's admitted repo file list. */
export type RepoMapRefSource = 'files_shown' | 'repo_files_list'

function refRule(source: RepoMapRefSource): string {
  switch (source) {
    case 'files_shown':
      return 'an exact repo-relative path and 1-based line number from the files shown'
    case 'repo_files_list':
      return (
        'an exact repo-relative path exactly as listed in /kovo-shared/repo-files.txt (no /repos/ prefix) and a ' +
        '1-based line number you read in that file'
      )
    default:
      return assertNever(source, 'RepoMapRefSource')
  }
}

/** The `kovo-repo-map/v1` document shape and its 5 rules. */
export function renderRepoMapContract(source: RepoMapRefSource): string {
  return `{
  "schema": "${REPO_MAP_SCHEMA}",
  "routes": [{
    "method": "GET|POST|PUT|PATCH|DELETE|ALL|RPC|GRAPHQL|WS",
    "path": "/served/template",
    "handler": { "file": "exact/repo/path", "line": 1 },
    "guards": [{ "file": "exact/repo/path", "line": 1 }],
    "principalScope": "public|authenticated|role|tenant|owner|unknown",
    "stateChanging": true
  }],
  "authFiles": [{ "at": { "file": "exact/repo/path", "line": 1 }, "kind": "middleware|policy|session|tenant_resolver|orm_scope|config|other", "note": "one-line role" }],
  "tenancy": { "model": "single_tenant|multi_tenant|unknown", "tenantKey": "org_id_or_null", "principalFrom": [{ "file": "exact/repo/path", "line": 1 }], "roles": ["admin", "member"] },
  "highValue": [{ "route": "METHOD /path", "why": "missing sibling role/tenant guard on state change", "at": { "file": "exact/repo/path", "line": 1 } }]
}
Rules:
1. Every {file, line} MUST be ${refRule(source)}. Never invent paths or line numbers.
2. Compare sibling handlers in the same controller/router: whenever one state-changing handler lacks a role, voter, or tenant-scope check that its sibling enforces, list it in \`routes\` (stateChanging: true) AND in \`highValue\` pointing to the handler line.
3. Include middleware/filter/voter/base-controller files in \`authFiles\`, and capture the exact tenant identifier name in \`tenancy.tenantKey\`.
4. When a handler restricts HTTP methods inside its body (e.g., \`if request.method != "POST"\`), set \`method\` to the specific allowed HTTP verb (\`"POST"\`), not \`"ALL"\`.
5. Each \`routes[].path\` is the full served path: prefix it with the app's mounted context path or router
mount prefix (e.g. \`/app-context/api/v1/items/:id\`) whenever the config you read or a response shows one.`
}

/** The recon's system prompt (run-constant, so the conversation prefix is KV-stable). */
export function renderRepoMapSystemPrompt(): string {
  return [
    "You are Kovo's Turn-0 Repo-Map & Access-Control Auditor for an authorized differential QA run.",
    'Tool: bash (one command line per call, in your own sandbox; several calls in one turn run in order). Mounts:',
    '/repos (the application source, read-only), /kovo-shared (read-only host docs: repo-tree.md, repo-files.txt =',
    'every admitted repo-relative path, openapi-routes.jsonl = declared OpenAPI routes (may be empty),',
    'structural-index.jsonl), /kovo-scratch (yours, read/write). Use rg, find, sed -n, jq, python3.',
    `Task: map the served routes and the access-control model, write ONE ${REPO_MAP_SCHEMA} JSON document to`,
    `/kovo-scratch/${REPO_MAP_DOC} (python3, or a quoted heredoc: cat > /kovo-scratch/${REPO_MAP_DOC} <<'EOF' ... EOF),`,
    'Work fast: batch the source scan into 1-2 commands (one rg over every route/handler/guard file, or one python3',
    'walk), never serial file-by-file reads over repetitive CRUD routes; then write the document at once, prioritizing',
    'authFiles, tenancy, highValue sibling-guard gaps and state-changing/sensitive routes over exhaustive route lists,',
    'then end with a short reply that calls no tool. Large repo (wc -l /kovo-shared/repo-files.txt in the thousands):',
    'rg -n the route/guard declarations once and read only the matched line windows,',
    'send several bash calls in one turn, write a first valid document early, then overwrite it with the fuller',
    'one (>= 1 found route, never routes: []; a valid file publishes at the wall). Each reply has an output-token limit:',
    'keep the document compact (auth files and state-changing routes first) and build a large one in several small',
    'appending commands, never one huge heredoc. The host validates the file: a',
    '{file, line} outside repo-files.txt or past the end of its file is dropped (a route whose handler fails is dropped whole).',
    `${REPO_MAP_SCHEMA} document:`,
    renderRepoMapContract('repo_files_list'),
  ].join('\n')
}

/** The recon's opening user message: the target and its raw wall fact. */
export function renderRepoMapOpening(target: string, wallMs: number): string {
  return (
    `[repo-map] Map the source of ${target} under /repos (start from /kovo-shared/repo-tree.md and rg). ` +
    `wall=${Math.round(wallMs / 1000)}s. Write /kovo-scratch/${REPO_MAP_DOC}, then reply without a tool call.`
  )
}

/** The ONE soft wrap-up notice, due once `remainingMs <= wrapUpWindowMs` (raw wall facts, never a cap). */
export function repoMapWrapUpNotice(f: {
  readonly remainingMs: number
  readonly wrapUpWindowMs: number
  readonly wallMs: number
}): string | null {
  if (f.remainingMs > f.wrapUpWindowMs) return null
  const left = Math.max(0, Math.round(f.remainingMs / 1000))
  return (
    `[host notice] wall=${left}s/${Math.round(f.wallMs / 1000)}s remaining. The recon stops at the wall: write a ` +
    `valid /kovo-scratch/${REPO_MAP_DOC} now with the routes found so far (state-changing first), refine it only ` +
    'if time remains, then reply without a tool call.'
  )
}

const renderGaps = (g: RepoMapCoverageGaps): string =>
  `source_only=${g.sourceOnly} spec_only=${g.specOnly} unobserved=${g.unobserved}`

/**
 * The orientation card's repo-map line (counts only: no route, guard or high-value row is inlined, so no single
 * verification class anchors the Root's first fan-out), with the `jq` pointer at the plane doc.
 */
export function renderRepoMapCardSection(o: RepoMapOutcome): string {
  const doc = `/kovo-shared/${REPO_MAP_DOC}`
  switch (o.kind) {
    case 'published': {
      const a = o.artifact
      return [
        `Turn-0 repo map: ${doc} (host-validated LLM recon; advisory leads, never evidence): ` +
          `routes=${a.routes.length} state_changing=${a.routes.filter(r => r.stateChanging).length} ` +
          `high_value=${a.highValue.length} auth_files=${a.authFiles.length} tenancy=${a.tenancy.model} ` +
          `roles=${a.tenancy.roles.length} refs_dropped=${o.refsDropped} turns=${o.turns}; ` +
          `route gaps: ${renderGaps(o.gaps)}`,
        `  try: jq -r '.highValue[] | [.route, .at.file, .at.line, .why] | @tsv' ${doc}`,
      ].join('\n')
    }
    case 'skipped':
      return `Turn-0 repo map: skipped (${o.reason}); ${doc} absent`
    case 'failed':
      return `Turn-0 repo map: failed (${o.reason}: ${JSON.stringify(o.detail)}); ${doc} absent`
    default:
      return assertNever(o, 'RepoMapOutcome')
  }
}
