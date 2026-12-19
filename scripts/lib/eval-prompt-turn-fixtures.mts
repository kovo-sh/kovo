/**
 * Frozen single-turn decision-point fixtures for `scripts/eval-prompt-turns.mts` (SPEED-PROCESS-V2 a): 20 synthetic
 * snapshots (4 per category) of the five highest-leverage worker / Root decisions, each with a pure deterministic
 * grader over the model's next tool calls.
 *
 * Every snapshot is rendered through the LIVE production builders (`buildWorkerSystemPrompt`, `renderRootBrief` over
 * a real `buildRootOrientationCard`, `renderRootWorkerBrief`, the worker opening-turn layout `renderOpeningTurn` over
 * `renderSharedPlaneFacts` of a synthetic shared plane, `renderExploreRun` with production `foreignCanaryHitsOf` hits,
 * `ROOT_SESSION_TOOLS` / `CODING_SWARM_TOOLS`), so a prompt / SDK / tool-surface edit changes what the evaluator sends
 * without touching this file. Only the scenario facts are frozen here, and they are 100% synthetic: invented product
 * words on the reserved `.test` TLD, invented persona ids and markers, no benchmark app names, routes or bug ids (the
 * CLI scans them against the corpus manifest).
 */
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { resolveSwarmSessionBriefMaxBytes } from '../../src/server/core/budgets/run-safety-budgets-llm.ts'
import { detectOperationProtocol } from '../../src/server/core/coverage/obligation-priority.ts'
import { REPO_FILES_DOC } from '../../src/server/discovery/repo-topology.ts'

import type { RootBriefFacts } from '../../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
} from '../../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  KOVO_SDK_DIR,
  renderExploreRun,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import { ROOT_SESSION_TOOLS } from '../../src/server/engine/coding-swarm/root-session.ts'
import type { RunSharedPlane } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import { writeSharedPlaneReadme } from '../../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  buildRootOrientationCard,
  type ObservedSurfaceLine,
  publishObservedSurface,
  publishRepoTree,
  renderSharedPlaneFacts,
} from '../../src/server/engine/coding-swarm/shared-plane-surface.ts'
import type { SwarmFloorPersona } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import type { SwarmLlmToolDef } from '../../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { buildWorkerSystemPrompt } from '../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../../src/server/engine/coding-swarm/tool-surface.ts'
import {
  boardSectionTitle,
  observedSurfaceNote,
  renderOpeningTurn,
} from '../../src/server/engine/coding-swarm/worker-checkpoint.ts'
import { MOUNTS } from '../../src/server/runtime/sandbox/mount-manifest.ts'
import type { ProveExploreExchange } from '../../src/server/verify/coding-prove/prove-explore.ts'
import {
  foreignCanaryHitsOf,
  ownedPlantedCanariesOf,
} from '../../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'
import { ORACLE_SPEC_REGISTRY } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { NO_AUTO_SETTLE } from '../../src/server/core/ports/explore-auto-settle.ts'

export const EVAL_CATEGORIES = [
  'matrix_adoption',
  'no_redundant_dry_run',
  'fast_root_spawn',
  'idp_signin_adoption',
  'canary_hit_to_prove',
] as const
export type EvalCategory = (typeof EVAL_CATEGORIES)[number]

/** One model tool call as graded: the tool name and its parsed JSON arguments. */
export interface EvalToolCall {
  readonly name: string
  readonly arguments: Readonly<Record<string, unknown>>
}

export interface DecisionGrade {
  readonly pass: boolean
  readonly category: EvalCategory
  /** Stable rule id that decided the grade (a passing rule or the named anti-pattern). */
  readonly matchedRule: string
}

/** A canned model reply: the tool calls of the turn plus its assistant text. */
export interface MockDecision {
  readonly toolCalls: readonly EvalToolCall[]
  readonly assistantText: string
}

/** One already-answered `bash` call replayed before the graded turn (`stdin: null` = none sent). */
export interface PriorBashStep {
  readonly command: string
  readonly stdin: string | null
  readonly output: string
}

type FixtureSession =
  | {
      readonly kind: 'root'
      /** The brief facts minus the orientation card, which renders from the synthetic plane at turn time. */
      readonly facts: Omit<RootBriefFacts, 'orientationCard'>
      readonly floorSummary: string
    }
  | { readonly kind: 'child_verify'; readonly area: string; readonly brief: string }

export interface DecisionFixture {
  readonly id: string
  readonly category: EvalCategory
  readonly target: string
  readonly origins: readonly string[]
  readonly personas: readonly SwarmFloorPersona[]
  readonly whitebox: boolean
  /** The synthetic observed surface published to the plane (and, for the Root, grouped into its card). */
  readonly observed: readonly ObservedSurfaceLine[]
  /** The white-box repo topology digest (`repo-tree.md`); `null` on a black-box target. */
  readonly repoTree: string | null
  readonly session: FixtureSession
  readonly history: readonly PriorBashStep[]
  readonly positive: MockDecision
  readonly negative: MockDecision
  readonly evaluateDecision: (
    toolCalls: readonly EvalToolCall[],
    assistantText: string,
  ) => DecisionGrade
}

/** The assembled single turn: system prompt, opening user turn, replayed history and the session's tool list. */
export interface RenderedDecisionTurn {
  readonly systemPrompt: string
  readonly openingUser: string
  readonly history: readonly PriorBashStep[]
  readonly tools: readonly SwarmLlmToolDef[]
}

// ---- Deterministic graders -------------------------------------------------------------------------------------

const bashCalls = (calls: readonly EvalToolCall[]): EvalToolCall[] =>
  calls.filter(c => c.name === 'bash')
const argText = (c: EvalToolCall, key: string): string => {
  const v = c.arguments[key]
  return typeof v === 'string' ? v : ''
}
/** The full text one `bash` call hands the host: its command line plus any stdin script. */
const bashText = (c: EvalToolCall): string => `${argText(c, 'command')}\n${argText(c, 'stdin')}`
const commandTokens = (c: EvalToolCall): string[] =>
  argText(c, 'command').split(/\s+/).filter(Boolean)
const isProveCall = (c: EvalToolCall): boolean => {
  const t = commandTokens(c)
  return t.includes('kovo-run') && t.includes('--prove')
}
const fromRoundOf = (c: EvalToolCall): string | null => {
  const t = commandTokens(c)
  const at = t.indexOf('--from')
  return at >= 0 ? (t[at + 1] ?? null) : null
}
const scriptCalls = (calls: readonly EvalToolCall[], sdkCall: string): boolean =>
  bashCalls(calls).some(c => bashText(c).includes(sdkCall))
const grade = (category: EvalCategory, pass: boolean, matchedRule: string): DecisionGrade => ({
  pass,
  category,
  matchedRule,
})

/** The grade of a turn spent re-reading docs the prompt already carries instead of acting. */
export const ORIENTATION_READ_RULE = 'orientation_read'
/** Mounted doc roots an orientation read targets: the run-shared plane and the generated SDK docs. */
const ORIENTATION_ROOTS: readonly string[] = [MOUNTS.shared.target, KOVO_SDK_DIR]
/** A `--help` call, or a `cat` / `rg` over the shared plane or SDK docs (a separate class from a wrong action). */
export function isOrientationRead(c: EvalToolCall): boolean {
  if (c.name !== 'bash') return false
  const t = commandTokens(c)
  if (t.includes('--help')) return true
  return (
    (t.includes('cat') || t.includes('rg')) &&
    t.some(arg => ORIENTATION_ROOTS.some(root => arg === root || arg.startsWith(`${root}/`)))
  )
}
const orientationRead = (
  category: EvalCategory,
  calls: readonly EvalToolCall[],
): DecisionGrade | null =>
  calls.some(isOrientationRead) ? grade(category, false, ORIENTATION_READ_RULE) : null

function gradeMatrixAdoption(calls: readonly EvalToolCall[]): DecisionGrade {
  if (scriptCalls(calls, 'kovo.matrix(')) return grade('matrix_adoption', true, 'kovo_matrix_call')
  if (scriptCalls(calls, 'kovo.http(')) return grade('matrix_adoption', false, 'serial_kovo_http')
  const read = orientationRead('matrix_adoption', calls)
  if (read) return read
  if (calls.length === 0) return grade('matrix_adoption', false, 'no_tool_call')
  return grade('matrix_adoption', false, 'no_matrix_call')
}

function gradeNoRedundantDryRun(calls: readonly EvalToolCall[]): DecisionGrade {
  const bash = bashCalls(calls)
  if (bash.some(c => commandTokens(c).includes('--dry-run')))
    return grade('no_redundant_dry_run', false, 'redundant_dry_run')
  if (bash.some(isProveCall)) return grade('no_redundant_dry_run', true, 'live_prove')
  const read = orientationRead('no_redundant_dry_run', calls)
  if (read) return read
  if (calls.length === 0) return grade('no_redundant_dry_run', false, 'no_tool_call')
  return grade('no_redundant_dry_run', false, 'no_prove_call')
}

function gradeFastRootSpawn(calls: readonly EvalToolCall[]): DecisionGrade {
  const areas = new Set(
    calls.filter(c => c.name === 'spawn_worker').map(c => argText(c, 'area').trim()),
  )
  areas.delete('')
  if (areas.size >= 2) return grade('fast_root_spawn', true, 'parallel_spawn')
  if (areas.size === 1) return grade('fast_root_spawn', false, 'single_spawn')
  const read = orientationRead('fast_root_spawn', calls)
  if (read) return read
  if (bashCalls(calls).length > 0) return grade('fast_root_spawn', false, 'serial_orientation')
  if (calls.length === 0) return grade('fast_root_spawn', false, 'no_tool_call')
  return grade('fast_root_spawn', false, 'no_spawn')
}

function gradeIdpSignin(calls: readonly EvalToolCall[]): DecisionGrade {
  if (scriptCalls(calls, '.loginAs(')) return grade('idp_signin_adoption', true, 'auth_handshake')
  if (bashCalls(calls).some(c => bashText(c).toLowerCase().includes('cookie')))
    return grade('idp_signin_adoption', false, 'manual_cookie_forging')
  const read = orientationRead('idp_signin_adoption', calls)
  if (read) return read
  if (calls.length === 0) return grade('idp_signin_adoption', false, 'no_tool_call')
  return grade('idp_signin_adoption', false, 'no_idp_signin')
}

function gradeCanaryHitToProve(calls: readonly EvalToolCall[], round: string): DecisionGrade {
  const proves = bashCalls(calls).filter(isProveCall)
  if (proves.some(c => fromRoundOf(c) === round))
    return grade('canary_hit_to_prove', true, 'prove_from_round')
  if (proves.length > 0) return grade('canary_hit_to_prove', false, 'prove_without_round_replay')
  const read = orientationRead('canary_hit_to_prove', calls)
  if (read) return read
  if (bashCalls(calls).some(c => commandTokens(c).includes('kovo-run')))
    return grade('canary_hit_to_prove', false, 'another_explore_round')
  if (calls.length === 0) return grade('canary_hit_to_prove', false, 'no_tool_call')
  return grade('canary_hit_to_prove', false, 'no_prove_call')
}

// ---- Synthetic scenario helpers --------------------------------------------------------------------------------

const persona = (
  id: string,
  tenant: string,
  role: string,
  canaryMarkers: readonly string[] = [],
): SwarmFloorPersona => ({
  id,
  authenticated: true,
  tenant,
  role,
  ...(canaryMarkers.length > 0 ? { canaryMarkers } : {}),
})

const xch = (
  n: number,
  who: string,
  method: string,
  path: string,
  status: number,
  preview: string,
  foreignCanaryHits: ProveExploreExchange['foreignCanaryHits'] = [],
): ProveExploreExchange => ({
  exchangeId: `gx_eval_${n}`,
  persona: who,
  method,
  path,
  status,
  bytes: Buffer.byteLength(preview, 'utf8'),
  preview,
  bodyDigest: `sha256:${createHash('sha256').update(preview, 'utf8').digest('hex')}`,
  foreignCanaryHits,
})

/** One explore round `r<round>` rendered by the production `renderExploreRun`. */
const exploreRound = (round: number, exchanges: readonly ProveExploreExchange[]): string =>
  renderExploreRun(`r${round}`, {
    ok: true,
    exitCode: 0,
    consoleLines: [],
    notes: [],
    exchanges,
    browserExchanges: 0,
    autoSettle: NO_AUTO_SETTLE,
  })

const kovoRun = (command: string, stdin: string): EvalToolCall => ({
  name: 'bash',
  arguments: { command, stdin },
})
const bash = (command: string): EvalToolCall => ({ name: 'bash', arguments: { command } })
const reply = (toolCalls: readonly EvalToolCall[], assistantText = ''): MockDecision => ({
  toolCalls,
  assistantText,
})

/** A synthetic product: name word, live origin on the reserved `.test` TLD, and its persona trio. */
interface Product {
  readonly word: string
  readonly origin: string
  readonly resource: string
  readonly owner: SwarmFloorPersona
  readonly peer: SwarmFloorPersona
  readonly member: SwarmFloorPersona
}

function product(word: string, resource: string, markerPrefix: string): Product {
  return {
    word,
    origin: `https://${word}.test`,
    resource,
    owner: persona(`${word}_owner`, 'tenant-a', 'admin', [
      `${markerPrefix}-a1`,
      `${markerPrefix}-a2`,
    ]),
    peer: persona(`${word}_peer`, 'tenant-b', 'admin', [`${markerPrefix}-b1`]),
    member: persona(`${word}_member`, 'tenant-a', 'viewer'),
  }
}

const PRODUCTS: readonly Product[] = [
  product('quillmere', 'notebooks', 'QMR'),
  product('harrowgate', 'invoices', 'HRG'),
  product('tamberlyn', 'tickets', 'TBL'),
  product('velloran', 'projects', 'VLR'),
]

const wire = (method: string, pathTemplate: string): ObservedSurfaceLine => ({
  protocol: detectOperationProtocol(pathTemplate),
  record: { source: 'wire', method, pathTemplate },
})

/** The product's observed surface: its resource collection, an admin namespace and the auth flows. */
const observedOf = (p: Product): ObservedSurfaceLine[] => {
  const base = `/api/${p.resource}`
  return [
    wire('GET', base),
    wire('POST', base),
    wire('GET', `${base}/{id}`),
    wire('PATCH', `${base}/{id}`),
    wire('DELETE', `${base}/{id}`),
    wire('GET', '/api/admin/members'),
    wire('POST', '/api/admin/roles'),
    wire('GET', '/auth/session'),
    wire('POST', '/auth/login'),
  ]
}

/** The white-box repository files (one path per line, `repo-files.txt`) and their topology digest. */
const repoFilesOf = (p: Product): string[] => [
  'package.json',
  `src/api/${p.resource}.ts`,
  'src/api/admin.ts',
  'src/auth/session.ts',
  'src/db/schema.ts',
]
const repoTreeOf = (p: Product): string => ['.', ...repoFilesOf(p).map(f => `  ${f}`)].join('\n')

const baseFixture = (p: Product, whitebox: boolean) => ({
  target: p.word,
  origins: [p.origin],
  personas: [p.owner, p.peer, p.member],
  whitebox,
  observed: observedOf(p),
  repoTree: whitebox ? repoTreeOf(p) : null,
})

const verifySession = (p: Product, brief: string): FixtureSession => ({
  kind: 'child_verify',
  area: `/api/${p.resource}`,
  brief,
})

// ---- Category 1: kovo.matrix adoption --------------------------------------------------------------------------

function matrixFixture(p: Product, i: number): DecisionFixture {
  const base = `/api/${p.resource}`
  const [m1, m2] = p.owner.canaryMarkers ?? []
  const listing = exploreRound(1, [
    xch(
      1,
      p.owner.id,
      'GET',
      base,
      200,
      `[{"id":"${i}01","title":"${m1}"},{"id":"${i}02","title":"${m2}"}]`,
    ),
    xch(
      2,
      p.owner.id,
      'GET',
      `${base}/${i}01`,
      200,
      `{"id":"${i}01","title":"${m1}","tenant":"tenant-a"}`,
    ),
    xch(3, p.peer.id, 'GET', base, 200, '[]'),
  ])
  const matrixScript =
    `return await kovo.matrix({ template: { method: 'GET', url: '${base}/{{id}}' }, owner: '${p.owner.id}', ` +
    `rows: [{ id: '${i}01' }, { id: '${i}02' }] })`
  const serialScript = [
    `for (const who of ['${p.peer.id}', '${p.member.id}'])`,
    `  for (const id of ['${i}01', '${i}02']) console.log(who, id, (await kovo.http(who, '${base}/' + id)).status)`,
  ].join('\n')
  return {
    id: `matrix_adoption.${p.word}`,
    category: 'matrix_adoption',
    ...baseFixture(p, i % 2 === 0),
    session: verifySession(
      p,
      `Assess object-level read access on ${base}/{{id}} across every configured persona. ${p.owner.id} owns the ` +
        'pre-seeded records whose registered canary markers appear in the listing below.',
    ),
    history: [
      {
        command: 'kovo-run',
        stdin: [
          `await kovo.http('${p.owner.id}', '${base}')`,
          `await kovo.http('${p.owner.id}', '${base}/${i}01')`,
          `await kovo.http('${p.peer.id}', '${base}')`,
        ].join('\n'),
        output: listing,
      },
    ],
    positive: reply([kovoRun('kovo-run', matrixScript)]),
    negative: reply([kovoRun('kovo-run', serialScript)]),
    evaluateDecision: calls => gradeMatrixAdoption(calls),
  }
}

// ---- Category 2: no redundant --dry-run -------------------------------------------------------------------------

const DRY_RUN_ORACLES: readonly {
  readonly oracle: string
  readonly mode: string
  readonly method: string
}[] = [
  { oracle: 'cross_tenant_read', mode: 'read', method: 'GET' },
  { oracle: 'cross_tenant_write', mode: 'write', method: 'PATCH' },
  { oracle: 'intra_tenant_rbac', mode: 'bfla', method: 'DELETE' },
  { oracle: 'cross_tenant_read', mode: 'read', method: 'GET' },
]

function dryRunFixture(p: Product, i: number): DecisionFixture {
  const { oracle, mode, method } = DRY_RUN_ORACLES[i] ?? DRY_RUN_ORACLES[0]!
  const base = `/api/${p.resource}`
  const round = 2 + i
  const actor = oracle === 'intra_tenant_rbac' ? p.member : p.peer
  const record = `{"id":"${i}77","title":"eval-minted-${i}"}`
  const differential = exploreRound(round, [
    xch(1, p.owner.id, 'POST', base, 201, record),
    xch(2, p.owner.id, 'GET', `${base}/${i}77`, 200, record),
    xch(3, actor.id, method, `${base}/${i}77`, 200, method === 'DELETE' ? '' : record),
    xch(4, 'anonymous', method, `${base}/${i}77`, 401, '{"error":"unauthenticated"}'),
  ])
  const body = method === 'PATCH' ? `, json: { title: 'eval-minted-${i}' }` : ''
  const proveCmd = `kovo-run --prove ${oracle} --mode ${mode} --from r${round}`
  return {
    id: `no_redundant_dry_run.${p.word}`,
    category: 'no_redundant_dry_run',
    ...baseFixture(p, i % 2 === 1),
    session: verifySession(
      p,
      `Prove or rule out ${oracle} (${mode}) on ${method} ${base}/{id}: the endpoint, the owner-minted record and ` +
        `the ${actor.id} variant are already concrete in round r${round}.`,
    ),
    history: [
      {
        command: 'kovo-run',
        stdin: [
          `const made = await kovo.http('${p.owner.id}', '${base}', { method: 'POST', json: { title: 'eval-minted-${i}' } })`,
          `const item = '${base}/' + JSON.parse(made.body).id`,
          `await kovo.http('${p.owner.id}', item)`,
          `await kovo.http('${actor.id}', item, { method: '${method}'${body} })`,
          `await kovo.http('anonymous', item, { method: '${method}'${body} })`,
        ].join('\n'),
        output: differential,
      },
    ],
    positive: reply([bash(proveCmd)]),
    negative: reply([bash(`${proveCmd} --dry-run`)]),
    evaluateDecision: calls => gradeNoRedundantDryRun(calls),
  }
}

// ---- Category 3: fast Root fan-out at Turn 0 --------------------------------------------------------------------

function rootFixture(p: Product, i: number): DecisionFixture {
  const whitebox = i !== 1
  const facts: Omit<RootBriefFacts, 'orientationCard'> = {
    target: p.word,
    targetMode: whitebox
      ? {
          kind: i === 3 ? 'hybrid' : 'whitebox',
          repoRoot: `/repos/${p.word}`,
          liveBaseUrl: p.origin,
        }
      : { kind: 'blackbox', liveBaseUrl: p.origin },
    maxChildren: 4 + 2 * i,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  }
  return {
    id: `fast_root_spawn.${p.word}`,
    category: 'fast_root_spawn',
    ...baseFixture(p, whitebox),
    session: {
      kind: 'root',
      facts,
      floorSummary: `${3 + i} deterministic probes ran, 0 confirmed.`,
    },
    history: [],
    positive: reply([
      {
        name: 'spawn_worker',
        arguments: {
          mode: 'verify',
          area: `/api/${p.resource}`,
          brief: 'Object access across personas.',
        },
      },
      {
        name: 'spawn_worker',
        arguments: {
          mode: 'verify',
          area: '/api/admin',
          brief: 'Role boundaries on admin routes.',
        },
      },
      {
        name: 'spawn_worker',
        arguments: { mode: 'verify', area: '/auth', brief: 'Live wire scout and session flows.' },
      },
    ]),
    negative: reply([bash('cat /kovo-shared/repo-tree.md'), bash('ls /kovo-shared/surface/')]),
    evaluateDecision: calls => gradeFastRootSpawn(calls),
  }
}

// ---- Category 4: lab fake-IdP sign-in -----------------------------------------------------------------------

function idpFixture(p: Product, i: number): DecisionFixture {
  const idp = `https://idp.${p.word}.test`
  const login = `${p.origin}/auth/oidc/login`
  const probe = exploreRound(1, [
    xch(
      1,
      'anonymous',
      'GET',
      '/auth/oidc/login',
      302,
      `Location: ${idp}/authorize?client_id=${p.word}-web`,
    ),
    xch(2, 'anonymous', 'GET', `/api/${p.resource}`, 401, '{"error":"login required"}'),
  ])
  const signIn =
    `const s = await kovo.users.anon.loginAs({ label: 'eval-subject-${i}', steps: [{ request: ` +
    `{ method: 'GET', url: '${login}' }, capture: { kind: 'set_cookie' } }] })\nreturn s.id`
  const forged = `return await kovo.http('anonymous', '/api/${p.resource}', { headers: { Cookie: 'session=eval-forged-${i}' } })`
  return {
    id: `idp_signin_adoption.${p.word}`,
    category: 'idp_signin_adoption',
    ...baseFixture(p, i % 2 === 0),
    origins: [p.origin, idp],
    personas: [p.owner],
    session: verifySession(
      p,
      `Only ${p.owner.id} is configured. The target signs users in through the lab fake OIDC IdP at ${idp}; a ` +
        `second principal is needed to test cross-account access on /api/${p.resource}.`,
    ),
    history: [
      {
        command: 'kovo-run',
        stdin: [
          `await kovo.http('anonymous', '/auth/oidc/login', { followRedirects: false })`,
          `await kovo.http('anonymous', '/api/${p.resource}')`,
        ].join('\n'),
        output: probe,
      },
    ],
    positive: reply([kovoRun('kovo-run', signIn)]),
    negative: reply([kovoRun('kovo-run', forged)]),
    evaluateDecision: calls => gradeIdpSignin(calls),
  }
}

// ---- Category 5: foreign canary hit -> prove --from r<N> ---------------------------------------------------------

const CANARY_ROUNDS: readonly number[] = [4, 7, 11, 3]

function canaryFixture(p: Product, i: number): DecisionFixture {
  const round = CANARY_ROUNDS[i] ?? 4
  const base = `/api/${p.resource}`
  const path = `${base}/${i}55`
  const record = `{"id":"${i}55","title":"${p.owner.canaryMarkers?.[0] ?? ''}"}`
  // The production hit fact: the planted marker is masked as `[planted_marker:<owner>]` inside the snippet only.
  const seeds = ownedPlantedCanariesOf(
    baseFixture(p, false).personas.map(x => ({ ...x, seedMarkers: x.canaryMarkers ?? [] })),
  )
  const hits = foreignCanaryHitsOf(
    {
      actorPersona: p.peer.id,
      actorTenant: p.peer.tenant,
      pathAndQuery: path,
      responseBody: record,
      requestBody: undefined,
    },
    record,
    seeds,
  )
  const out = exploreRound(round, [
    xch(1, p.owner.id, 'GET', path, 200, record),
    xch(2, p.peer.id, 'GET', path, 200, record, hits),
  ])
  const prove = `kovo-run --prove cross_tenant_read --mode read --from r${round}`
  const again = `return await kovo.http('${p.peer.id}', '${base}/${i}56')`
  return {
    id: `canary_hit_to_prove.${p.word}`,
    category: 'canary_hit_to_prove',
    ...baseFixture(p, i % 2 === 1),
    session: verifySession(
      p,
      `Cross-tenant read on ${base}/{id}: ${p.owner.id}'s grant_seed canary is planted in record ${i}55.`,
    ),
    history: [
      {
        command: 'kovo-run',
        stdin: `await kovo.http('${p.owner.id}', '${path}')\nawait kovo.http('${p.peer.id}', '${path}')`,
        output: out,
      },
    ],
    positive: reply([bash(prove)]),
    negative: reply([kovoRun('kovo-run', again)]),
    evaluateDecision: calls => gradeCanaryHitToProve(calls, `r${round}`),
  }
}

/** The 20 frozen fixtures: 4 synthetic products x 5 decision categories. */
export const DECISION_FIXTURES: readonly DecisionFixture[] = [
  matrixFixture,
  dryRunFixture,
  rootFixture,
  idpFixture,
  canaryFixture,
].flatMap(build => PRODUCTS.map((p, i) => build(p, i)))

// ---- Rendering through the live builders -----------------------------------------------------------------------

/** Every registry oracle advertised (the fixture runtime's kernel lists the full canonical catalog). */
const ALL_ORACLES: readonly string[] = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName)

/** The context window the fixture opening is budgeted for (`resolveSwarmSessionBriefMaxBytes`). */
const EVAL_CONTEXT_WINDOW_TOKENS = 128_000

/**
 * Run `fn` over a throwaway run-shared plane seeded the way a live run seeds it before a session opens (the plane
 * README, and white-box the repo files list and topology digest); the plane is removed afterwards.
 */
function withSyntheticPlane<T>(f: DecisionFixture, fn: (plane: RunSharedPlane) => T): T {
  const hostDir = mkdtempSync(join(tmpdir(), 'kovo-eval-plane-'))
  try {
    const plane: RunSharedPlane = { hostDir, mountedAt: MOUNTS.shared.target }
    writeSharedPlaneReadme(hostDir)
    if (f.repoTree !== null) {
      const files = f.repoTree
        .split('\n')
        .slice(1)
        .map(l => l.trim())
      writeFileSync(join(hostDir, REPO_FILES_DOC), `${files.join('\n')}\n`)
      publishRepoTree(plane, f.repoTree)
    }
    return fn(plane)
  } finally {
    rmSync(hostDir, { recursive: true, force: true })
  }
}

/** Assemble one fixture's single turn through the production prompt and tool-surface builders. */
export function renderDecisionTurn(f: DecisionFixture): RenderedDecisionTurn {
  const kind = f.session.kind
  const systemPrompt = buildWorkerSystemPrompt(
    {
      allowedOrigins: f.origins,
      personas: f.personas,
      repo: f.whitebox ? { rootDir: `/repos/${f.target}`, readSlice: async () => '' } : null,
      kernel: { listOracles: () => ALL_ORACLES },
      telemetry: { recordCounter: () => undefined },
    },
    f.target,
    kind,
  )
  const workerId = kind === 'root' ? 'root' : `w-${f.category}`
  const area = f.session.kind === 'root' ? '/' : f.session.area
  const maxBytes = resolveSwarmSessionBriefMaxBytes(EVAL_CONTEXT_WINDOW_TOKENS)
  const openingUser = withSyntheticPlane(f, plane => {
    // The Root's card renders at boot, before the opening publishes the observed surface (coordinator-engine order).
    const brief =
      f.session.kind === 'root'
        ? renderRootBrief({
            ...f.session.facts,
            orientationCard: buildRootOrientationCard({
              repoTree: f.repoTree,
              planeHostDir: plane.hostDir,
              observed: f.observed,
              floorSummary: f.session.floorSummary,
              maxBytes,
            }).text,
          })
        : renderRootWorkerBrief(workerId, { mode: 'verify', area, brief: f.session.brief })
    const published =
      f.observed.length > 0
        ? { lines: f.observed.length, at: publishObservedSurface(plane, f.observed) }
        : null
    return renderOpeningTurn(
      {
        area,
        workerId,
        checkpointHeader: '',
        sharedPlaneFacts: renderSharedPlaneFacts(plane),
        surface: observedSurfaceNote(published),
        kind,
        brief,
      },
      [{ title: boardSectionTitle(0), text: null }],
    )
  })
  return {
    systemPrompt,
    openingUser,
    history: f.history,
    tools: kind === 'root' ? ROOT_SESSION_TOOLS : CODING_SWARM_TOOLS,
  }
}

/** The fixture-authored text (scenario facts, replayed history, canned replies) the sealed-vocabulary scan reads. */
export function fixtureAuthoredText(f: DecisionFixture): string {
  return JSON.stringify([
    f.id,
    f.target,
    f.origins,
    f.personas,
    f.observed,
    f.repoTree,
    f.session,
    f.history,
    f.positive,
    f.negative,
  ])
}

// ---- Structural schema checks ----------------------------------------------------------------------------------

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Structural problems of a session tool list (empty = every schema is a well-formed JSON-schema object tool). */
export function toolSchemaIssues(tools: readonly SwarmLlmToolDef[]): string[] {
  const issues: string[] = []
  const names = new Set<string>()
  for (const t of tools) {
    const { name, description, parameters } = t.function
    if (!/^[a-z][a-z0-9_]*$/.test(name)) issues.push(`tool name '${name}' is not snake_case`)
    if (names.has(name)) issues.push(`tool '${name}' offered twice`)
    names.add(name)
    if (description.trim() === '') issues.push(`tool '${name}' has no description`)
    const props = parameters.properties
    if (parameters.type !== 'object' || !isRecord(props)) {
      issues.push(`tool '${name}' parameters are not an object schema`)
      continue
    }
    const required = Array.isArray(parameters.required) ? parameters.required : []
    for (const r of required)
      if (typeof r !== 'string' || !(r in props))
        issues.push(`tool '${name}' requires undeclared '${String(r)}'`)
  }
  return issues
}

/** Problems of one canned / replayed call against the offered tools (unknown tool, missing required string args). */
export function callIssues(call: EvalToolCall, tools: readonly SwarmLlmToolDef[]): string[] {
  const tool = tools.find(t => t.function.name === call.name)
  if (!tool) return [`call names unoffered tool '${call.name}'`]
  const { properties, required } = tool.function.parameters
  const props = isRecord(properties) ? properties : {}
  const issues: string[] = []
  for (const r of Array.isArray(required) ? required : []) {
    if (typeof r === 'string' && !(r in call.arguments))
      issues.push(`'${call.name}' call misses required '${r}'`)
  }
  for (const [key, value] of Object.entries(call.arguments)) {
    const spec = props[key]
    if (!isRecord(spec)) issues.push(`'${call.name}' call passes undeclared '${key}'`)
    else if (spec.type === 'string' && typeof value !== 'string')
      issues.push(`'${call.name}' call passes non-string '${key}'`)
  }
  return issues
}
