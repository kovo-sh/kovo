/**
 * `$0` pre-live gate for the two harness regressions Live Flash Preview `ff193b10c733` hit (hermetic, < 5s):
 *
 * 1. JSON `null` tolerance: DeepSeek Flash emits `"lead": null, "attempt": null` for omitted optional tool
 *    arguments. Every coding-swarm tool schema (`bash` + the Root control tools) is driven through its REAL
 *    dispatcher with `null` on each optional property (singly and all at once): none may answer with an
 *    argument / validation error. A wrong-typed value on the same property must still be refused (non-vacuous).
 * 2. Prompt-vs-SDK drift: every `kovo.<verb>` the rendered coding-swarm prompts recommend (system prompts of every
 *    session kind, every session tool schema, the Root / worker briefs) is a member of the generated `kovo.d.ts`
 *    `KovoSandbox` AND has a usage example (`kovo.<verb>(` / `kovo.<verb>.x`) in a page a worker can read:
 *    the `/kovo-shared/docs` topic pages (`prove-sdk-docs.ts`) or the `/kovo-sdk` tree (`KOVO_SDK_DOCS`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  COORDINATOR_SWARM_TOOLS,
  SWARM_LENSES,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
  renderWorkerFocusLines,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { ROOT_SESSION_TOOLS } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmToolCall,
  SwarmLlmToolDef,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'

// ---------------------------------------------------------------------------------------------------------------
// Check 1 — JSON null on optional tool arguments
// ---------------------------------------------------------------------------------------------------------------

interface JsonSchemaProp {
  readonly type?: string
  readonly enum?: readonly string[]
}
interface ObjectSchema {
  readonly properties: Readonly<Record<string, JsonSchemaProp>>
  readonly required: readonly string[]
}

const schemaOf = (tool: SwarmLlmToolDef): ObjectSchema => {
  const p = tool.function.parameters as Partial<ObjectSchema>
  assert.ok(p.properties && Array.isArray(p.required), `${tool.function.name}: object schema`)
  return { properties: p.properties, required: p.required }
}

const optionalKeys = (s: ObjectSchema): string[] =>
  Object.keys(s.properties).filter(k => !s.required.includes(k))

/** A schema-valid value for a required property (an enum's first member, else a plain non-empty value). */
function validValue(prop: JsonSchemaProp): unknown {
  if (prop.enum !== undefined) return prop.enum[0]
  switch (prop.type) {
    case 'string':
      return 'src/a'
    case 'integer':
    case 'number':
      return 1
    default:
      return assert.fail(`no valid fixture for required schema type ${String(prop.type)}`)
  }
}

/** A value of the wrong JSON type for a property (the validator must still refuse it). */
const wrongTypeValue = (prop: JsonSchemaProp): unknown => (prop.type === 'string' ? 42 : 'x')

const call = (name: string, args: Record<string, unknown>): SwarmLlmToolCall => ({
  id: `c-${name}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

function rootHarness() {
  const waits: (number | undefined)[] = []
  const launched: string[] = []
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec.workerId),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => launched.length,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async waitSec => {
      waits.push(waitSec)
      return { text: '{}', reports: 0, openLeads: 0 }
    },
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0,
    elapsedSec: () => 0,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 6, deadlineMs: 1_000_000 + 1_200_000 },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    now: () => 1_000_000,
  })
  return { root, waits }
}

/** One tool call through its real dispatcher: `null` = accepted, else the argument-error text. */
type ArgVerdict = string | null

async function dispatchRoot(name: string, args: Record<string, unknown>): Promise<ArgVerdict> {
  const { root } = rootHarness()
  const out = await root.dispatch(call(name, args))
  // A Root argument error is the `<tool>: ...` usage line; `[host facts]` refusals and results are accepted calls.
  return out.kind === 'output' && out.text.startsWith(`${name}:`) ? out.text : null
}

async function dispatchBash(args: Record<string, unknown>): Promise<ArgVerdict> {
  const counters: string[] = []
  const ok = { text: '', exitCode: 0 }
  const out = await dispatchCodingSwarmToolCall(call('bash', args), {
    kovoRun: async () => ok,
    kovoBoard: () => ok,
    kovoGraph: () => ok,
    shell: async () => ok,
    counter: n => void counters.push(n),
  })
  const argError = counters.find(c => c === 'tool.malformed_args' || c === 'tool.invalid_args')
  return argError === undefined ? null : `${argError}: ${out.text}`
}

const ROOT_CONTROL = new Set(COORDINATOR_SWARM_TOOLS.map(t => t.name))
const BASH = new Set(CODING_SWARM_TOOLS.map(t => t.function.name))

function dispatcherOf(name: string): (args: Record<string, unknown>) => Promise<ArgVerdict> {
  if (ROOT_CONTROL.has(name)) return args => dispatchRoot(name, args)
  if (BASH.has(name)) return dispatchBash
  return assert.fail(`${name}: coding-swarm tool without a dispatcher in this gate`)
}

const requiredArgs = (s: ObjectSchema): Record<string, unknown> =>
  Object.fromEntries(s.required.map(k => [k, validValue(s.properties[k]!)]))

describe('check 1: every coding-swarm tool accepts JSON null for omitted optional args', () => {
  const tools = ROOT_SESSION_TOOLS

  it('covers every worker and Root tool schema (never vacuous)', () => {
    const names = tools.map(t => t.function.name).sort()
    assert.deepEqual(names, [...BASH, ...ROOT_CONTROL].sort())
    const withOptional = tools.filter(t => optionalKeys(schemaOf(t)).length > 0)
    for (const n of ['bash', 'spawn_worker', 'wait_for_workers'])
      assert.ok(
        withOptional.some(t => t.function.name === n),
        `${n} declares optional args`,
      )
  })

  for (const tool of tools) {
    const name = tool.function.name
    it(`${name}: null on each optional arg (singly and all at once) is "omitted"`, async () => {
      const s = schemaOf(tool)
      const dispatch = dispatcherOf(name)
      const base = requiredArgs(s)
      assert.equal(await dispatch(base), null, `${name}: the required-only call is valid`)
      const optional = optionalKeys(s)
      for (const key of optional) {
        assert.equal(await dispatch({ ...base, [key]: null }), null, `${name}.${key}: null`)
        assert.notEqual(
          await dispatch({ ...base, [key]: wrongTypeValue(s.properties[key]!) }),
          null,
          `${name}.${key}: a wrong-typed value is still refused`,
        )
      }
      const allNull = Object.fromEntries(optional.map(k => [k, null]))
      assert.equal(await dispatch({ ...base, ...allNull }), null, `${name}: every optional null`)
    })
  }

  it('wait_for_workers forwards a null waitSec as omitted (undefined), never as a value', async () => {
    const { root, waits } = rootHarness()
    await root.dispatch(call('wait_for_workers', { waitSec: null }))
    assert.deepEqual(waits, [undefined])
  })

  it('spawn_worker with mode null spawns the default verify worker', async () => {
    const { root } = rootHarness()
    const out = await root.dispatch(
      call('spawn_worker', { mode: null, area: 'src/a', brief: 'b', lens: null, lead: null }),
    )
    assert.equal(out.kind, 'output')
    assert.match(out.kind === 'output' ? out.text : '', /^spawned w1 mode=verify /)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Check 2 — every kovo.<verb> a prompt recommends is declared in kovo.d.ts and has a /kovo-sdk usage example
// ---------------------------------------------------------------------------------------------------------------

const TARGET = 'http://app.test'
const SESSION_KINDS: readonly SwarmSessionKind[] = ['root', 'child_audit', 'child_verify']

function promptRuntime(repo: boolean) {
  return {
    repo: repo ? { root: '/repo', readFile: async () => '', listFiles: async () => [] } : null,
    allowedOrigins: [TARGET],
    personas: [
      { id: 'owner', authenticated: true, tenant: 't1', role: null },
      { id: 'outsider', authenticated: true, tenant: 't2', role: null },
    ],
    telemetry: { recordCounter: () => {} },
    kernel: { listOracles: () => ['bola', 'tenancy_canary', 'query_differential'] },
  }
}

/** Every model-visible prompt surface of a coding-swarm run, rendered exactly as the sessions receive it. */
function renderedPromptSurfaces(): Readonly<Record<string, string>> {
  const out: Record<string, string> = {}
  for (const repo of [true, false])
    for (const kind of SESSION_KINDS)
      out[`system:${kind}:repo=${repo}`] = buildWorkerSystemPrompt(
        promptRuntime(repo) as never,
        TARGET,
        kind,
      )
  for (const t of ROOT_SESSION_TOOLS)
    out[`tool:${t.function.name}`] =
      `${t.function.description}\n${JSON.stringify(t.function.parameters)}`
  for (const targetMode of [
    { kind: 'blackbox', liveBaseUrl: TARGET } as const,
    { kind: 'whitebox', repoRoot: '/repo', liveBaseUrl: TARGET } as const,
  ])
    out[`root-brief:${targetMode.kind}`] = renderRootBrief({
      target: TARGET,
      targetMode,
      orientationCard: 'Host deterministic floor (already ran): floor: 0 confirmed',
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
  for (const mode of ['audit', 'verify'] as const)
    out[`worker-brief:${mode}`] = renderRootWorkerBrief('w1', { mode, area: 'src', brief: 'b' })
  for (const lens of SWARM_LENSES)
    out[`focus:${lens}`] = renderWorkerFocusLines({
      lens,
      attempt: { group: 'g', slot: 1, k: 2 },
      leadLine: null,
    }).join('\n')
  return out
}

/** `kovo.<verb>` identifiers (a `kovo.d.ts` / `kovo.md` file name is a path, not a verb). */
const kovoVerbs = (text: string): string[] => [
  ...new Set(
    [...text.matchAll(/(?<![\w$/-])kovo\.([A-Za-z_$][\w$]*)(?!\.(?:ts|md|json)\b)/g)].map(
      m => m[1]!,
    ),
  ),
]

/** Members of the generated `interface KovoSandbox` (the `kovo` global's type in `kovo.d.ts`). */
function declaredSandboxMembers(dts: string): Set<string> {
  const body = /\ninterface KovoSandbox \{\n([\s\S]*?)\n\}\n/.exec(dts)?.[1]
  assert.ok(body !== undefined, 'kovo.d.ts declares interface KovoSandbox')
  return new Set([...body.matchAll(/^ {2}readonly ([A-Za-z_$][\w$]*)\??:/gm)].map(m => m[1]!))
}

/** Every SDK page a worker can read: `/kovo-shared/docs/*.md` topics and the `/kovo-sdk` tree (incl. `kovo.d.ts`). */
function sdkDocCorpus(): string {
  return [
    ...renderProveSdkDocs().map(d => d.markdown),
    ...Object.values(KOVO_SDK_DOCS).map(render => render()),
  ].join('\n')
}

/** A usage example: a call, or a member read off the verb (`kovo.users.owner`, `kovo.browser.visit(`). */
const hasUsageExample = (corpus: string, verb: string): boolean =>
  new RegExp(`(?<![\\w$])kovo\\.${verb.replace(/\$/g, '\\$')}\\s*(?:\\(|\\.[A-Za-z_$]|\\[)`).test(
    corpus,
  )

describe('check 2: prompt kovo.<verb> parity with kovo.d.ts and /kovo-sdk', () => {
  const surfaces = renderedPromptSurfaces()
  const dts = renderKovoSdkDts()
  const declared = declaredSandboxMembers(dts)
  const corpus = sdkDocCorpus()
  const recommended = new Map<string, string[]>()
  for (const [surface, text] of Object.entries(surfaces))
    for (const verb of kovoVerbs(text))
      recommended.set(verb, [...(recommended.get(verb) ?? []), surface])

  it('the extractor and corpus are never vacuous', () => {
    assert.ok(recommended.has('prove'), 'the system prompts recommend kovo.prove')
    assert.ok(declared.has('http') && declared.has('diff') && declared.size >= 10)
    assert.deepEqual(kovoVerbs('cat /kovo-shared/kovo.d.ts; kovo.http(a); kovo.users.owner'), [
      'http',
      'users',
    ])
    assert.equal(hasUsageExample('`kovo.matrix` result', 'matrix'), false)
    assert.equal(hasUsageExample("kovo.mint('victimCanary')", 'mint'), true)
    assert.equal(declared.has('gett'), false)
  })

  it('every recommended verb is a declared KovoSandbox member of kovo.d.ts', () => {
    const undeclared = [...recommended].filter(([verb]) => !declared.has(verb))
    assert.deepEqual(
      undeclared.map(([verb, where]) => `kovo.${verb} (${where.join(', ')})`),
      [],
    )
  })

  it('every recommended verb has a usage example in the readable SDK docs', () => {
    const missing = [...recommended].filter(([verb]) => !hasUsageExample(corpus, verb))
    assert.deepEqual(
      missing.map(([verb, where]) => `kovo.${verb} (${where.join(', ')})`),
      [],
    )
  })
})
