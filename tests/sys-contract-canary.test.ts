/**
 * Systemic Stream B — Fast CI Canary Stress & Contract Gate.
 *
 * Prevents runtime ↔ prompt/skill ↔ tool-schema drift and hardcoded micro-cap regressions:
 *   1. Prompt ↔ Skill ↔ Runtime Contract Lint:
 *      - Checks the live coding-swarm prompts, tool schemas and SDK docs against the CLI and oracle registry.
 *      - Extracts every fenced ts/typescript/js snippet mentioning `kovo_verify`, `ctx.`, or
 *        `seal_capability` from `src/server/agent-prompts.ts`.
 *      - Asserts zero retired selectors (`regex` in `seal_capability`/`seal`), zero metadata-only
 *        `kovo_verify` calls missing `script`/`scriptPath`, and zero v8 benchmark literals.
 *   2. RunSafetyBudgets Policy + Finite Custody Ceilings:
 *      - Verifies default/scaled/env-configured budgets and strict CAPACITY_EXCEEDED enforcement on
 *        `DerivedCapabilityVault`.
 *   3. Isolated Multi-Cell Credential Preflight Smoke:
 *      - Runs `prepareIsolatedDataDir` + `acquireCredentialsDirEnv` concurrently across 3 temp
 *        cells, asserting real `0700` dirs (never symlinks), zero copied keys, and strict M-15
 *        symlink refusal.
 *   5. R4-H-3 / R3-08 security-primitive production reachability, pinned to the live coding-prove path.
 */
import { EFFECT_POLICY_OPEN } from '../src/server/core/ports/reject-reason-codes.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { scanLegacyBans } from '../scripts/lib/architecture-legacy-bans.ts'
import { formatCliHelp } from '../scripts/lib/cli-args.ts'
import { parseAgentEnvelope } from '../src/shared/agent-contract/index.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import test, { after, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runInContext } from 'node:vm'
import ts from 'typescript-v6'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'

import { coordinatorInstructions } from '../src/server/runtime/agent/agent-prompts.ts'
import {
  evaluateStepUpFactorBypass,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { RECORD_COVERAGE_CONTRACT, coverageStatusRank } from '../src/server/coverage-category.ts'
import { coverageClosureStatuses } from '../src/domain.ts'
import {
  DerivedCapabilityVault,
  DerivedCustodyError,
} from '../src/server/boundary/custody/derived.ts'
import {
  CREDENTIALS_DIR_ENV,
  privateModelProfiles,
  resolveCredentialsDir,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_ENV_KEYS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
  resolveRunSafetyBudgets,
} from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import {
  HostMintedOracle,
  verifyHostExpressionProbe,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import {
  TERMINAL_CLASS_CONTRACT,
  resolveTerminalContract,
} from '../src/server/v8-oracle-hydrate.ts'
import {
  acquireCredentialsDirEnv,
  openCellStore,
  prepareIsolatedDataDir,
} from '../scripts/benchmark-realistic.ts'
import {
  V8_CONTAMINATION_RULES,
  scanTextForContamination,
} from '../scripts/check-v8-contamination.ts'
import { SECURITY_GUARD_ENTRY_REGISTRY } from '../scripts/check-security-optional.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  ROOT_TERMINAL_DISPOSITIONS,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { ROOT_SESSION_TOOLS, sessionTools } from '../src/server/engine/coding-swarm/root-session.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  NON_DESTRUCTIVE_SAFETY_RULES,
  sessionKindOf,
  WORKER_WORKFLOW_LINE,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  KOVO_SDK_DIR,
  KOVO_SDK_DTS_FILE,
  renderKovoRunHelp,
  parseKovoRunCommand,
  renderKovoRunDiscoveryLine,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  KOVO_SDK_ORACLE_DOCS_DIR,
} from '../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { KOVO_RUN_FLAG_SPEC } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  renderKovoSdkDts,
  renderRunKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import { NO_BROWSER_RECEIPT, runDiffArms } from '../src/server/verify/coding-prove/prove-diff.ts'
import {
  newRoundPhaseLedger,
  type DiffCallRecord,
} from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { oobMintCarrierOf } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { SDK_MINT_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { KOVO_LOGIN_AS_FORM } from '../src/server/verify/coding-prove/sdk-inline-forms.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-web-response.ts'
import {
  KOVO_HTTP_OPTION_KEYS,
  normalizeProveHttpCall,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { PROVE_WITNESS_KINDS } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { OPTION7_PI_TOOLS, option7ActiveTools } from '../src/server/engine/live-turn-driver.ts'
import { booleanPairCarrierRejection } from '../src/server/verify/coding-prove/boolean-carrier-guard.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { kovoRunCommandOf } from './helpers/kovo-run-command.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const promptOrigin = 'https://first.test'
const oracleNames = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName)
const promptRuntime: WorkerPromptRuntime = {
  allowedOrigins: [promptOrigin],
  personas: [{ id: 'first', authenticated: true, tenant: 'tenant-a', role: 'member' }],
  repo: null,
  kernel: { listOracles: () => oracleNames },
  telemetry: { recordCounter: () => {} },
}
const sessionKinds = ['root', 'child_prover'] as const satisfies readonly SwarmSessionKind[]
const workerPrompt = (kind: SwarmSessionKind) =>
  buildWorkerSystemPrompt(promptRuntime, promptOrigin, kind)

test('live worker prompts and schemas advertise one registry catalog to each verification session', () => {
  const docs = renderKovoSdkDts()
  const oracleDocs = Object.values(KOVO_SDK_ORACLE_DOCS)
    .map(render => render())
    .join('\n')
  for (const kind of sessionKinds) {
    const prompt = workerPrompt(kind)
    const tools =
      kind === 'root'
        ? ROOT_SESSION_TOOLS
        : sessionTools({
            kind: 'subworker',
            duty: 'prover',
            brief: '',
          })
    const opening = [
      prompt,
      ...tools.map(t => `${t.function.name}\n${t.function.description}`),
    ].join('\n')
    // The CLI forms are documented once, in the generated bash tool schema; the prompt never restates them.
    assert.equal(prompt.includes('--dry-run'), false, kind)
    assert.equal(prompt.includes('--oracle'), false, kind)
    assert.equal(opening.match(/\bfinish_scan\b/g)?.length ?? 0, kind === 'root' ? 1 : 0, kind)
    // DJ-PROVE S1: one universal `kovo.probe` marker replaces the per-prompt oracle menu (catalog: `kovo-run --help`).
    assert.equal(opening.match(/^Proofs: mark the ONE probe once/gm)?.length ?? 0, 1, kind)
    assert.equal(prompt.includes('Oracles, name (aliases'), false, kind)
    for (const witness of PROVE_WITNESS_KINDS)
      assert.ok(prompt.includes(witness), `${kind}: witness ${witness}`)
    const [head, facts] = prompt.split('\nRun facts:\n') as [string, string]
    const factLines = facts.split('\n')
    const hasSection = (section: string) => head.includes(section)
    // Every session, audit included, runs the full Script API (FCJ-DISPATCH-3: no audit egress block).
    assert.equal(head.includes('kovo-run calls are refused'), false, kind)
    assert.equal(hasSection(CODING_SWARM_PROOF_API_PREAMBLE), true, kind)
    // The probe-first workflow line is a verify worker's; the Root fans leased areas out to workers instead.
    assert.equal(hasSection(WORKER_WORKFLOW_LINE), kind === 'child_prover', kind)
    // Capability facts are typed Tier-2 run facts: no premise-gap / peer-tier pivot prose rides any static head.
    for (const pivot of ['typedDenial=false', 'owner_does_not_outrank_probe', 'peer_pivot='])
      assert.equal(head.includes(pivot), false, `${kind}: ${pivot}`)
    assert.equal(head.split(NON_DESTRUCTIVE_SAFETY_RULES).length, 2, kind)
    assert.match(NON_DESTRUCTIVE_SAFETY_RULES, /writes that reach the live target persist/)
    assert.doesNotMatch(NON_DESTRUCTIVE_SAFETY_RULES, /kovo\.probe writes persist/)
    const bash = tools.find(t => t.function.name === 'bash')!.function.description.split('\n')
    // The SDK docs pointer lives once, in the bash discovery line (the prompt never repeats it).
    assert.equal(prompt.includes(`${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE}`), false, kind)
    assert.ok(
      renderKovoRunDiscoveryLine().includes(
        `${KOVO_SDK_DIR}/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md`,
      ),
    )
    assert.equal(bash.filter(line => line === renderKovoRunDiscoveryLine()).length, 1, kind)
    assert.equal(opening.match(/kovo-board fact /g)?.length, 1, kind)
    assert.equal(opening.match(/--mode <mode>/g)?.length, 1, kind)
    // A single-tenant run's facts close on the kernel's typed capability verdicts (missing key, then oracles), then
    // the host primitive that adds the missing principal.
    assert.deepEqual(factLines.slice(-4), [
      'Unwitnessed capability (distinct_tenants): cross_tenant_read, cross_tenant_write, tenancy_handle_squat, ' +
        'egress_exfil, dual_tenant_abac',
      'Unwitnessed capability (ranked_same_tenant_pair): intra_tenant_rbac, sensitive_disclosure',
      'Unwitnessed capability (same_tenant_principal_pair): cross_account_enrollment',
      'An unwitnessed pairing needs another principal: on an SSO / OIDC sign-in target, mint one now with ' +
        'kovo.users.anon.loginAs({ label, steps }).',
    ])
  }
  // The explicit `--prove <oracle>` catalog is one on-demand registry render: every routable name and alias in
  // `kovo-run --help`, every dialect mode / id in its `/kovo-sdk/oracles/<oracle>.md` contract.
  const help = renderKovoRunHelp()
  for (const name of oracleNames)
    assert.ok(help.includes(name), `oracle ${name} in kovo-run --help`)
  for (const route of describeOracles())
    for (const alias of route.aliases)
      assert.ok(help.includes(alias), `${route.canonical} alias ${alias} in kovo-run --help`)
  for (const d of DEFAULT_PROVE_DIALECTS_CATALOG.dialects) {
    assert.ok(
      oracleDocs.includes(d.mode),
      `dialect ${d.id} mode ${d.mode} in /kovo-sdk/oracles/*.md`,
    )
    assert.ok(oracleDocs.includes(d.id), `dialect ${d.id} documented in /kovo-sdk/oracles/*.md`)
    for (const mint of d.mintKinds)
      assert.ok(docs.includes(mint), `dialect ${d.id} mint ${mint} in kovo.d.ts`)
  }
  assert.ok(FINISH_SCAN_PI_TOOL.description.includes(ROOT_TERMINAL_DISPOSITIONS.join(' | ')))
  type ToolSchema = { required: string[]; properties: Record<string, { enum?: string[] }> }
  const finishSchema = FINISH_SCAN_PI_TOOL.parameters as ToolSchema
  assert.deepEqual(finishSchema.properties.disposition!.enum, [...ROOT_TERMINAL_DISPOSITIONS])
  assert.deepEqual(finishSchema.required, ['disposition', 'summary'])
  assert.deepEqual((MESSAGE_WORKER_PI_TOOL.parameters as ToolSchema).required, [
    'workerId',
    'message',
  ])
})

test('the Root brief times initial spawns ahead of the first kovo-run, outside every static prompt head', () => {
  const overlap =
    /when you delegate, spawn your initial workers on Turn 0, ahead of or in the same turn as your first kovo-run/
  const modes = [
    { kind: 'blackbox', liveBaseUrl: promptOrigin },
    { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: promptOrigin },
  ] as const
  for (const targetMode of modes) {
    const brief = renderRootBrief({
      ...{ target: promptOrigin, targetMode, maxChildren: 4 },
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.match(brief, overlap)
    assert.match(
      brief,
      /give each worker one cohesive module or directory \(not a bundle of several\)/,
    )
    // Only a black-box run works from the operation rows; with source mounted its auditors' leads are the queue.
    assert.equal(
      /Warm workers pull their own next row from it once their area is covered: keep them running/.test(
        brief,
      ),
      targetMode.kind === 'blackbox',
    )
    // Conditional timing only: the model still decides whether to delegate.
    assert.doesNotMatch(brief, /\b(must|always|never probe|do not)\b[^.]*spawn_worker/i)
  }
  for (const kind of sessionKinds) assert.doesNotMatch(workerPrompt(kind), overlap)
})

test('rendered prompts, docs and tool schemas only reference mounted paths and valid CLI syntax', () => {
  const rootBrief = renderRootBrief({
    target: promptOrigin,
    targetMode: { kind: 'blackbox', liveBaseUrl: promptOrigin },
    maxChildren: 1,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })
  assert.equal(rootBrief.includes(FINISH_SCAN_PI_TOOL.name), false)
  const sources = [
    ...sessionKinds.map(workerPrompt),
    rootBrief,
    renderRootWorkerBrief('fixture', { area: 'src', brief: 'Review the assigned area.' }),
    ...ROOT_SESSION_TOOLS.map(t => t.function.description),
    ...ROOT_SESSION_TOOLS.map(t => JSON.stringify(t.function.parameters)),
    renderKovoSdkDts(),
    ...Object.values(KOVO_SDK_ORACLE_DOCS).map(render => render()),
  ]
  let helpCalls = 0
  let proveCalls = 0
  let exploreCalls = 0
  const helpRoute = describeOracles()[0]!
  for (const source of sources) {
    // The SDK docs are mounted at KOVO_SDK_DIR; the surface index only under the shared plane.
    assert.equal(source.includes(`/kovo-shared${KOVO_SDK_DIR}`), false)
    assert.equal(source.includes('/surface/'), false, 'no phantom /kovo-shared/surface/ pointer')
    for (const m of source.matchAll(/(?<=`)\bkovo-run\b|\bkovo-run(?= +\[?(?:--|<<))/g)) {
      const rest = source.slice(m.index + m[0].length)
      // A prose reference to a call type has no argv example.
      if (rest.startsWith(' --prove call ')) continue
      const syntax = rest.split(/\n|`| {2,}| \| | \(| \[?<<| prints /, 1)[0]!
      const argv = kovoRunArgvOf(
        syntax
          .replace(/\[(--[^\]]+)\]/g, '$1')
          .replaceAll("'<json>'", "'{}'")
          .replaceAll('<ms>', '60000'),
      )
      assert.ok(argv, syntax)
      // The worker dispatches help before the script parser. Substitute a registry name for the help placeholder.
      const helpArgs = argv.map(arg => {
        if (arg === '<oracle>' || arg === '<o>') return helpRoute.canonical
        if (arg === '<mode>') return helpRoute.spec.modes[0]!.mode
        return arg
      })
      const asked = parseKovoRunCommand(helpArgs)
      const isHelp = typeof asked !== 'string' && asked.kind === 'help'
      const scriptArgv = !isHelp
        ? argv
        : argv
            .filter(arg => arg !== '--help' && arg !== '-h')
            .map(arg => (arg === '--oracle' ? '--prove' : arg))
      const args = parseKovoRunCommand(scriptArgv)
      assert.ok(typeof args !== 'string', `kovo-run${syntax}: ${String(args)}`)
      if (isHelp) {
        helpCalls += 1
      } else if (args.kind === 'prove') {
        proveCalls += 1
      } else {
        exploreCalls += 1
      }
    }
  }
  assert.ok(helpCalls > 0 && proveCalls > 0 && exploreCalls > 0)
})

test('kovo.probe optional control: kovo.d.ts and runtime agree (NC-A1 nc-diff-preprobe)', async () => {
  const dts = renderKovoSdkDts()
  // SDK: `kovo.control` is a block of its own, so `kovo.probe` takes none and its result types `control` nullable.
  const probeResult = /interface KovoProveResult \{[\s\S]*?\n\}/.exec(dts)?.[0] ?? ''
  assert.ok(
    probeResult.includes('readonly probe: KovoResponse; readonly control: KovoResponse | null'),
    probeResult,
  )
  const probeOptions = /interface KovoProbeOptions \{[\s\S]*?\n\}/.exec(dts)?.[0] ?? ''
  assert.match(probeOptions, /readonly observe\?: /)
  assert.doesNotMatch(probeOptions, /\bcontrol\??: /)
  // Runtime: a probe without a control runs on the one differential engine; the control slot is never bound and is recorded `null`.
  const calls: DiffCallRecord[] = []
  const bound: ProveSlotMap[] = []
  const deps: Parameters<typeof runDiffArms>[0] = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: recorded => recorded.exchangeId,
    isOwnerCanary: () => false,
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: call => void calls.push(call),
    crossSite: { kind: 'none' },
  }
  const probeEx = { exchangeId: 'p1', method: 'DELETE', usedHandles: [] }
  const out = await runDiffArms(deps, newRoundPhaseLedger(), {
    setup: null,
    control: null,
    readbacks: NO_READBACKS,
    probe: async () => recordScopedExchange(probeEx as unknown as RecordedProveExchange),
    browserReceipt: () => NO_BROWSER_RECEIPT,
  })
  assert.deepEqual(out, { setup: undefined, control: null, probe: 'p1' })
  assert.deepEqual(bound, [{ single: { probe: 'p1' }, controls: [] }])
  assert.equal(calls[0]?.control, null)
})

/** The argv the host's own parser hands `kovo-run` for `args`. */
function kovoRunArgvOf(args: string): readonly string[] | undefined {
  const parsed = parseCodingSwarmCommand(`kovo-run ${args}`, undefined, 'execute')
  switch (parsed.kind) {
    case 'builtin':
      return parsed.argv
    case 'relay':
      return parsed.steps[0].argv
    default:
      return undefined
  }
}

test('live session heads have deterministic SHA-256 prefixes across run facts', () => {
  const otherRuntime: WorkerPromptRuntime = {
    ...promptRuntime,
    allowedOrigins: ['https://second.test'],
    repo: { rootDir: '/repos', readSlice: async () => '' },
    personas: [
      ...promptRuntime.personas!,
      {
        id: 'second',
        authenticated: true,
        tenant: 'tenant-b',
        role: 'owner',
        hasStepUpFactor: true,
      },
    ],
    kernel: { listOracles: () => oracleNames.slice(1) },
  }
  const expected = {
    root: 'd2deaa25f3a1e0559fe7b995ace87d69b389b3d38f08b1c1dd33d9f40b86c00c',
    child_prover: 'b35e36257758eee0f389312a91ff3a2f909d1d7b509293fa6f0d681d3aa97f79',
  }
  const split = (prompt: string) => {
    const [head, facts] = prompt.split('\nRun facts:\n')
    assert.ok(head && facts)
    return { head, facts }
  }
  for (const kind of sessionKinds) {
    const { head, facts } = split(workerPrompt(kind))
    const other = split(buildWorkerSystemPrompt(otherRuntime, 'https://second.test', kind))
    assert.notEqual(other.facts, facts, kind)
    assert.deepEqual(other.facts.split('\n').slice(-4), [
      'Unavailable this run (kernel): cross_tenant_read',
      'Unwitnessed capability (ranked_same_tenant_pair): intra_tenant_rbac, sensitive_disclosure',
      'Unwitnessed capability (same_tenant_principal_pair): cross_account_enrollment',
      'An unwitnessed pairing needs another principal: on an SSO / OIDC sign-in target, mint one now with ' +
        'kovo.users.anon.loginAs({ label, steps }).',
    ])
    assert.equal(other.head, head, kind)
    assert.equal(sha256(head), expected[kind], kind)
    assert.equal(workerPrompt(kind), workerPrompt(kind), kind)
  }
  const auditor = split(workerPrompt('child_auditor')).head
  assert.equal(
    split(buildWorkerSystemPrompt(otherRuntime, 'https://second.test', 'child_auditor')).head,
    auditor,
  )
  assert.equal(sha256(auditor), 'c3a63e4097cb8317000ee43511e99d07314fb5856d99a80a87a52126bbde6d0a')
  // Every live session role routes to its own head: every child of one duty shares one.
  const routed = [
    sessionKindOf({ kind: 'root', orchestrator: {} as never, brief: '' }),
    sessionKindOf({ kind: 'subworker', duty: 'auditor', brief: '' }),
    sessionKindOf({ kind: 'subworker', duty: 'prover', brief: '' }),
  ]
  assert.deepEqual([...routed].sort(), ['child_auditor', 'child_prover', 'root'])
})

test('zero-account prompt and recovery hints advertise the denied control versus identity variant route', () => {
  assert.ok(
    renderKovoRunHelp()
      .split('\n')
      .some(l => l.startsWith('  auth_bypass: ')),
  )
  // The control-vs-identity-variant choreography is the registry route note, rendered into its per-oracle doc.
  const doc = KOVO_SDK_ORACLE_DOCS['oracles/auth_bypass.md']!()
  assert.ok(doc.includes('`control` the target denies anonymously (401/403, or a 3xx redirect'))
  assert.ok(doc.includes('client-supplied identity header/cookie'))
  const spawn = COORDINATOR_SWARM_TOOLS.find(tool => tool.name === 'spawn_worker')
  // The route lives in the oracle doc only: the spawn_worker schema carries no choreography recipe of its own.
  assert.ok(!JSON.stringify(spawn?.parameters).includes('control_arm'))
})

test('the host starts no worker on a lead: no tool offers a mode and every session is told so', () => {
  const spawn = COORDINATOR_SWARM_TOOLS.find(tool => tool.name === 'spawn_worker')
  assert.ok(spawn)
  assert.equal(JSON.stringify(spawn.parameters).includes('"mode"'), false)
  assert.match(
    spawn.description,
    /The host starts no worker on a lead: to have an open one proved, pass it as lead or prove it yourself/,
  )
  for (const kind of ['root', 'child_prover'] as const)
    assert.match(
      workerPrompt(kind),
      /whoever claims a lead settles it; the host starts no worker on a lead and compares no two of them/,
    )
})

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function sha256(val: string): string {
  return createHash('sha256').update(val, 'utf8').digest('hex')
}

function walkRegularFiles(root: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const full = join(root, entry.name)
    if (entry.isSymbolicLink()) continue
    if (entry.isDirectory()) out.push(...walkRegularFiles(full))
    else if (entry.isFile()) out.push(full)
  }
  return out
}

function propertyNameText(name: ts.PropertyName): string | null {
  if (
    ts.isIdentifier(name) ||
    ts.isStringLiteral(name) ||
    ts.isNoSubstitutionTemplateLiteral(name)
  ) {
    return name.text
  }
  return null
}

function calleeTailName(expr: ts.LeftHandSideExpression): string | null {
  if (ts.isIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text
  return null
}

// ---------------------------------------------------------------------------
// Check 1 — Prompt ↔ Skill ↔ Runtime Contract Lint
// ---------------------------------------------------------------------------
test('Check 1: Prompt & skill fenced snippets obey SDK contract and anti-contamination', () => {
  interface ExtractedSnippet {
    source: string
    lang: string
    code: string
  }

  const promptSurfaces: Array<{ source: string; text: string }> = [
    {
      source: 'src/server/agent-prompts.ts#coordinatorInstructions',
      text: coordinatorInstructions,
    },
  ]

  // Also inspect raw agent-prompts.ts for any template-literal fenced blocks not yet rendered above.
  const rawPromptsSrc = readFileSync(
    join(
      REPO_ROOT,
      resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)),
    ),
    'utf8',
  )
  const rawSurfaces = [
    ...promptSurfaces,
    { source: 'src/server/agent-prompts.ts#raw', text: rawPromptsSrc },
  ]

  const FENCE_RE = /```(ts|typescript|js|javascript)\r?\n([\s\S]*?)```/gi
  const RELEVANT_RE = /\b(?:kovo_verify|seal_capability)\b|\bctx\./
  const seenCode = new Set<string>()
  const snippets: ExtractedSnippet[] = []

  for (const surface of rawSurfaces) {
    for (const match of surface.text.matchAll(FENCE_RE)) {
      const lang = (match[1] ?? '').toLowerCase()
      const code = match[2] ?? ''
      if (!RELEVANT_RE.test(code)) continue
      // Skip JS string-array source lines (e.g., `'```ts',` from rawPromptsSrc) since rendered prompt surfaces cover them cleanly.
      if (surface.source.endsWith('#raw') && /^\s*'/.test(code.trimStart())) continue
      const dedupeKey = code.trim()
      if (seenCode.has(dedupeKey)) continue
      seenCode.add(dedupeKey)
      snippets.push({ source: surface.source, lang, code })
    }
  }

  // Fenced-snippet floor retired with src/skills/ (c17-p3): prompts carry no fenced snippets today, so every snippet
  // that appears later is still linted/typechecked below.

  // 1a) AST + textual checks: zero retired `regex` selectors, zero metadata-only `kovo_verify` calls, zero benchmark literals.
  const BENCHMARK_ARCHETYPE_RE = /\b(?:paygrid|shipforge|nexusiam|connecthub)\b/i
  for (const sn of snippets) {
    assert.equal(
      BENCHMARK_ARCHETYPE_RE.test(sn.code),
      false,
      `Benchmark archetype literal leaked into ${sn.source}`,
    )
    assert.deepEqual(
      scanTextForContamination(sn.source, sn.code, V8_CONTAMINATION_RULES),
      [],
      `Contamination token found in snippet from ${sn.source}`,
    )
    assert.equal(
      /\b(?:seal_capability|seal)\s*\(\s*\{[^}]*\bregex\s*:/s.test(sn.code),
      false,
      `Retired regex selector found in ${sn.source}`,
    )

    const sf = ts.createSourceFile(
      `${sn.source}.ts`,
      sn.code,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS,
    )
    const walk = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const tail = calleeTailName(node.expression)
        if ((tail === 'seal_capability' || tail === 'seal') && node.arguments.length > 0) {
          const arg0 = node.arguments[0]!
          if (ts.isObjectLiteralExpression(arg0)) {
            for (const prop of arg0.properties) {
              if (
                (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) &&
                propertyNameText(prop.name) === 'regex'
              ) {
                assert.fail(`Retired \`regex\` selector in ${tail}({...}) inside ${sn.source}`)
              }
            }
          }
        }
        if (tail === 'kovo_verify' && node.arguments.length > 0) {
          const arg0 = node.arguments[0]!
          if (ts.isObjectLiteralExpression(arg0)) {
            const keys = new Set<string>()
            for (const prop of arg0.properties) {
              if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
                const key = propertyNameText(prop.name)
                if (key) keys.add(key)
              }
            }
            assert.ok(
              keys.has('script') || keys.has('scriptPath'),
              `Metadata-only kovo_verify({...}) call missing script/scriptPath in ${sn.source} (keys: ${[...keys].join(', ')})`,
            )
          }
        }
      }
      ts.forEachChild(node, walk)
    }
    walk(sf)
  }

  // 1b) The full-repo anti-contamination sweep across src/server/ is the `check-v8-contamination.ts` phase in
  //     scripts/worker-gate.sh (same `scanSourceTreeForContamination(REPO_ROOT)`); it is not re-walked here.
})

// ---------------------------------------------------------------------------
// Check 2 — RunSafetyBudgets Policy + Finite Custody Ceilings
// ---------------------------------------------------------------------------
test('Check 2: default RunSafetyBudgets scale with assignments and the custody vault still enforces finite caps', () => {
  // 2a) Verify RunSafetyBudgets defaults, scaling, env parsing, and strict finite OOM ceilings.
  const defaults = resolveRunSafetyBudgets({ env: {} })
  assert.deepEqual(defaults, RUN_SAFETY_BUDGET_DEFAULTS)
  assert.equal(defaults.maxVaultEntries, 4096)
  assert.equal(defaults.maxSealAttempts, 8192)

  // Run scaling rises cleanly for larger assignment counts while clamping strictly at finite OOM ceilings.
  const scaled = resolveRunSafetyBudgets({ maxAssignments: 300, dualReplay: true, env: {} })
  assert.equal(scaled.maxVaultEntries, 9_600)
  assert.equal(scaled.maxSealAttempts, 19_200)

  const clampedEnv: Record<string, string> = {}
  for (const envKey of Object.values(RUN_SAFETY_BUDGET_ENV_KEYS)) {
    clampedEnv[envKey] = '99999999'
  }
  const clamped = resolveRunSafetyBudgets({
    maxAssignments: 1_000_000,
    dualReplay: true,
    env: clampedEnv,
  })
  assert.deepEqual(clamped, RUN_SAFETY_BUDGET_HARD_CEILINGS)

  const envConfigured = resolveRunSafetyBudgets({
    env: {
      KOVO_MAX_VAULT_ENTRIES: '6000',
      KOVO_MAX_SEAL_ATTEMPTS: '12000',
    },
  })
  assert.equal(envConfigured.maxVaultEntries, 6000)
  assert.equal(envConfigured.maxSealAttempts, 12_000)

  // 2b) Finite vault capacity enforcement.
  const runId = `run-canary-budgets-${randomUUID().slice(0, 8)}`
  const boundedVault = new DerivedCapabilityVault({
    runId: `${runId}-bounded`,
    maxEntries: 2,
    maxSealAttempts: 3,
  })
  boundedVault.seal({ hopReceiptId: 'h1', slot: 'a', rawValue: 'canary_secret_value_0001' })
  boundedVault.seal({ hopReceiptId: 'h2', slot: 'b', rawValue: 'canary_secret_value_0002' })
  assert.throws(
    () =>
      boundedVault.seal({ hopReceiptId: 'h3', slot: 'c', rawValue: 'canary_secret_value_0003' }),
    (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED',
  )
})

// ---------------------------------------------------------------------------
// Check 3 — Isolated Multi-Cell Credential Preflight Smoke
// ---------------------------------------------------------------------------
test('Check 3: Isolated multi-cell credentials create real 0700 dirs, copy zero keys, and enforce M-15 symlink refusal', async t => {
  const prevEnv = process.env[CREDENTIALS_DIR_ENV]
  t.after(() => {
    if (prevEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
    else process.env[CREDENTIALS_DIR_ENV] = prevEnv
  })
  delete process.env[CREDENTIALS_DIR_ENV]

  const CANARY_KEY = 'sk-canary-never-copied-isolated-cell-key-774411'
  const hostDir = mkdtempSync(join(tmpdir(), 'kovo-canary-cred-host-'))
  const outRoot = mkdtempSync(join(tmpdir(), 'kovo-canary-cred-cells-'))
  const credDir = join(hostDir, 'credentials')
  t.after(() => {
    try {
      chmodSync(credDir, 0o700)
    } catch {
      /* ignore */
    }
    rmSync(hostDir, { recursive: true, force: true })
    rmSync(outRoot, { recursive: true, force: true })
  })

  const store = new Store(hostDir)
  const workspaceId = store.workspace.id
  mkdirSync(credDir, { recursive: true, mode: 0o700 })
  chmodSync(credDir, 0o700)
  const credentialId = `model-${randomUUID()}`
  const credPath = join(credDir, credentialId)
  writeFileSync(credPath, CANARY_KEY, { mode: 0o600 })
  chmodSync(credPath, 0o600)

  const providerId = randomUUID()
  store.db.$client
    .prepare(
      'insert into model_providers (id, workspace_id, name, endpoint, protocol, credential_id, updated_at) ' +
        'values (?, ?, ?, ?, ?, ?, ?)',
    )
    .run(
      providerId,
      workspaceId,
      'openrouter.ai',
      'https://openrouter.ai/api/v1',
      'responses',
      credentialId,
      Date.now(),
    )
  store.db.$client
    .prepare(
      'insert into model_profiles (id, workspace_id, provider_id, name, model, priority, ' +
        'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, ' +
        'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) ' +
        'values (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
    )
    .run(
      randomUUID(),
      workspaceId,
      providerId,
      'Canary Model Profile',
      'deepseek/deepseek-v4.1-flash-1017',
      100,
      128_000,
      4_096,
      'off',
      'any',
      0,
      0,
      0,
      'closed',
      Date.now(),
    )
  store.close()

  // 3a) Concurrent preparation across 3 isolated temp cells.
  const cellDirs = ['cell-alpha', 'cell-beta', 'cell-gamma'].map(name =>
    join(outRoot, 'cells', name),
  )
  const prepared = await Promise.all(
    cellDirs.map(targetDir =>
      Promise.resolve().then(() =>
        prepareIsolatedDataDir({
          sourceDataDir: hostDir,
          targetDir,
        }),
      ),
    ),
  )

  chmodSync(credDir, 0o500)
  const releases: Array<() => void> = []
  const openedStores: Store[] = []
  try {
    for (const iso of prepared) {
      assert.equal(iso.credentialsDir, credDir)
      const cellCreds = join(iso.directory, 'credentials')
      const st = lstatSync(cellCreds)
      assert.equal(st.isSymbolicLink(), false, 'isolated cell credentials/ must never be a symlink')
      assert.equal(st.isDirectory(), true, 'isolated cell credentials/ must be a real directory')
      assert.equal(st.mode & 0o777, 0o700, 'isolated cell credentials/ must be mode 0700')
      releases.push(acquireCredentialsDirEnv(iso.credentialsDir))
      openedStores.push(openCellStore(iso.directory))
    }

    assert.equal(process.env[CREDENTIALS_DIR_ENV], credDir)
    for (const cellStore of openedStores) {
      const profiles = privateModelProfiles(cellStore)
      assert.equal(profiles.length, 1)
      assert.equal(profiles[0]!.key, CANARY_KEY)
    }

    // Ref-counted release keeps KOVO_CREDENTIALS_DIR live until the last cell exits.
    releases[0]!()
    releases[1]!()
    assert.equal(process.env[CREDENTIALS_DIR_ENV], credDir)
    releases[2]!()
    assert.equal(process.env[CREDENTIALS_DIR_ENV], undefined)
  } finally {
    for (const rel of releases) rel()
    for (const s of openedStores) {
      try {
        s.close()
      } catch {
        /* ignore */
      }
    }
  }

  // Zero copied key bytes anywhere under outRoot.
  const copiedKeyFiles = walkRegularFiles(outRoot).filter(f =>
    readFileSync(f, 'utf8').includes(CANARY_KEY),
  )
  assert.deepEqual(
    copiedKeyFiles,
    [],
    'Credential key material must NEVER be copied into isolated cell directories',
  )

  // 3b) Strict M-15 symlink refusal (both symlinked dir and symlinked file).
  chmodSync(credDir, 0o700)
  const movedDir = join(outRoot, 'moved-real-creds')
  mkdirSync(movedDir, { mode: 0o700 })
  chmodSync(movedDir, 0o700)
  writeFileSync(join(movedDir, credentialId), CANARY_KEY, { mode: 0o600 })
  rmSync(credDir, { recursive: true, force: true })
  symlinkSync(movedDir, credDir, 'dir')

  assert.throws(
    () =>
      prepareIsolatedDataDir({
        sourceDataDir: hostDir,
        targetDir: join(outRoot, 'reject-dir-link'),
      }),
    /symbolic link/i,
  )

  process.env[CREDENTIALS_DIR_ENV] = `${credDir}/`
  assert.throws(() => resolveCredentialsDir(hostDir), /symbolic link/i)
  delete process.env[CREDENTIALS_DIR_ENV]

  // Restore real dir, replace credential file with a symlink -> must still refuse.
  unlinkSync(credDir)
  mkdirSync(credDir, { mode: 0o700 })
  chmodSync(credDir, 0o700)
  symlinkSync(join(movedDir, credentialId), credPath)

  assert.throws(
    () =>
      prepareIsolatedDataDir({
        sourceDataDir: hostDir,
        targetDir: join(outRoot, 'reject-file-link'),
      }),
    /symbolic link/i,
  )
})

function toPosixPath(p: string): string {
  return sep === '/' ? p : p.split(sep).join(posix.sep)
}

/** `rootDir`-scoped memo of resolved import targets: thousands of modules share the same specifier bases. */
const productionImportMemo = new Map<string, string | null>()
function resolveProductionImport(rootDir: string, fromRel: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null
  const baseAbs = resolve(rootDir, dirname(fromRel), spec)
  const memoKey = `${rootDir}\0${baseAbs}\0${spec.endsWith('.js') || spec.endsWith('.jsx') ? 'js' : ''}`
  const memo = productionImportMemo.get(memoKey)
  if (memo !== undefined) return memo
  const resolved = resolveProductionImportUncached(rootDir, baseAbs, spec)
  productionImportMemo.set(memoKey, resolved)
  return resolved
}

function resolveProductionImportUncached(
  rootDir: string,
  baseAbs: string,
  spec: string,
): string | null {
  const candidates = [
    baseAbs,
    `${baseAbs}.ts`,
    `${baseAbs}.tsx`,
    `${baseAbs}.mts`,
    join(baseAbs, 'index.ts'),
    join(baseAbs, 'index.tsx'),
  ]
  if (spec.endsWith('.js') || spec.endsWith('.jsx')) {
    const stem = baseAbs.slice(0, -3)
    candidates.unshift(`${stem}.ts`, `${stem}.tsx`)
  }
  for (const cand of candidates) {
    if (existsSync(cand) && statSync(cand).isFile()) {
      return toPosixPath(relative(rootDir, cand))
    }
  }
  return null
}

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
}

interface ModuleReachabilityInfo {
  relPath: string
  declaredValueExports: Set<string>
  runtimeDeps: Set<string>
  namedImports: Array<{ localName: string; from: string; importedName: string }>
  namespaceImports: Array<{ localName: string; from: string }>
  reexports: Map<string, { from: string; importedName: string }>
  starReexports: Set<string>
  usedIdentifiers: Set<string>
  sameFileRefByExport: Map<string, Set<string>>
  dynamicImportTargets: Set<string>
}

function parseModuleReachability(rootDir: string, relPath: string): ModuleReachabilityInfo {
  const abs = join(rootDir, relPath)
  const src = readFileSync(abs, 'utf8')
  // Parent links and JSDoc trees are never read here (`forEachChild` skips JSDoc; identifiers come from the walk), so
  // skipping both keeps the identical identifier/import sets at a fraction of the repo-wide parse cost.
  const sf = ts.createSourceFile(
    abs,
    src,
    { languageVersion: ts.ScriptTarget.Latest, jsDocParsingMode: ts.JSDocParsingMode.ParseNone },
    false,
  )

  const info: ModuleReachabilityInfo = {
    relPath,
    declaredValueExports: new Set(),
    runtimeDeps: new Set(),
    namedImports: [],
    namespaceImports: [],
    reexports: new Map(),
    starReexports: new Set(),
    usedIdentifiers: new Set(),
    sameFileRefByExport: new Map(),
    dynamicImportTargets: new Set(),
  }

  const collectBinding = (name: ts.BindingName, out: Set<string>) => {
    if (ts.isIdentifier(name)) out.add(name.text)
    else for (const el of name.elements) if (ts.isBindingElement(el)) collectBinding(el.name, out)
  }

  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const clause = stmt.importClause
      if (clause?.isTypeOnly) continue
      const target = resolveProductionImport(rootDir, relPath, stmt.moduleSpecifier.text)
      if (!target) continue
      let hasValueImport = !clause
      if (clause?.name) {
        hasValueImport = true
        info.namedImports.push({
          localName: clause.name.text,
          from: target,
          importedName: 'default',
        })
      }
      if (clause?.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          hasValueImport = true
          info.namespaceImports.push({ localName: clause.namedBindings.name.text, from: target })
        } else {
          for (const el of clause.namedBindings.elements) {
            if (el.isTypeOnly) continue
            hasValueImport = true
            info.namedImports.push({
              localName: el.name.text,
              from: target,
              importedName: (el.propertyName ?? el.name).text,
            })
          }
        }
      }
      if (hasValueImport) info.runtimeDeps.add(target)
      continue
    }

    if (ts.isExportDeclaration(stmt)) {
      if (stmt.isTypeOnly) continue
      const target =
        stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
          ? resolveProductionImport(rootDir, relPath, stmt.moduleSpecifier.text)
          : null
      if (target) info.runtimeDeps.add(target)
      if (!stmt.exportClause && target) {
        info.starReexports.add(target)
      } else if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          if (el.isTypeOnly) continue
          const exported = el.name.text
          const orig = (el.propertyName ?? el.name).text
          if (target) info.reexports.set(exported, { from: target, importedName: orig })
          else info.declaredValueExports.add(exported)
        }
      }
      continue
    }

    const stmtExports = new Set<string>()
    if (hasExportModifier(stmt)) {
      if (
        (ts.isFunctionDeclaration(stmt) ||
          ts.isClassDeclaration(stmt) ||
          ts.isEnumDeclaration(stmt)) &&
        stmt.name
      ) {
        stmtExports.add(stmt.name.text)
        info.declaredValueExports.add(stmt.name.text)
      } else if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          collectBinding(decl.name, stmtExports)
        }
        for (const n of stmtExports) info.declaredValueExports.add(n)
      }
    }

    const stmtIdents = new Set<string>()
    const walkExpr = (node: ts.Node) => {
      if (ts.isTypeNode(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node))
        return
      if (
        ts.isCallExpression(node) &&
        node.expression.kind === ts.SyntaxKind.ImportKeyword &&
        node.arguments.length > 0 &&
        ts.isStringLiteral(node.arguments[0]!)
      ) {
        const dynTarget = resolveProductionImport(rootDir, relPath, node.arguments[0]!.text)
        if (dynTarget) {
          info.runtimeDeps.add(dynTarget)
          info.dynamicImportTargets.add(dynTarget)
        }
      }
      if (ts.isIdentifier(node)) {
        // Member names (`ns.member`, dynamic-import members) count as used identifiers too.
        info.usedIdentifiers.add(node.text)
        stmtIdents.add(node.text)
      }
      ts.forEachChild(node, walkExpr)
    }
    walkExpr(stmt)
    for (const exp of stmtExports) {
      info.sameFileRefByExport.set(exp, stmtIdents)
    }
  }
  return info
}

interface ProductionReachability {
  modules: Map<string, ModuleReachabilityInfo>
  reachableModules: Set<string>
  reachableSymbols: Set<string>
}

function productionEntrySeeds(rootDir: string): string[] {
  const entrySeeds: string[] = []
  for (const rel of [
    'src/server.ts',
    'src/actions.ts',
    'scripts/serve.ts',
    'scripts/benchmark-realistic.ts',
    'scripts/benchmark-multihop.ts',
  ]) {
    if (existsSync(join(rootDir, rel))) entrySeeds.push(rel)
  }
  for (const dir of ['src/routes', 'worker']) {
    const abs = join(rootDir, dir)
    if (!existsSync(abs)) continue
    for (const full of walkRegularFiles(abs)) {
      if (full.endsWith('.ts') || full.endsWith('.tsx')) {
        const rel = toPosixPath(relative(rootDir, full))
        if (!rel.endsWith('.test.ts') && !rel.endsWith('.d.ts')) entrySeeds.push(rel)
      }
    }
  }

  return [...new Set(entrySeeds)]
}

const isTestModule = (rel: string): boolean =>
  rel.startsWith('tests/') || /\.test\.|\.spec\./i.test(rel)

/**
 * R3-08 AST Production-Entry Reachability Walker:
 * Traces real runtime module & symbol edges from production entrypoints (`src/server.ts`,
 * `src/actions.ts`, `src/routes/**`, `scripts/serve.ts`, `scripts/benchmark-*.ts`, `worker/**`)
 * without scanning `tests/**`, returning both reachable modules and reachable `file::symbol` keys.
 * `within` limits the walk to those modules. Edges only ever add reachability, so all a limited walk reaches is reachable.
 */
function collectReachableProductionSymbols(
  rootDir: string,
  within?: ReadonlySet<string>,
): ProductionReachability {
  const modules = new Map<string, ModuleReachabilityInfo>()
  const reachableModules = new Set<string>()
  const modQueue = productionEntrySeeds(rootDir)

  while (modQueue.length > 0) {
    const rel = modQueue.shift()!
    if (reachableModules.has(rel)) continue
    if (within && !within.has(rel)) continue
    if (isTestModule(rel)) continue
    if (!existsSync(join(rootDir, rel))) continue
    reachableModules.add(rel)
    const info = parseModuleReachability(rootDir, rel)
    modules.set(rel, info)
    for (const dep of info.runtimeDeps) {
      if (!reachableModules.has(dep)) modQueue.push(dep)
    }
  }

  const reachableSymbols = new Set<string>()
  const symQueue: Array<{ file: string; symbol: string }> = []
  const markSymbol = (file: string, symbol: string) => {
    const key = `${file}::${symbol}`
    if (reachableSymbols.has(key)) return
    reachableSymbols.add(key)
    symQueue.push({ file, symbol })
  }

  for (const info of modules.values()) {
    for (const imp of info.namedImports) {
      if (info.usedIdentifiers.has(imp.localName)) {
        markSymbol(imp.from, imp.importedName)
      }
    }
    for (const ns of info.namespaceImports) {
      const target = modules.get(ns.from)
      if (!target) continue
      for (const exp of target.declaredValueExports) {
        if (info.usedIdentifiers.has(exp) || info.usedIdentifiers.has(ns.localName)) {
          markSymbol(ns.from, exp)
        }
      }
    }
    for (const dynTarget of info.dynamicImportTargets) {
      const target = modules.get(dynTarget)
      if (!target) continue
      for (const exp of target.declaredValueExports) {
        if (info.usedIdentifiers.has(exp)) markSymbol(dynTarget, exp)
      }
    }
  }

  // Propagate through re-exports and same-file call edges from already-reachable exports.
  while (symQueue.length > 0) {
    const { file, symbol } = symQueue.shift()!
    const info = modules.get(file)
    if (!info) continue
    const reexp = info.reexports.get(symbol)
    if (reexp) markSymbol(reexp.from, reexp.importedName)
    if (!info.declaredValueExports.has(symbol) && !reexp) {
      for (const starTarget of info.starReexports) markSymbol(starTarget, symbol)
    }
    const sameFileRefs = info.sameFileRefByExport.get(symbol)
    if (sameFileRefs) {
      for (const ref of sameFileRefs) {
        if (info.declaredValueExports.has(ref)) markSymbol(file, ref)
      }
    }
  }

  return { modules, reachableModules, reachableSymbols }
}

const RELATIVE_IMPORT_TEXT_RE = /\b(?:from|import)\s*\(?\s*['"](\.[^'"]+)['"]/g
const TYPE_ONLY_IMPORT_TEXT_RE =
  /\b(?:import|export)\s+(?:type\b[^'"]*|\{(?:\s*type\s[^,}]*,?)+\s*\}\s*)from\s*['"][^'"]+['"]/g

/**
 * The modules worth parsing first to prove `required` reachable: each one's own module, the modules that import it, and one
 * shortest import path from an entry to each of those. Read off the source text, so this only picks what to parse and
 * proves nothing: an import inside a comment can put a useless module in, never change a verdict.
 */
function likelyReachabilityModules(
  rootDir: string,
  required: readonly { file: string; symbol: string }[],
): Set<string> {
  const via = new Map<string, string | null>(productionEntrySeeds(rootDir).map(rel => [rel, null]))
  const targets = new Set<string>()
  for (const rel of via.keys()) {
    if (isTestModule(rel) || !existsSync(join(rootDir, rel))) continue
    const text = readFileSync(join(rootDir, rel), 'utf8').replace(TYPE_ONLY_IMPORT_TEXT_RE, '')
    const deps = new Set<string>()
    for (const [, spec] of text.matchAll(RELATIVE_IMPORT_TEXT_RE)) {
      const dep = resolveProductionImport(rootDir, rel, spec!)
      if (!dep) continue
      deps.add(dep)
      if (!via.has(dep)) via.set(dep, rel)
    }
    if (required.some(r => r.file === rel || deps.has(r.file))) targets.add(rel)
  }
  const picked = new Set<string>()
  for (const target of targets) {
    for (let rel: string | null | undefined = target; rel && !picked.has(rel); rel = via.get(rel))
      picked.add(rel)
  }
  return picked
}

/**
 * Reachability for `required`: the walk over the likely modules when that already proves every one of them, else the
 * walk over every production module, which alone decides that something is unreachable.
 */
function reachabilityOf(
  rootDir: string,
  required: readonly { file: string; symbol: string }[],
): ProductionReachability {
  const likely = collectReachableProductionSymbols(
    rootDir,
    likelyReachabilityModules(rootDir, required),
  )
  const proven = required.every(({ file, symbol }) => {
    const mod = likely.modules.get(file)
    return (
      mod &&
      (mod.declaredValueExports.has(symbol) || mod.reexports.has(symbol)) &&
      likely.reachableSymbols.has(`${file}::${symbol}`)
    )
  })
  return proven ? likely : collectReachableProductionSymbols(rootDir)
}

function collectAstCallsAndProps(
  node: ts.Node,
  sf: ts.SourceFile,
): {
  callees: Set<string>
  qualifiedCalls: Set<string>
  propAccesses: Set<string>
  qualifiedProps: Set<string>
} {
  const callees = new Set<string>()
  const qualifiedCalls = new Set<string>()
  const propAccesses = new Set<string>()
  const qualifiedProps = new Set<string>()
  const walk = (n: ts.Node) => {
    if (ts.isCallExpression(n)) {
      const tail = calleeTailName(n.expression)
      if (tail) callees.add(tail)
      if (ts.isPropertyAccessExpression(n.expression)) {
        qualifiedCalls.add(`${n.expression.expression.getText(sf)}.${n.expression.name.text}`)
      }
    }
    if (ts.isPropertyAccessExpression(n)) {
      propAccesses.add(n.name.text)
      qualifiedProps.add(`${n.expression.getText(sf)}.${n.name.text}`)
    }
    ts.forEachChild(n, walk)
  }
  walk(node)
  return { callees, qualifiedCalls, propAccesses, qualifiedProps }
}

const KERNEL_RECEIPTS_DIR = join(REPO_ROOT, 'src/server/kernel/receipts') + sep

/**
 * `collectAstCallsAndProps` over `root` plus, transitively and cycle-safe, the declaration bodies of every plain
 * identifier call it makes that resolves to a same-file top-level function or to a relative import (or re-export)
 * declared under `src/server/kernel/receipts/`. Only functions reachable from `root` are followed, and any
 * `excluded` declaration (the rule dispatcher itself) is never entered so one branch cannot borrow another's calls.
 */
function collectDelegatedAstCallsAndProps(
  root: ts.Node,
  sourceFiles: Map<string, ts.SourceFile>,
  excluded: ReadonlySet<ts.Node>,
): ReturnType<typeof collectAstCallsAndProps> {
  const loadSf = (file: string): ts.SourceFile => {
    let sf = sourceFiles.get(file)
    if (!sf) {
      sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
      sourceFiles.set(file, sf)
    }
    return sf
  }
  const resolveReceiptsModule = (from: string, spec: string): string | null => {
    if (!spec.startsWith('.')) return null
    const base = resolve(dirname(from), spec)
    const target = [base, base.replace(/\.js$/, '.ts'), `${base}.ts`].find(
      c => c.endsWith('.ts') && existsSync(c),
    )
    return target && target.startsWith(KERNEL_RECEIPTS_DIR) ? target : null
  }
  // Resolve exported/declared `name` in `file` to its top-level declaration, following receipts-local re-exports.
  const resolveDecl = (file: string, name: string, seen: Set<string>): ts.Node | null => {
    const key = `${file}::${name}`
    if (seen.has(key)) return null
    seen.add(key)
    const sf = loadSf(file)
    for (const stmt of sf.statements) {
      if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === name && stmt.body) return stmt
      if (ts.isVariableStatement(stmt)) {
        for (const d of stmt.declarationList.declarations) {
          if (!ts.isIdentifier(d.name) || d.name.text !== name || !d.initializer) continue
          if (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer)) return d
        }
      }
    }
    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const bindings = stmt.importClause?.namedBindings
        if (stmt.importClause?.isTypeOnly || !bindings || !ts.isNamedImports(bindings)) continue
        for (const el of bindings.elements) {
          if (el.isTypeOnly || el.name.text !== name) continue
          const target = resolveReceiptsModule(file, stmt.moduleSpecifier.text)
          return target ? resolveDecl(target, (el.propertyName ?? el.name).text, seen) : null
        }
      }
      if (
        ts.isExportDeclaration(stmt) &&
        stmt.moduleSpecifier &&
        ts.isStringLiteral(stmt.moduleSpecifier)
      ) {
        if (!stmt.exportClause || !ts.isNamedExports(stmt.exportClause)) continue
        for (const el of stmt.exportClause.elements) {
          if (el.name.text !== name) continue
          const target = resolveReceiptsModule(file, stmt.moduleSpecifier.text)
          return target ? resolveDecl(target, (el.propertyName ?? el.name).text, seen) : null
        }
      }
    }
    return null
  }

  const merged = {
    callees: new Set<string>(),
    qualifiedCalls: new Set<string>(),
    propAccesses: new Set<string>(),
    qualifiedProps: new Set<string>(),
  }
  const visited = new Set<ts.Node>([root])
  const queue: ts.Node[] = [root]
  while (queue.length > 0) {
    const node = queue.shift()!
    const sf = node.getSourceFile()
    const ast = collectAstCallsAndProps(node, sf)
    for (const k of ['callees', 'qualifiedCalls', 'propAccesses', 'qualifiedProps'] as const) {
      for (const v of ast[k]) merged[k].add(v)
    }
    const visitCalls = (n: ts.Node) => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
        const decl = resolveDecl(sf.fileName, n.expression.text, new Set())
        if (decl && !visited.has(decl) && !excluded.has(decl)) {
          visited.add(decl)
          queue.push(decl)
        }
      }
      ts.forEachChild(n, visitCalls)
    }
    visitCalls(node)
  }
  return merged
}

// ---------------------------------------------------------------------------
// Check 5 — R4-H-3 / R3-08 Security-Primitive Production Reachability Guard
// ---------------------------------------------------------------------------
test('Check 5: R4-H-3 / R3-08 — security primitives are never unwired and are AST-reachable from production entrypoints', () => {
  const baselinePath = join(REPO_ROOT, 'scripts/unwired-baseline.json')
  const baseline = JSON.parse(readFileSync(baselinePath, 'utf8')) as {
    baselinedExports?: string[]
    keepUnwired?: Array<{ key: string }>
    ticketedAdditions?: Array<{ key: string }>
  }

  const allUnwiredKeys = [
    ...(baseline.baselinedExports ?? []),
    ...(baseline.keepUnwired ?? []).map(entry => entry.key),
    ...(baseline.ticketedAdditions ?? []).map(entry => entry.key),
  ]

  // 5a) Structural guard ensuring scripts/unwired-baseline.json never baselines security primitives.
  const FORBIDDEN_SECURITY_GUARD_PATTERNS: Array<{ label: string; re: RegExp }> = [
    {
      label: 'auth-refresher guard',
      re: /(?:SessionRefresher|refreshBrowserSession|AuthOriginPolicy|AuthLoopbackProxy)/i,
    },
    {
      label: 'provenance needle-builder guard',
      re: /(?:SecretNeedle|PersonaSecretNeedles|ScrubbableCookie|OriginsWithinProjectScope)/i,
    },
    {
      label: 'provider inbound/outbound scrubber guard',
      re: /(?:sanitizeProvider(?:Stream|Value)|InboundProviderFrame|OutboundProviderRequest)/i,
    },
    {
      label: 'approval-lease predicate guard',
      re: /(?:leaseAuthorizes|LeaseEligibility|HighRiskOrExternalMutation|ApprovalLease|authorizeStateChange)/i,
    },
    {
      label: 'host-minted oracle / proof-kernel guard',
      re: /(?:HostMinted|HostExpression|HostBooleanPair|HostTimingChallenge|HostRedirectCanary|StampedBooleanPair|SignedUrlMint(?:Pair|Differential)|WorkerVisibleBodyDigest|normalizeRequestCarrier)/i,
    },
    {
      label: 'composite binding / tenant provenance guard',
      re: /(?:BoundTerminalControl|ExchangeTenantPrivilege|CitedReceiptExchanges|OracleInputProvenance)/i,
    },
    {
      label: 'worker sandbox / bounded checkout / OOB quota guard',
      re: /(?:InWorker$|materializeGitTreeBounded|Oob(?:Callback|Token)Quota)/i,
    },
  ]

  // 5b) Authoritative security-guard live reachability set (merges R3-08 registry + R4 security primitives).
  const REQUIRED_PRODUCTION_REACHABLE: Array<{ file: string; symbol: string }> = [
    ...SECURITY_GUARD_ENTRY_REGISTRY.map(spec => ({
      file: resolveCanonicalPath(spec.file, loadRepoMoveLedger(REPO_ROOT)),
      symbol: spec.symbol,
    })),
    { file: 'src/server/boundary/auth/auth-origin-policy.ts', symbol: 'resolveAuthOriginPolicy' },
    { file: 'src/server/boundary/auth/auth-loopback-proxy.ts', symbol: 'createAuthLoopbackProxy' },
    { file: 'src/server/approval-pattern.ts', symbol: 'isHighRiskOrExternalMutationPath' },
    { file: 'src/server/runtime/llm/provider-stream.ts', symbol: 'scrubOutboundProviderRequest' },
    { file: 'src/server/runtime/llm/provider-stream.ts', symbol: 'sanitizeProviderValue' },
    {
      file: 'src/server/runtime/llm/provider-stream.ts',
      symbol: 'verifyInboundProviderFrameIntegrity',
    },
    { file: 'src/server/composite-terminal.ts', symbol: 'matchesBoundTerminalControl' },
    { file: 'src/server/composite-terminal.ts', symbol: 'evaluateExchangeTenantPrivilege' },
    { file: 'src/server/composite-terminal.ts', symbol: 'collectCitedReceiptExchanges' },
    // `synthesizeInvariantsInWorker` left this set in Purge D2: its only production caller (v8 invariant
    // seeding) was deleted, so no host path synthesizes invariants at all (sandboxed or in-process).
    // `verifyHostExpressionProbe` left this set in BL Wave-12: its only cross-module caller was the deleted
    // `evaluateClaims` engine; Check 6 pins its live in-module path through `verifyEvaluatedExpression`.
    // `computeWorkerVisibleBodyDigest` left this set in DEL-LEGACY Wave 2A-1: its only product path ran through the
    // deleted `VerifyRpcServer` (`verify/rpc/**`) into the legacy `prove.signedUrlMint` handler.
    {
      file: 'src/server/kernel/support/signed-url-mint.ts',
      symbol: 'assessSignedUrlMintDifferential',
    },
  ]
  const requiredSymbolNames = new Set(REQUIRED_PRODUCTION_REACHABLE.map(r => r.symbol))

  const violations: string[] = []
  for (const key of allUnwiredKeys) {
    const symbol = key.includes('::') ? key.slice(key.indexOf('::') + 2) : key
    if (requiredSymbolNames.has(symbol)) {
      violations.push(`Forbidden security primitive listed as unwired: ${key}`)
      continue
    }
    for (const pat of FORBIDDEN_SECURITY_GUARD_PATTERNS) {
      if (pat.re.test(symbol)) {
        violations.push(`Security-fix symbol (${pat.label}) listed as unwired: ${key}`)
      }
    }
  }
  assert.deepEqual(
    violations,
    [],
    `R4-H-3 / R3-08 unwired-security-primitive violations:\n${violations.join('\n')}`,
  )

  // 5c) Real AST production-entry reachability check (replaces regex export scan):
  //     every registry security symbol must be AST-exported AND reachable via import/call edges
  //     from a production entrypoint (`src/server.ts`, `src/actions.ts`, `src/routes/**`, `scripts/serve.ts`, etc.).
  const codingProveHost = 'src/server/verify/coding-prove/prove-host.ts'
  const moveLedger = loadRepoMoveLedger(REPO_ROOT)
  const graph = reachabilityOf(REPO_ROOT, [
    ...REQUIRED_PRODUCTION_REACHABLE.map(({ file, symbol }) => ({
      file: resolveCanonicalPath(file, moveLedger),
      symbol,
    })),
    { file: codingProveHost, symbol: 'createCodingProveHost' },
  ])
  const unreachable: string[] = []
  const seenReq = new Set<string>()
  for (const { file: registeredFile, symbol } of REQUIRED_PRODUCTION_REACHABLE) {
    // W1-A: a ledger-moved module (`scripts/path-moves.json`) is checked at its canonical path, never its D3=A shim.
    const file = resolveCanonicalPath(registeredFile, moveLedger)
    const key = `${file}::${symbol}`
    if (seenReq.has(key)) continue
    seenReq.add(key)
    const mod = graph.modules.get(file)
    if (!mod || !graph.reachableModules.has(file)) {
      unreachable.push(`${key} (module "${file}" not reachable from any production entrypoint)`)
      continue
    }
    if (!mod.declaredValueExports.has(symbol) && !mod.reexports.has(symbol)) {
      unreachable.push(`${key} (symbol "${symbol}" is not exported as a value from "${file}")`)
      continue
    }
    if (!graph.reachableSymbols.has(key)) {
      unreachable.push(
        `${key} (exported from "${file}" but no production import/call edge reaches it)`,
      )
    }
  }
  assert.deepEqual(
    unreachable,
    [],
    `R3-08 production-entry reachability failures:\n${unreachable.join('\n')}`,
  )

  // 5d) AST call lock-in on the live coding-prove verification path (DEL-LEGACY retired verify/rpc + verify/script):
  //     the production seam builds the prove host, and every proof round settles through the shared settlement core.
  assert.ok(
    graph.reachableModules.has(codingProveHost),
    `${codingProveHost} must be reachable from a production entrypoint`,
  )
  assert.ok(
    graph.reachableSymbols.has(`${codingProveHost}::createCodingProveHost`),
    'createCodingProveHost must be production-reachable',
  )
  const astOf = (rel: string) => {
    const abs = join(REPO_ROOT, rel)
    const sf = ts.createSourceFile(abs, readFileSync(abs, 'utf8'), ts.ScriptTarget.Latest, true)
    return collectAstCallsAndProps(sf, sf)
  }
  assert.ok(
    astOf('src/server/engine/coding-swarm/seam-kernel-port.ts').callees.has(
      'createCodingProveHost',
    ),
    'the seam kernel port must build the coding-prove host',
  )
  assert.ok(
    astOf(codingProveHost).callees.has('settleRound'),
    'prove-host.ts must settle every round through settleRound',
  )
  assert.equal(
    existsSync(join(REPO_ROOT, 'src/server/verify/rpc')),
    false,
    'DEL-LEGACY: verify/rpc is deleted',
  )
  assert.equal(
    existsSync(join(REPO_ROOT, 'src/server/verify/script')),
    false,
    'DEL-LEGACY: verify/script is deleted',
  )
})

/**
 * `entry` plus every module reachable through relative `export … from` re-export specifiers (pure-shim aware).
 * Declarations moved out of a live re-export shim into its split targets stay visible to AST pins.
 */
function reexportClosureSourceFiles(entry: string): ts.SourceFile[] {
  const out: ts.SourceFile[] = []
  const seen = new Set<string>()
  const queue = [entry]
  while (queue.length > 0) {
    const file = queue.shift()!
    if (seen.has(file)) continue
    seen.add(file)
    const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
    out.push(sf)
    for (const stmt of sf.statements) {
      if (
        !ts.isExportDeclaration(stmt) ||
        !stmt.moduleSpecifier ||
        !ts.isStringLiteral(stmt.moduleSpecifier)
      )
        continue
      const spec = stmt.moduleSpecifier.text
      if (!spec.startsWith('.')) continue
      const base = resolve(dirname(file), spec)
      const candidates = [base, base.replace(/\.js$/, '.ts'), `${base}.ts`, join(base, 'index.ts')]
      const target = candidates.find(c => existsSync(c) && c.endsWith('.ts'))
      assert.ok(
        target,
        `re-export '${spec}' in ${relative(REPO_ROOT, file)} must resolve to a .ts module`,
      )
      queue.push(target)
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// Check 6 — R4-C-1 & R4-C-2 Host-Minted Per-Exchange Stamp Guard (AST-verified, zero fixed windows)
// ---------------------------------------------------------------------------
test('Check 6: R4-C-1 & R4-C-2 — every host-minted oracle enforces per-exchange host stamps', () => {
  // A live-shim split (`scripts/path-moves.json` `liveShimUntil`) leaves proof-receipt.ts as a pure `export … from`
  // shim; follow relative re-export specifiers into the split targets so every check below sees the moved declarations.
  const proofReceiptSfs = reexportClosureSourceFiles(join(REPO_ROOT, 'src/server/proof-receipt.ts'))

  // 6a) AST inspection: ReceiptTranscriptEntry interface declares every per-exchange host stamp field.
  let entryInterface: ts.InterfaceDeclaration | undefined
  let verifyEvalExprFn: ts.FunctionDeclaration | undefined
  const ruleIfBranches = new Map<string, ts.Statement>()
  const walkProofReceipt = (node: ts.Node) => {
    if (ts.isInterfaceDeclaration(node) && node.name.text === 'ReceiptTranscriptEntry') {
      entryInterface = node
    } else if (ts.isFunctionDeclaration(node) && node.name?.text === 'verifyEvaluatedExpression') {
      verifyEvalExprFn = node
    } else if (
      ts.isIfStatement(node) &&
      ts.isBinaryExpression(node.expression) &&
      node.expression.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
      ts.isIdentifier(node.expression.left) &&
      node.expression.left.text === 'rule' &&
      ts.isStringLiteral(node.expression.right)
    ) {
      ruleIfBranches.set(node.expression.right.text, node.thenStatement)
    }
    ts.forEachChild(node, walkProofReceipt)
  }
  for (const sf of proofReceiptSfs) walkProofReceipt(sf)

  assert.ok(entryInterface, 'ReceiptTranscriptEntry interface must exist in proof-receipt.ts')
  const entryProps = new Map<string, string>()
  for (const member of entryInterface.members) {
    if (ts.isPropertySignature(member)) {
      const key = propertyNameText(member.name)
      if (key && member.type)
        entryProps.set(key, member.type.getText(member.getSourceFile()).trim())
    }
  }
  assert.equal(entryProps.get('hostBooleanPair'), 'HostStampedBooleanPair')
  assert.equal(entryProps.get('hostExpressionChallenge'), 'HostMintedExpressionChallenge')
  assert.equal(entryProps.get('hostTimingChallenge'), 'HostMintedTimingChallenge')
  assert.equal(entryProps.get('hostRedirectCanaryHost'), 'string | null')

  // 6b) Full-AST branch inspection across all 5 host-minted oracle families (NO fixed char windows!):
  for (const requiredRule of ['oob', 'boolean', 'status_differential', 'timing', 'redirect']) {
    assert.ok(
      ruleIfBranches.has(requiredRule),
      `proof-receipt.ts must have an explicit AST branch for rule === '${requiredRule}'`,
    )
  }
  // A rule branch may delegate to a helper (`return verifyBooleanRule(ctx)`): follow the branch's own call edges
  // into same-file / receipts-local imported declarations, but never back into the dispatcher that holds the branches.
  const receiptSourceFiles = new Map(proofReceiptSfs.map(sf => [sf.fileName, sf] as const))
  const dispatchers = new Set<ts.Node>()
  for (const branch of ruleIfBranches.values()) {
    for (let p: ts.Node | undefined = branch.parent; p; p = p.parent) {
      if (ts.isFunctionDeclaration(p)) dispatchers.add(p)
      else if (ts.isVariableDeclaration(p) && p.initializer && ts.isFunctionLike(p.initializer))
        dispatchers.add(p)
    }
  }
  const ruleAst = (rule: string) =>
    collectDelegatedAstCallsAndProps(ruleIfBranches.get(rule)!, receiptSourceFiles, dispatchers)
  const oobAst = ruleAst('oob')
  const booleanAst = ruleAst('boolean')
  const statusAst = ruleAst('status_differential')
  const timingAst = ruleAst('timing')
  const redirectAst = ruleAst('redirect')

  //     (1) boolean & status_differential -> verifyStampedBooleanPairRound + canonicalPredicateSkeleton
  assert.ok(
    booleanAst.callees.has('verifyStampedBooleanPairRound'),
    'boolean rule AST branch must call verifyStampedBooleanPairRound',
  )
  assert.ok(
    statusAst.callees.has('verifyStampedBooleanPairRound'),
    'status_differential rule AST branch must call verifyStampedBooleanPairRound',
  )

  //     (2) evaluated-expression -> full AST of verifyEvaluatedExpression
  assert.ok(
    verifyEvalExprFn,
    'verifyEvaluatedExpression function declaration must exist in proof-receipt.ts',
  )
  const evalExprAst = collectAstCallsAndProps(verifyEvalExprFn, verifyEvalExprFn.getSourceFile())
  assert.ok(
    evalExprAst.qualifiedProps.has('probe.hostExpressionChallenge'),
    'verifyEvaluatedExpression must require per-exchange probe.hostExpressionChallenge',
  )
  assert.equal(
    evalExprAst.qualifiedProps.has('transcript.hostExpressionChallenges'),
    false,
    'verifyEvaluatedExpression must NEVER fall back to transcript.hostExpressionChallenges',
  )
  assert.ok(
    evalExprAst.callees.has('verifyHostExpressionProbe'),
    'verifyEvaluatedExpression must delegate to verifyHostExpressionProbe',
  )

  //     (3) timing -> oracle.verifyTimingChallenge + delayToken/controlToken binding
  assert.ok(
    timingAst.qualifiedCalls.has('oracle.verifyTimingChallenge'),
    'timing rule AST branch must call oracle.verifyTimingChallenge',
  )
  assert.ok(
    timingAst.propAccesses.has('delayToken'),
    'timing rule AST branch must bind host-minted delayToken',
  )
  assert.ok(
    timingAst.propAccesses.has('controlToken'),
    'timing rule AST branch must bind host-minted controlToken',
  )

  //     (4) redirect -> oracle.isMintedRedirectHost + hostRedirectCanaryHost
  assert.ok(
    redirectAst.propAccesses.has('hostRedirectCanaryHost'),
    'redirect rule AST branch must inspect hostRedirectCanaryHost',
  )
  assert.ok(
    redirectAst.qualifiedCalls.has('oracle.isMintedRedirectHost'),
    'redirect rule AST branch must call oracle.isMintedRedirectHost',
  )

  //     (5) OOB -> host callback signature verification + unique request-side carrier token
  assert.ok(
    oobAst.callees.has('verifyOobCallbackSignature'),
    'oob rule AST branch must call verifyOobCallbackSignature',
  )
  assert.ok(
    oobAst.callees.has('entryCarriesTokenInRequest'),
    'oob rule AST branch must call entryCarriesTokenInRequest',
  )

  // 6d) Fast runtime fail-closed checks on the verification kernel across all 5 host-minted oracle families.
  const oracle = new HostMintedOracle()
  const origin = 'https://canary-stamp-guard.example.invalid'
  const exprCh = oracle.mintExpressionChallenge('ssti', '*', { runId: 'run-sys-contract-canary' })
  const noStampExpr = verifyHostExpressionProbe({
    probeRequest: { pathAndQuery: `/render?q=${encodeURIComponent(exprCh.expressionSyntax)}` },
    probeBody: `result=${exprCh.expectedOutput}`,
    probeStatus: 200,
    controlBodies: ['result=benign'],
    stampedChallenge: undefined,
    expectedChallengeId: exprCh.challengeId,
    vulnClass: 'ssti',
    oracle,
  })
  assert.equal(
    noStampExpr.ok,
    false,
    'verifyHostExpressionProbe must reject missing per-exchange stamp',
  )

  // Transcript-only expression challenge (missing per-exchange probe.hostExpressionChallenge) must fail closed.
  const sstiReceipt = buildProofReceipt({
    vulnClass: 'ssti',
    target: { origin, method: 'GET', pathAndQuery: '/render?q=benign', param: 'q' },
    exchangeIds: ['c1', 'p1'],
    claimedDelta: 'Unstamped probe citing transcript expression challenge must reject.',
  })
  const transcriptOnlyExpr = verifyReceipt(
    sstiReceipt,
    {
      hostExpressionChallenges: [exprCh],
      entries: [
        {
          exchangeId: 'c1',
          origin,
          step: {
            id: 'c1',
            arm: 'control',
            method: 'GET',
            route: '/render',
            pathAndQuery: '/render?q=benign',
            status: 200,
            body: 'result=benign',
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
        {
          exchangeId: 'p1',
          origin,
          step: {
            id: 'p1',
            arm: 'probe',
            method: 'GET',
            route: '/render',
            pathAndQuery: `/render?q=${encodeURIComponent(exprCh.expressionSyntax)}`,
            status: 200,
            body: `result=${exprCh.expectedOutput}`,
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
      ],
    },
    { hostMintedOracle: oracle },
  )
  assert.equal(
    transcriptOnlyExpr.confirmed,
    false,
    'ssti receipt without per-exchange hostExpressionChallenge must fail closed',
  )

  // Unstamped boolean differential triangle (missing hostBooleanPair) must fail closed.
  const boolReceipt = buildProofReceipt({
    vulnClass: 'boolean_differential',
    target: { origin, method: 'GET', pathAndQuery: '/items?id=1', param: 'id' },
    exchangeIds: ['bc1', 'bp1', 'bc2', 'bp2'],
    claimedDelta: 'Unstamped boolean differential must reject.',
  })
  const unstampedBool = verifyReceipt(
    boolReceipt,
    {
      entries: [
        {
          exchangeId: 'bc1',
          origin,
          step: {
            id: 'bc1',
            arm: 'control',
            method: 'GET',
            route: '/items',
            pathAndQuery: '/items?id=1+AND+121%3D121',
            status: 200,
            json: { ok: 1 },
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
        {
          exchangeId: 'bp1',
          origin,
          step: {
            id: 'bp1',
            arm: 'probe',
            method: 'GET',
            route: '/items',
            pathAndQuery: '/items?id=1+AND+121%3D211',
            status: 200,
            json: { ok: 0 },
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
        {
          exchangeId: 'bc2',
          origin,
          step: {
            id: 'bc2',
            arm: 'control',
            method: 'GET',
            route: '/items',
            pathAndQuery: '/items?id=1+AND+121%3D121',
            status: 200,
            json: { ok: 1 },
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
        {
          exchangeId: 'bp2',
          origin,
          step: {
            id: 'bp2',
            arm: 'probe',
            method: 'GET',
            route: '/items',
            pathAndQuery: '/items?id=1+AND+121%3D211',
            status: 200,
            json: { ok: 0 },
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
      ],
    },
    { hostMintedOracle: oracle },
  )
  assert.equal(
    unstampedBool.confirmed,
    false,
    'boolean_differential without hostBooleanPair stamp must fail closed',
  )

  // Unstamped timing differential (missing hostTimingChallenge) must fail closed.
  const timingIds: string[] = []
  const timingEntries = []
  for (let i = 0; i < 5; i += 1) {
    const cid = `tc${i}`
    const pid = `tp${i}`
    timingIds.push(cid, pid)
    timingEntries.push(
      {
        exchangeId: cid,
        origin,
        seq: i * 2 + 1,
        durationMs: 25,
        step: {
          id: cid,
          arm: 'control' as const,
          method: 'GET',
          route: '/slow',
          pathAndQuery: '/slow?q=SLEEP(0)',
          status: 200,
          durationMs: 25,
          body: '{}',
          actor: {
            handle: null,
            role: null,
            tenant: null,
            auth: 'unknown' as const,
            sameSite: null,
          },
        },
      },
      {
        exchangeId: pid,
        origin,
        seq: i * 2 + 2,
        durationMs: 2_500,
        step: {
          id: pid,
          arm: 'probe' as const,
          method: 'GET',
          route: '/slow',
          pathAndQuery: '/slow?q=SLEEP(2)',
          status: 200,
          durationMs: 2_500,
          body: '{}',
          actor: {
            handle: null,
            role: null,
            tenant: null,
            auth: 'unknown' as const,
            sameSite: null,
          },
        },
      },
    )
  }
  const timingReceipt = buildProofReceipt({
    vulnClass: 'sqli_time',
    target: { origin, method: 'GET', pathAndQuery: '/slow?q=SLEEP(0)', param: 'q' },
    exchangeIds: timingIds,
    claimedDelta: 'Unstamped timing differential must reject.',
  })
  const unstampedTiming = verifyReceipt(
    timingReceipt,
    { entries: timingEntries },
    { hostMintedOracle: oracle },
  )
  assert.equal(
    unstampedTiming.confirmed,
    false,
    'timing receipt without hostTimingChallenge must fail closed',
  )

  // Unminted redirect destination host must fail closed.
  const redirReceipt = buildProofReceipt({
    vulnClass: 'open_redirect',
    target: { origin, method: 'GET', pathAndQuery: '/go?next=/home', param: 'next' },
    exchangeIds: ['rc1', 'rp1'],
    claimedDelta: 'Unminted redirect host must reject.',
  })
  const unmintedRedir = verifyReceipt(
    redirReceipt,
    {
      entries: [
        {
          exchangeId: 'rc1',
          origin,
          step: {
            id: 'rc1',
            arm: 'control',
            method: 'GET',
            route: '/go',
            pathAndQuery: '/go?next=%2Fhome',
            status: 302,
            responseHeaders: { location: '/home' },
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
        {
          exchangeId: 'rp1',
          origin,
          step: {
            id: 'rp1',
            arm: 'probe',
            method: 'GET',
            route: '/go',
            pathAndQuery: '/go?next=https%3A%2F%2Fevil.example.invalid%2Fx',
            status: 302,
            responseHeaders: { location: 'https://evil.example.invalid/x' },
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
      ],
    },
    { hostMintedOracle: oracle },
  )
  assert.equal(
    unmintedRedir.confirmed,
    false,
    'open_redirect with unminted destination host must fail closed',
  )

  // OOB receipt with response-only token (not in request carrier) must fail closed.
  const oobReceipt = buildProofReceipt({
    vulnClass: 'ssrf',
    target: { origin, method: 'POST', pathAndQuery: '/fetch' },
    exchangeIds: ['ox1'],
    oobEventIds: ['ev1'],
    claimedDelta: 'Response-only OOB token must reject.',
  })
  const responseOnlyOob = verifyReceipt(
    oobReceipt,
    {
      entries: [
        {
          exchangeId: 'ox1',
          origin,
          startedAt: 1_000,
          step: {
            id: 'ox1',
            arm: 'probe',
            method: 'POST',
            route: '/fetch',
            pathAndQuery: '/fetch',
            status: 200,
            requestBody: '{"url":"https://benign.example"}',
            body: '{"echo":"canary_tok_9988"}',
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          },
        },
      ],
      oobEvents: [
        {
          id: 'ev1',
          token: 'canary_tok_9988',
          targetOrigin: origin,
          delivered: true,
          receivedAtMs: 2_000,
        },
      ],
    },
    { hostMintedOracle: oracle },
  )
  assert.equal(
    responseOnlyOob.confirmed,
    false,
    'OOB receipt with response-only token must fail closed',
  )
})

// ---------------------------------------------------------------------------
// Check 7 — R3-15 Single Authoritative RecordCoverageContract Parity Lock-In
// ---------------------------------------------------------------------------
test('Check 7: R3-15 — store-findings validation shares ONE RECORD_COVERAGE_CONTRACT across all 5 statuses', () => {
  // 7a) Contract statuses cover every CoverageClosureStatus value.
  const contractStatuses = [...Object.keys(RECORD_COVERAGE_CONTRACT)].sort()
  assert.deepEqual(
    contractStatuses,
    [...coverageClosureStatuses].sort(),
    'RECORD_COVERAGE_CONTRACT keys must cover all CoverageClosureStatus values',
  )

  // 7b) Contract rules never accept unverified repo prose and list exchangeIds when a verified exchange is required.
  for (const status of coverageClosureStatuses) {
    const rule = RECORD_COVERAGE_CONTRACT[status]
    assert.equal(
      rule.acceptsUnverifiedRepoCitation,
      false,
      `RECORD_COVERAGE_CONTRACT.${status} must never accept unverified repo prose`,
    )
    if (rule.requiresVerifiedExchange) {
      assert.ok(
        rule.requiredFields.includes('exchangeIds'),
        `status="${status}" requires verified exchange and must list exchangeIds in requiredFields`,
      )
    }
  }

  // 7c) Zero store drift: verify live wiring in store-findings.ts.
  const storeFindingsSrc = readFileSync(
    join(
      REPO_ROOT,
      resolveCanonicalPath('src/server/store-findings.ts', loadRepoMoveLedger(REPO_ROOT)),
    ),
    'utf8',
  )

  assert.match(
    storeFindingsSrc,
    /\bRECORD_COVERAGE_CONTRACT\b/,
    'store-findings.ts must consume RECORD_COVERAGE_CONTRACT',
  )
  assert.match(
    storeFindingsSrc,
    /\bvalidateRecordCoverageContractInput\s*\(/,
    'store-findings.ts must validate via validateRecordCoverageContractInput',
  )
  assert.match(
    storeFindingsSrc,
    /\bmergeRouteCoverageStatuses\s*\(/,
    'store-findings.ts must aggregate per-route statuses via mergeRouteCoverageStatuses',
  )
  assert.doesNotMatch(
    storeFindingsSrc,
    /input\.status === 'no_issue_found' \|\| input\.status === 'ruled_out'/,
    'store-findings.ts must derive exchange requirement from RECORD_COVERAGE_CONTRACT, not a hardcoded status check',
  )

  // 7d) Interim route-safe precedence invariant: reported > needs_follow_up > negative closures > unprobed.
  assert.ok(coverageStatusRank('reported') > coverageStatusRank('needs_follow_up'))
  assert.ok(coverageStatusRank('needs_follow_up') > coverageStatusRank('no_issue_found'))
  assert.ok(coverageStatusRank('needs_follow_up') > coverageStatusRank('ruled_out'))
  assert.ok(coverageStatusRank('needs_follow_up') > coverageStatusRank('not_applicable'))
  assert.ok(coverageStatusRank('no_issue_found') > coverageStatusRank('unprobed'))
})

// ---------------------------------------------------------------------------
// Check 8 — Prompt/Brief/Playbook Terminal Class <-> TERMINAL_CLASS_CONTRACT Canary
// ---------------------------------------------------------------------------
test('Check 8: All terminalVulnClass/vulnClass examples in agent-prompts resolve in TERMINAL_CLASS_CONTRACT', () => {
  const targetFiles = [
    resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)),
  ] as const

  const checkedClasses = new Set<string>()
  const invalidCitations: string[] = []
  const assertClassValid = (source: string, rawClass: string): void => {
    const cls = rawClass.trim().toLowerCase()
    if (!cls || cls === 'unknown' || cls === 'other' || cls === 'class') return
    checkedClasses.add(cls)
    const ok = Boolean(TERMINAL_CLASS_CONTRACT[cls] || resolveTerminalContract(cls))
    if (!ok) invalidCitations.push(`${source}: "${cls}"`)
  }

  for (const relPath of targetFiles) {
    const text = readFileSync(join(REPO_ROOT, relPath), 'utf8')
    assert.equal(
      /\bcross_tenant_data_access\b/i.test(text),
      false,
      `${relPath} must never cite invalid unmapped class "cross_tenant_data_access"`,
    )

    // 1) Extract every `terminalVulnClass: "..."` / `'...'` (including compact pipe-separated lists).
    for (const match of text.matchAll(/\bterminalVulnClass\s*:\s*['"]([^'"]+)['"]/g)) {
      const val = (match[1] ?? '').trim()
      if (!val) continue
      if (val.includes('|')) {
        const core = val.replace(/^<|>$/g, '').split(';')[0] ?? ''
        for (const item of core.split('|')) {
          if (/^[a-z][a-z0-9_-]{2,}$/i.test(item.trim())) assertClassValid(relPath, item)
        }
      } else if (/^[a-z][a-z0-9_-]{2,}$/i.test(val)) {
        assertClassValid(relPath, val)
      }
    }

    // 2) Extract `dual-tenant` -> class citations (catches typos like `dual_tenant_abac/cross_tenant_data_access`).
    for (const match of text.matchAll(
      /(?:dual-tenant|non-admin\s+tenant|cross-tenant\s+chains)\s*->\s*([a-z0-9_`\/-]+)/gi,
    )) {
      const rhs = (match[1] ?? '').replace(/`/g, '')
      for (const token of rhs.split('/')) {
        if (/^[a-z][a-z0-9_-]{2,}$/i.test(token.trim())) assertClassValid(relPath, token)
      }
    }

    // 3) Extract explicit pipe-listed or backticked snake_case class names on lines documenting `terminalVulnClass`.
    for (const line of text.split(/\r?\n/)) {
      if (!/terminalVulnClass|Terminal Class Matching Rule/i.test(line)) continue
      for (const m of line.matchAll(/(?:`|\|)\s*([a-z]+_[a-z0-9_]+)\s*(?:`|\|)/g)) {
        const token = (m[1] ?? '').trim()
        if (
          token.startsWith('prove_') ||
          [
            'fresh_clean_replay',
            'one_shot_transcript',
            'value_binding',
            'derived_crypto_binding',
            'state_transition_binding',
            'async_pivot_binding',
            'seal_capability',
            'http_send',
            'hmac_sign',
            'jwt_sign',
            'await_async',
            'actor_low',
            'actor_dual',
          ].includes(token)
        )
          continue
        assertClassValid(relPath, token)
      }
    }
  }

  assert.deepEqual(
    invalidCitations,
    [],
    `Unmapped terminalVulnClass/vulnClass example(s) not in TERMINAL_CLASS_CONTRACT: ${invalidCitations.join(', ')}`,
  )
  // Floor of >= 1 validated class retired with assignment-brief.ts + multihop-chains.md (c17-p3); agent-prompts.ts is
  // still swept so any future terminalVulnClass example must resolve.
})

test('Check 11: C38/C43 — the live driver offers CODING_SWARM_TOOLS + COORDINATOR_SWARM_TOOLS, verbatim per turn', () => {
  const declared = OPTION7_PI_TOOLS.map(t => t.name)
  const contract = [
    ...CODING_SWARM_TOOLS.map(t => t.function.name),
    ...COORDINATOR_SWARM_TOOLS.map(t => t.name),
  ]
  assert.deepEqual(
    declared,
    contract,
    'OPTION7_PI_TOOLS = CODING_SWARM_TOOLS + COORDINATOR_SWARM_TOOLS',
  )
  // `spawn_worker` is the C43 Coordinator schema now (not the retired Option-7 subagent tool).
  for (const retired of [
    'http_send',
    'verify_finding',
    'run_sandbox_script',
    'read_source',
    'emit_blueprint',
    'complete',
    'wait_for_workers',
  ]) {
    assert.equal(
      declared.includes(retired),
      false,
      `retired Option-7 tool ${retired} must not exist in OPTION7_PI_TOOLS`,
    )
  }
  assert.deepEqual(
    option7ActiveTools(['bash']).map(t => t.name),
    ['bash'],
    'a worker turn offers exactly bash',
  )
  assert.deepEqual(option7ActiveTools([]), [], 'empty tool turns offer no schemas')
  assert.deepEqual(
    option7ActiveTools(['http_send', 'verify_finding']),
    [],
    'an undeclared tool name is never offered',
  )
})

test('Check 18: C53 SE-53-10/11 — prove-host carrier guard unwraps JSON-in-string carriers; booleanPair mints sqlBreakout', async t => {
  const H = '__KOVO_MINT_0123456789abcdef__'
  const ex = (url: string) => ({
    method: 'GET',
    rawRequestUrl: url,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
  })
  const q = (filter: unknown) => `/s?filter=${encodeURIComponent(JSON.stringify(filter))}`
  // A structured JSON filter value is checked at its concrete leaves, never as raw `{}` / `[]` serialization.
  assert.equal(booleanPairCarrierRejection(ex(q({ id: H })), H, '1', 'numeric'), null)
  assert.equal(booleanPairCarrierRejection(ex(q({ ids: [H, '7'] })), H, '1', 'numeric'), null)
  // A query-DSL clause stays rejected however deep the JSON-in-string nesting hides it.
  const nested = { input: JSON.stringify({ leaf: `status<>closed and id=${H}` }) }
  assert.equal(
    booleanPairCarrierRejection(ex(q(nested)), H, '1', 'numeric'),
    'intentional_query_dsl_slot',
  )
  assert.equal(
    booleanPairCarrierRejection(ex(q({ id: H, status: 'a and b' })), H, '1', 'single_quote'),
    'intentional_query_dsl_slot',
  )
  // The base value as a JSON key is no data-literal slot (fail closed); a non-JSON brace string stays one opaque leaf.
  assert.equal(
    booleanPairCarrierRejection(ex(q({ [H]: 'open' })), H, '1', 'numeric'),
    'intentional_query_dsl_slot',
  )
  assert.equal(
    booleanPairCarrierRejection(ex(`/s?filter=${encodeURIComponent(`{${H}`)}`), H, '1', 'numeric'),
    'intentional_query_dsl_slot',
  )

  const srv = createServer((req, res) => {
    const id = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
    const eq = /AND '?(\d+)'?='?(\d+)/.exec(id)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({ rows: !eq || eq[1] === eq[2] ? [{ id: 1, label: 'alpha-record' }] : [] }),
    )
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
  })
  t.after(() => rt.dispose())
  const run = (mintOpts: string) =>
    rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const opts = ${mintOpts}; // non-literal: the host mint parser, not the kovo.d.ts preflight, judges it
        const bp = kovo.mint('booleanPair', opts);
        const read = h => kovo.user('anonymous').fetch('/rows?id=' + encodeURIComponent(h));
        await kovo.control('baseline', () => read(bp.base));
        await read(bp.trueArm);
        await read(bp.falseArm);
      `,
    })
  const framed = await run(
    `{ baseValue: '1', style: 'single_quote', sqlBreakout: { closeParens: ')', castType: 'text' } }`,
  )
  assert.equal(framed.confirmed, true, JSON.stringify(framed))
  const malformed = await run(
    `{ baseValue: '1', style: 'numeric', sqlBreakout: { closeParens: 1 } }`,
  )
  assert.equal(malformed.confirmed, false)
  assert.equal(malformed.reasonCode, 'sandbox_api_misuse')
  assert.ok(
    malformed.hint?.includes('sqlBreakout must be an object of string closeParens'),
    String(malformed.hint),
  )
  // A well-shaped but invalid frame reaches the kernel mint and surfaces as sandbox API misuse.
  const badFrame = await run(
    `{ baseValue: '1', style: 'numeric', sqlBreakout: { closeParens: 'x' } }`,
  )
  assert.equal(badFrame.confirmed, false)
  assert.equal(badFrame.reasonCode, 'sandbox_api_misuse')
  assert.ok(
    badFrame.hint?.includes('mintBooleanPair requires valid SQL breakout framing'),
    String(badFrame.hint),
  )
})

test('Check 19: nested JSON carriers keep minted handles in value leaves', () => {
  const handle = '__KOVO_MINT_0123456789abcdef__'
  const inspect = (value: unknown) => {
    const filter = JSON.stringify({ nested: JSON.stringify(value) })
    return booleanPairCarrierRejection(
      {
        method: 'GET',
        rawRequestUrl: `/?filter=${encodeURIComponent(filter)}`,
        rawRequestHeaders: {},
        rawRequestBody: undefined,
      },
      handle,
      '1',
      'numeric',
    )
  }

  assert.equal(inspect({ values: [handle, '17'] }), null)
  assert.equal(inspect({ [handle]: '17' }), 'intentional_query_dsl_slot')
  assert.equal(inspect({ [handle]: null, value: handle }), 'intentional_query_dsl_slot')
})

test('Check 20: login-stage step-up requires a host-attested kovo.jar() transition', async t => {
  assert.ok(
    Object.hasOwn(SDK_SURFACE_SPEC.members, 'jar'),
    'kovo.jar is on SDK_SURFACE_SPEC.members',
  )
  const dts = renderKovoSdkDts()
  assert.ok(dts.includes('interface KovoAuthJar'), 'kovo.d.ts declares KovoAuthJar')
  assert.ok(
    dts.includes('readonly jar: (opts?: { readonly bearer?: string }) => KovoAuthJar'),
    'kovo.d.ts declares kovo.jar()',
  )

  let seq = 0
  let allowElevation = true
  const validCookies = new Set<string>()
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      if (req.method === 'POST' && req.url === '/login') {
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
        if (typeof body['otp'] === 'string') res.setHeader('otp', 'required; app')
        if (typeof body['otp'] === 'string' || typeof body['user'] !== 'string') {
          res.writeHead(401, { 'content-type': 'application/json' })
          return res.end('{"active":false}')
        }
        if (allowElevation) {
          const tok = `jar-tok-${++seq}`
          validCookies.add(tok)
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `sid=${tok}; Path=/; HttpOnly`,
          })
          return res.end('{"signedIn":true}')
        }
        res.writeHead(200, {
          'content-type': 'application/json',
          'set-cookie': `pending=${++seq}; Path=/; HttpOnly`,
        })
        return res.end('{"secondFactorRequired":true}')
      }
      const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : ''
      const m = /(?:^|;\s*)sid=([^;]+)/.exec(cookie)
      const authed =
        req.headers.authorization === 'Bearer alice-vault' ||
        (m !== null && validCookies.has(m[1]!))
      res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
      res.end(authed ? '{"active":true,"uid":7}' : '{"active":false}')
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      alice: { headers: { authorization: 'Bearer alice-vault' }, principalIdentifier: '7' },
    },
  })
  t.after(() => rt.dispose())

  // Without kovo.jar(), settlement fails closed before the kernel.
  const withoutJar = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/active' },
    script: `
      await kovo.control('enrollmentWitness', () => kovo.user('alice').fetch('/profile'))
      await kovo.control('wrongFactor', () => kovo.user('anonymous').fetch('/login', { method: 'POST', json: { user: 'alice', otp: '000000' } }))
      await kovo.control('wrongFactorReadback', () => kovo.user('anonymous').fetch('/profile'))
      await kovo.control('unauthControl', () => kovo.user('anonymous').fetch('/login', { method: 'POST', json: {} }))
      await kovo.control('beforeRead', () => kovo.user('anonymous').fetch('/profile'))
      await kovo.probe(() => kovo.user('anonymous').fetch('/login', { method: 'POST', json: { user: 'alice' } }))
      await kovo.control('afterRead', () => kovo.user('alice').fetch('/profile'))
    `,
  })
  assert.equal(withoutJar.confirmed, false)
  assert.equal(
    withoutJar.reasonCode,
    'step_up_bypass_jar_transition_unattested',
    JSON.stringify(withoutJar),
  )
  assert.ok(withoutJar.hint?.includes('kovo.jar()'), JSON.stringify(withoutJar))

  const jarScript = `
    await kovo.control('enrollmentWitness', () => kovo.user('alice').fetch('/profile'))
    const wrongJar = kovo.jar()
    await kovo.control('wrongFactor', () => wrongJar.fetch('/login', { method: 'POST', json: { user: 'alice', otp: '000000' } }))
    await kovo.control('wrongFactorReadback', () => wrongJar.fetch('/profile'))
    const unauthJar = kovo.jar()
    await kovo.control('unauthControl', () => unauthJar.fetch('/login', { method: 'POST', json: {} }))
    const jar = kovo.jar()
    await kovo.probe(() => jar.fetch('/login', { method: 'POST', json: { user: 'alice' } }), { observe: () => jar.fetch('/profile') })
  `
  // With a valid kovo.jar() transition, login-stage session_elevation confirms end to end through the kernel.
  const confirmed = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/active', identityPath: '/uid' },
    script: jarScript,
  })
  assert.equal(confirmed.confirmed, true, JSON.stringify(confirmed))

  // Clean twin: pending-second-factor cookie never unlocks /profile -> rejected by the kernel.
  allowElevation = false
  const pendingTwin = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/active', identityPath: '/uid' },
    script: jarScript,
  })
  assert.equal(pendingTwin.confirmed, false, JSON.stringify(pendingTwin))
  assert.match(pendingTwin.reasonCode ?? '', /after_readback_not_ok/, JSON.stringify(pendingTwin))

  // The kernel confirms the pinned login-stage elevation and rejects its pending-second-factor twin.
  const corpus = new URL('./parity/corpus/c53-stepup-session-elevation-fp.json', import.meta.url)
  const { confirming } = (
    JSON.parse(readFileSync(corpus, 'utf8')) as {
      sessionElevationPins: {
        confirming: Extract<StepUpFactorBypassInput, { effect: 'session_elevation' }>
      }
    }
  ).sessionElevationPins
  const loginArms = [
    confirming.enrollmentWitness,
    confirming.wrongFactorControl,
    confirming.wrongFactorReadback,
    confirming.unauthControl,
    confirming.beforeStateReadback,
    confirming.factorlessProbe,
    confirming.afterStateReadback,
  ].filter((x): x is StepUpArm => !!x)
  const elevated: StepUpFactorBypassInput = { ...confirming, transcript: loginArms }
  const verdict = evaluateStepUpFactorBypass(elevated)
  assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
  assert.equal(verdict.evidence.effect, 'session_elevation')
  const pending = evaluateStepUpFactorBypass({
    ...elevated,
    afterStateReadback: {
      ...confirming.afterStateReadback!,
      status: 401,
      principalId: null,
      credentialFingerprint: null,
    },
  })
  assert.equal(pending.rejectedBy, 'step_up_bypass_after_readback_not_ok')
})

test('Check 21: the browser_exec recipe names the executing attestation call; a binding_not_invoked rejection carries no recipe', () => {
  const call = `${KOVO_EXECUTION_ATTESTATION_BINDING}(`
  const route = ORACLE_SPEC_REGISTRY.find(s => s.canonicalName === 'xss_stored')
  assert.ok(route?.kind === 'route', 'xss_stored is a registry route')
  assert.ok(route.note?.includes(call), String(route.note))
  assert.ok(
    route.modes.every(m => m.exampleScript.includes(call)),
    'every browser_exec example plants the call',
  )
  assert.ok(
    KOVO_SDK_ORACLE_DOCS['oracles/xss_stored.md']!().includes(call),
    'the generated oracles/xss_stored.md carries the recipe',
  )

  // A probe + clean twin armed with the host-minted handle, neither of which the attestor saw call the binding.
  const state: RoundState = {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    bindings: newProveRoundBindings({}),
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' },
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
  const origin = 'http://127.0.0.1:9'
  const mint = mintBrowserExecNonce(state, 'run-canary-21', Date.now())
  for (const [roleTag, q] of [
    ['probe', mint.nonce],
    ['control', 'plain'],
  ] as const) {
    const startedAtMs = Date.now()
    recordBrowserAttestation(state, {
      committedUrls: [`${origin}/search?q=${q}`],
      finalPageUrl: null,
      documentLoad: sealedLoad(`${origin}/search?q=${q}`, `doc-${roleTag}`),
      renderedMarkupTruncated: false,
      entry: 'visit',
      renderedMarkupCarriesNonce: false,
      stepsCarryNonce: false,
      persona: 'b',
      roleTag,
      attestationNonce: mint.nonce,
      callback: null,
      callbackCount: 0,
      rejectedAttempts: 0,
      startedAtMs,
      endedAtMs: startedAtMs + 1,
      priorExchangeCount: 0,
      shortAlias: { status: 'unattached' },
      binding: { kind: 'attached' },
      priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    })
  }
  const out = settleBrowserExecRound(
    state,
    { oracle: 'xss_reflected', script: '' },
    browserExecTestHost(p => `fp-${p}`),
  )
  assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
  assert.ok(!out.hint?.includes(call), String(out.hint))
})

test("Check 23: kovo.http csrf:'omit' is one contract across the sandbox parser, the SDK d.ts and the send port", () => {
  // Sandbox parser: `csrf` is a known option key, `auto` / `omit` ride the request verbatim, anything else is misuse.
  assert.ok(KOVO_HTTP_OPTION_KEYS.has('csrf'))
  const omit = normalizeProveHttpCall('victim', '/profile', {
    method: 'POST',
    json: {},
    csrf: 'omit',
  })
  assert.equal(omit.req.csrf, 'omit')
  assert.equal(
    normalizeProveHttpCall('victim', '/p', {}).req.csrf,
    undefined,
    'absent = host auto binding',
  )
  assert.throws(
    () => normalizeProveHttpCall('victim', '/p', { csrf: 'none' }),
    /"csrf" must be 'auto' or 'omit'/,
  )
  // SDK guidance (kovo.d.ts): the option, the host auto-binding it disables, the probe rule, and the trace tag
  // all ship together.
  const dts = renderKovoSdkDts()
  assert.ok(dts.includes("csrf?: 'auto' | 'omit'"), 'kovo.d.ts declares csrf')
  for (const phrase of [
    'binds the persona jar',
    'every csrf_bypass `probe` slot needs it',
    'host:[...]',
  ])
    assert.ok(dts.includes(phrase), `kovo.d.ts documents: ${phrase}`)
})

test('Check 24: the intra_tenant_rbac help states the refusals the role kernels confirm on, and the open policy beside them', () => {
  const route = ORACLE_SPEC_REGISTRY.find(s => s.canonicalName === 'intra_tenant_rbac')
  assert.ok(route?.kind === 'route', 'intra_tenant_rbac is a registry route')
  assert.ok(
    route.note?.includes('canonical spelling before and after the probe'),
    String(route.note),
  )
  assert.ok(
    route.note?.includes(EFFECT_POLICY_OPEN),
    'a served action nobody was refused is no confirmation',
  )
  assert.ok(!route.note?.includes('sibling GET'), 'a denial of another operation is no premise')
})

// ------------------------------------------------------------------------------------------------ unified agent CLI

const CLI_SCRIPT = fileURLToPath(new URL('../scripts/cli.ts', import.meta.url))
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const FAKE_PROVIDER_KEY = `sk-ant-api03-${'q'.repeat(40)}`

/** Real `scripts/cli.ts` process in its own temp home; the container engine is a PATH shim (`docker info` answers iff
 *  `engineUp`). Returns the home too, so a caller can assert what the process left on disk. */
async function runAgentCli(
  t: Pick<TestContext, 'after'>,
  argv: readonly string[],
  opts: { engineUp: boolean; extraEnv?: Record<string, string> },
): Promise<{ home: string; code: number | null; stdout: string; stderr: string }> {
  const home = mkdtempSync(join(tmpdir(), 'kovo-agent-cli-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const shimDir = join(home, 'shim')
  mkdirSync(shimDir)
  const infoExit = opts.engineUp ? 'echo 29.0.0-shim; exit 0' : 'exit 1'
  writeFileSync(
    join(shimDir, 'docker'),
    `#!/bin/sh\nif [ "$1" = info ]; then ${infoExit}; fi\nexit 1\n`,
    {
      mode: 0o755,
    },
  )
  const { child } = spawnDisposable(t, process.execPath, [...CLI_NODE_FLAGS, CLI_SCRIPT, ...argv], {
    cwd: home,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: shimDir,
      HOME: home,
      KOVO_DATA_DIR: join(home, 'data'),
      DOCKER_HOST: `unix://${join(home, 'engine.sock')}`,
      // The runner's compile cache is host tooling, never an input of the CLI: without it each child compiles the graph cold.
      ...(process.env.NODE_COMPILE_CACHE
        ? { NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE }
        : {}),
      ...opts.extraEnv,
    },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString()))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
  return { home, code, stdout, stderr }
}

function envelopeOf(r: { code: number | null; stdout: string; stderr: string }) {
  const lines = r.stdout.trim().split('\n')
  assert.equal(lines.length, 1, `exactly one stdout line: ${r.stdout}${r.stderr}`)
  const env = parseAgentEnvelope(JSON.parse(lines[0]!))
  assert.equal(r.code, env.exitCode, `${env.command}: process exit == envelope exitCode`)
  return env
}

// Check 25's four independent CLI processes start at suite load (torn down by the file-level `after`), so their
// ~1.5s of child startup overlaps the synchronous AST checks above instead of running after them. Pre-handled: a
// spawn failure surfaces as Check 25's own rejection, never as an unhandled rejection before it runs.
// Root `after` hooks run with the root test's context; the disposable helpers' teardown callbacks never read it.
const suiteTeardown: Pick<TestContext, 'after'> = {
  after: (fn, options) => after(fn as Parameters<typeof after>[0], options),
}
const agentCliEngine = { engineUp: true }
const agentCliRuns = Promise.all([
  runAgentCli(suiteTeardown, ['doctor', '--json'], {
    engineUp: true,
    extraEnv: { ANTHROPIC_API_KEY: FAKE_PROVIDER_KEY, KOVO_MODEL: 'claude-fixture' },
  }),
  runAgentCli(suiteTeardown, ['doctor', '--json'], { engineUp: false }),
  runAgentCli(suiteTeardown, ['agent-help'], agentCliEngine),
  runAgentCli(suiteTeardown, ['agent-help', '--json'], agentCliEngine),
])
agentCliRuns.catch(() => {})

test('Check 25: unified agent CLI — doctor/agent-help print one envelope whose exitCode is the process exit', async () => {
  const [up, down, help, helpJson] = await agentCliRuns
  // doctor: env provider key resolves in memory (E10) — reported by key NAME, never echoed, never written to disk.
  const doctor = envelopeOf(up)
  assert.equal(doctor.status, 'ok')
  const checks = (doctor.data as { checks: { code: string; status: string; detail: string }[] })
    .checks
  assert.deepEqual(
    checks.map(c => c.code),
    ['container_engine', 'data_dir', 'local_lab_opt_in', 'lab_boot_spec', 'model_source'],
  )
  const model = checks.find(c => c.code === 'model_source')!
  assert.equal(model.status, 'pass')
  const inMemory = 'env_override: anthropic key from env, in memory for this invocation only'
  assert.ok(model.detail.startsWith(inMemory), model.detail)
  assert.equal(
    up.stdout.includes(FAKE_PROVIDER_KEY),
    false,
    'the provider key never reaches stdout',
  )
  assert.equal(
    existsSync(join(up.home, 'data')),
    false,
    'doctor writes no data dir, store, or credential file',
  )
  // A required probe failing (engine down through the SANDBOX-RULE runner) is env_missing (4) with a fix command.
  const missing = envelopeOf(down)
  assert.deepEqual([missing.status, missing.exitCode], ['env_missing', 4])
  assert.equal(missing.remediation.find(r => r.code === 'container_engine')?.command, 'docker info')
  // agent-help: the canonical guide verbatim, or wrapped in an envelope with --json.
  const skill = readFileSync(
    fileURLToPath(new URL('../docs/agent/SKILL.md', import.meta.url)),
    'utf8',
  )
  assert.deepEqual([help.code, help.stdout], [0, skill])
  assert.equal((envelopeOf(helpJson).data as { markdown: string }).markdown, skill)
  // The scan help advertises every agent subcommand the dispatcher routes.
  const cliHelp = formatCliHelp()
  for (const cmd of ['kovo doctor --json', 'kovo agent-help'])
    assert.ok(cliHelp.includes(cmd), `kovo --help lists ${cmd}`)
  // A command with no real host port behind it is never advertised (R1: no always-throwing CLI stub).
  for (const cmd of ['kovo auth capture', 'kovo retest'])
    assert.equal(cliHelp.includes(cmd), false, `kovo --help does not list ${cmd}`)
})

test('Check 26: C58 legacy bans — raw container-engine spawns and retired lab symbols fail closed outside their owners', t => {
  assert.deepEqual(
    scanLegacyBans(fileURLToPath(new URL('..', import.meta.url))),
    [],
    'the real repo carries zero hits',
  )
  const root = mkdtempSync(join(tmpdir(), 'kovo-c58-bans-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const put = (rel: string, content: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  put('src/server/runtime/lab/container-engine-runner.ts', "spawnSync('docker', args)\n")
  put('scripts/bench-probe.ts', "spawnSync('docker', ['info'])\n")
  put('src/server/runtime/lab/new-launcher.ts', "const c = spawn('podman', ['run'])\n")
  put('worker/src/engine.ts', "spawnDisposable(host, 'docker', args, {})\n")
  put(
    'src/server/runtime/lab/boot.ts',
    '// resolveStartCommand was retired (history note: legal)\nresolveStartCommand(dir)\n',
  )
  put('src/server/runtime/lab/repo-exec-egress-proxy.ts', 'export {}\n')
  put(
    'src/server/app/wire.ts',
    "import { x } from '../runtime/lab/repo-exec-egress-proxy.ts'\nx(LAB_PROXY_SCRIPT)\n",
  )
  const hits = scanLegacyBans(root).map(h => `${h.rule} ${h.file}:${h.line} ${h.match}`)
  assert.deepEqual(
    hits.sort(),
    [
      "legacy-lab-module src/server/app/wire.ts:1 '../runtime/lab/repo-exec-egress-proxy.ts'",
      'legacy-lab-module src/server/runtime/lab/repo-exec-egress-proxy.ts:0 repo-exec-egress-proxy.ts',
      'legacy-lab-symbol src/server/app/wire.ts:2 LAB_PROXY_SCRIPT',
      'legacy-lab-symbol src/server/runtime/lab/boot.ts:2 resolveStartCommand',
      "raw-container-engine-spawn src/server/runtime/lab/new-launcher.ts:1 spawn('podman'",
      "raw-container-engine-spawn worker/src/engine.ts:1 spawnDisposable(host, 'docker'",
    ].sort(),
  )
})

test('Check 27: kovo.d.ts oobCanary carriers are exactly the carriers the prove host mints (no hollow carrier)', () => {
  // The SDK renders its union from a Record keyed by the host's ProveOobCarrier, so every declared carrier must pass
  // the runtime validator, and a carrier the host rejects is never declared.
  const opts = SDK_SURFACE_SPEC.mints.oobCanary.opts
  const declared = [...opts.matchAll(/"(\w+)"/g)].map(m => m[1]!)
  assert.ok(declared.length >= 5, opts)
  for (const carrier of declared) assert.equal(oobMintCarrierOf({ carrier }), carrier)
  assert.ok(declared.includes('redirect'), opts)
  assert.throws(() => oobMintCarrierOf({ carrier: 'not_a_carrier' }), /unsupported options/)
  assert.equal(declared.includes('not_a_carrier'), false)
  const dts = renderKovoSdkDts()
  assert.ok(
    dts.includes(`carrier?: ${declared.map(c => JSON.stringify(c)).join(' | ')}`),
    'mint opts in kovo.d.ts',
  )
})

test('Check 28: the prove dry run reports the run capability manifest as typed missing keys (never a gate)', async t => {
  const srv = createServer((_req, res) => res.writeHead(200).end())
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
  })
  t.after(() => rt.dispose())
  const capability = async (oracle: string) => {
    const out = await rt.kernel.runProofScript({ oracle, script: '', dryRun: true })
    assert.equal(out.confirmed, false, oracle)
    return (out.hint ?? '').split('\n').filter(line => line.startsWith('capability: '))
  }
  // An anonymous-only run witnesses no tenant or principal pair; its canary broker mints the live OOB carrier and no
  // browser is bound: each line names exactly the kernel's typed missing keys.
  assert.deepEqual(await capability('egress_exfil'), ['capability: missing distinct_tenants'])
  assert.deepEqual(await capability('xss_stored'), [
    'capability: missing distinct_principal_pair, browser',
  ])
  assert.deepEqual(await capability('oob_custody'), ['capability: available'])
})

test('Check 29: the bash tool inlines user.loginAs with the kovo.d.ts-declared signature', () => {
  const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
  const signature = 'loginAs(target: KovoUser | KovoLoginFlow): Promise<KovoUser>'
  assert.ok(
    renderKovoSdkDts().includes(signature),
    'the inline shape is the one kovo.d.ts declares',
  )
  const lines = bash.split('\n')
  const signIn = lines.filter(l => l.startsWith('  user.loginAs('))
  assert.deepEqual(signIn, [KOVO_LOGIN_AS_FORM])
  assert.ok(KOVO_LOGIN_AS_FORM.startsWith(`  user.${signature}: `))
})

test('Check 30: the retired kovo.matrix member and --cell replay flag are gone from every worker surface', () => {
  assert.ok(!Object.hasOwn(SDK_SURFACE_SPEC.members, 'matrix'), 'kovo.matrix is no sandbox member')
  assert.ok(!Object.hasOwn(KOVO_RUN_FLAG_SPEC, 'cell'), '--cell is no kovo-run flag')
  const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
  for (const [name, text] of [
    ['kovo.d.ts', renderKovoSdkDts()],
    ['bash tool', bash],
  ] as const) {
    for (const retired of ['kovo.matrix', 'KovoMatrix', '--cell '])
      assert.ok(!text.includes(retired), `${name}: ${retired}`)
  }
})

test('Check 31: the phase blocks are ONE contract across the member table, kovo.d.ts and the topic docs', () => {
  const dts = renderKovoSdkDts()
  for (const member of ['setup', 'control', 'probe'])
    assert.ok(Object.hasOwn(SDK_SURFACE_SPEC.members, member), `kovo.${member} is a sandbox member`)
  for (const signature of [
    'readonly setup: <T>(fn: () => Promise<T> | T) => Promise<T>',
    'readonly control: { (fn: (setup?: any) => unknown, opts?: KovoControlOptions): Promise<KovoResponse | null>; ' +
      '(name: KovoControlRole, fn: (setup?: any) => unknown, opts?: KovoControlOptions): Promise<KovoResponse> }',
    'readonly probe: (fn: (setup: any) => unknown, opts?: KovoProbeOptions) => Promise<KovoProveResult>',
  ])
    assert.ok(dts.includes(signature), signature)
  // user.fetch takes no `role`: the phase blocks attribute every slot.
  assert.ok(dts.includes('fetch(url: string | URL | KovoPageRequest, init?: KovoFetchInit)'))
  assert.ok(dts.includes("type KovoFetchInit = Omit<KovoHttpOptions, 'body' | 'headers'>"))
  const httpOptions = /interface KovoHttpOptions \{[\s\S]*?\n\}/.exec(dts)?.[0] ?? ''
  assert.match(httpOptions, /csrf\?: 'auto' \| 'omit'/)
  assert.doesNotMatch(httpOptions, /\brole\?:/)
  assert.ok(
    dts.includes(
      'function afterEach(fn: (ctx: { readonly mutatedUsers: readonly KovoUser[] }) => unknown): void',
    ),
  )
  assert.ok(dts.includes('redirectCanary: { opts: Record<string, never>; returns: string }'))
  const docs = renderProveSdkDocs()
  const fetchDoc = docs.find(d => d.file === '02-users-and-fetch.md')?.markdown ?? ''
  for (const block of ['await kovo.control(', 'await kovo.probe('])
    assert.ok(fetchDoc.includes(block), block)
  for (const d of docs) assert.doesNotMatch(d.markdown, /\.fetch\([^\n]*\brole\s*:/, d.file)
})

/** The closed-world `kovo.*` surface (adding a key edits this pin). */
const KOVO_SANDBOX_MEMBERS = [
  ...['round', 'origin', 'origins', 'users', 'user', 'mint', 'sync', 'crossSite', 'jar'],
  ...['args', 'bindFromHop', 'chain', 'fetchPageBundles', 'hop'],
  ...['personas', 'settle', 'state', 'targetLogs', 'ws'],
  ...['setup', 'control', 'probe'], // the phase blocks (`prove-fork-blocks.ts`)
  ...['fork'], // P5C: live lab fork universes (`ProveHostCore.forkUniverse`); race twins are `kovo.probe(() => kovo.sync([..]))`
].sort()

test('Check 32: a real round realm exposes exactly the SDK_SURFACE_SPEC / kovo.d.ts `kovo.*` keys', () => {
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'sdk-surface-parity',
    targetOrigin: 'https://sdk-surface.example',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const { state, vmContext } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const keysOf = (expr: string) =>
    [...(runInContext(`Object.getOwnPropertyNames(${expr})`, vmContext) as string[])].sort()
  const [runtime, runtimeUsers, runtimeUser] = [
    keysOf('kovo'),
    keysOf('kovo.users'),
    keysOf('kovo.users.anon'),
  ]
  state.clock.end()
  const sf = ts.createSourceFile(
    'kovo.d.ts',
    renderRunKovoSdkDts(['alice']),
    ts.ScriptTarget.Latest,
    true,
  )
  const interfaces = new Map<string, ts.InterfaceDeclaration[]>()
  const visit = (n: ts.Node): void => {
    if (ts.isInterfaceDeclaration(n))
      interfaces.set(n.name.text, [...(interfaces.get(n.name.text) ?? []), n])
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  /** Members of every (merged) top-level `interface <name>` declaration plus its `extends` interfaces. */
  const declaredOf = (name: string): string[] => {
    const decls = interfaces.get(name) ?? []
    assert.ok(decls.length > 0, `kovo.d.ts declares interface ${name}`)
    const nameOf = ({ name: n }: ts.TypeElement) =>
      n && (ts.isIdentifier(n) || ts.isStringLiteral(n)) ? [n.text] : []
    const own = decls.flatMap(d => d.members.flatMap(nameOf))
    const bases = decls.flatMap(d =>
      (d.heritageClauses ?? []).flatMap(h => h.types.map(t => t.expression.getText(sf))),
    )
    return [...new Set([...own, ...bases.flatMap(declaredOf)])].sort()
  }
  const declared = declaredOf('KovoSandbox')
  assert.deepEqual(
    runtime,
    KOVO_SANDBOX_MEMBERS,
    'runtime kovo.* keys == the closed-world member pin',
  )
  assert.deepEqual(
    Object.keys(SDK_SURFACE_SPEC.members).sort(),
    runtime,
    'SDK_SURFACE_SPEC.members == runtime',
  )
  assert.deepEqual(declared, runtime, 'kovo.d.ts interface KovoSandbox == runtime')
  // `kovo.users` parity: the collection and every entry (`anon` is always present) against the rendered types.
  assert.ok(
    runtimeUsers.includes('anon') && runtimeUser.includes('loginAs'),
    'kovo.users is a live realm surface',
  )
  assert.deepEqual(
    declaredOf('KovoUsers'),
    runtimeUsers,
    'kovo.d.ts interface KovoUsers == runtime kovo.users',
  )
  assert.deepEqual(
    declaredOf('KovoUser'),
    runtimeUser,
    'kovo.d.ts interface KovoUser == runtime kovo.users entry',
  )
})

test('Check 33: the Web Response surface is ONE contract across the runtime view, kovo.d.ts and the topic docs', () => {
  const view = frameProveHttpResponse(
    {
      method: 'GET',
      status: 200,
      origin: 'http://127.0.0.1:9',
      pathAndQuery: '/',
      responseHeaders: {},
      exchangeId: 'x',
    },
    '',
    t => t,
  )
  const dts = renderKovoSdkDts()
  const decl = dts.slice(
    dts.indexOf('interface KovoResponse extends Response {'),
    dts.indexOf('type KovoBodyInit'),
  )
  for (const key of Object.keys(view)) {
    const member =
      typeof (view as unknown as Record<string, unknown>)[key] === 'function'
        ? `${key}(`
        : `readonly ${key}:`
    assert.ok(decl.includes(member), `kovo.d.ts KovoResponse declares ${member}`)
  }
  assert.ok(decl.includes('readonly trailers: KovoResponseHeaders'))
  const fetchDoc =
    renderProveSdkDocs().find(d => d.file === '02-users-and-fetch.md')?.markdown ?? ''
  for (const reader of ['text()', 'json()', 'bytes()', 'arrayBuffer()', 'trailers']) {
    assert.ok(fetchDoc.includes(reader), `02-users-and-fetch.md names ${reader}`)
  }
})

test('Check 34: stepUpFactor is ONE contract across the host mint table, kovo.d.ts and the enrolled-run facts', () => {
  const [host, sdk] = [SDK_MINT_SPECS.stepUpFactor, SDK_SURFACE_SPEC.mints.stepUpFactor]
  assert.equal(host.returns, 'handle')
  assert.deepEqual([sdk.opts, sdk.optsRequired], ['{ persona: string; decoy?: boolean }', true])
  assert.deepEqual(
    [...host.optionKeys],
    [...sdk.opts.matchAll(/(\w+)\??:/g)].map(m => m[1]),
  )
  assert.ok(
    renderKovoSdkDts().includes(`stepUpFactor: { opts: ${sdk.opts}; returns: KovoMintHandle }`),
  )
  const mintsLine =
    CODING_SWARM_PROOF_API_PREAMBLE.split('\n').find(l => l.startsWith('- Mints:')) ?? ''
  assert.match(mintsLine, /second options argument: .*'stepUpFactor'/)
  // The call recipe is a run fact: only a run whose vault holds an enrolled factor can use the mint.
  const factsOf = (kind: (typeof sessionKinds)[number], hasStepUpFactor: boolean) => {
    const personas = [
      { id: 'enrolled', authenticated: true, tenant: 'tenant-a', role: 'member', hasStepUpFactor },
    ]
    const facts = buildWorkerSystemPrompt({ ...promptRuntime, personas }, promptOrigin, kind).split(
      '\nRun facts:\n',
    )[1]
    assert.ok(facts, kind)
    return facts
  }
  for (const call of ["kovo.mint('stepUpFactor', { persona: <id> })", 'decoy: true']) {
    assert.equal(CODING_SWARM_PROOF_API_PREAMBLE.includes(call), false, call)
    for (const kind of sessionKinds) {
      assert.ok(factsOf(kind, true).includes(call), `${kind}: ${call}`)
      assert.equal(factsOf(kind, false).includes(call), false, `${kind}: ${call}`)
    }
  }
  assert.equal(CODING_SWARM_PROOF_API_PREAMBLE.includes("kovo.mint('stepUpFactor'"), false)
})

test('Check 34b: webauthnKeypair is ONE contract across the host mint table, kovo.d.ts and the swarm preamble', () => {
  const [host, sdk] = [SDK_MINT_SPECS.webauthnKeypair, SDK_SURFACE_SPEC.mints.webauthnKeypair]
  assert.deepEqual([host.returns, host.dialectPremise, [...host.optionKeys]], ['record', false, []])
  assert.equal(sdk.optsRequired, false)
  assert.ok(
    renderKovoSdkDts().includes(`webauthnKeypair: { opts: ${sdk.opts}; returns: ${sdk.returns} }`),
  )
  assert.doesNotMatch(sdk.returns, /private/i)
  const mintsLine =
    CODING_SWARM_PROOF_API_PREAMBLE.split('\n').find(l => l.startsWith('- Mints:')) ?? ''
  assert.match(mintsLine, /kovo\.mint\([^)]*'webauthnKeypair'/)
})

test('Check 35: the swarm preamble carries the phase-block signature and zero AuthZ-only recipes', () => {
  const core = CODING_SWARM_PROOF_API_PREAMBLE
  assert.ok(
    core.includes(
      'await kovo.setup(fn)   await kovo.control(fn)   await kovo.probe(fn, { observe?, witness?, params? })',
    ),
  )
  assert.doesNotMatch(
    core,
    /Cross-tenant (?:read|write)|RBAC|\/api\/admin|kovo\.mint\('(?:victim|mutation)Canary'\)/,
  )
  // The families the prompt no longer (or never) spells out stay reachable from the generated SDK declarations.
  const dts = renderKovoSdkDts()
  assert.match(dts, /type KovoCanonicalOracle = [^\n]*"compute_expr"/)
  for (const kind of ['mathChallenge', 'victimCanary', 'mutationCanary'])
    assert.ok(dts.includes(`\n  ${kind}: {`), kind)
  for (const kind of PROVE_WITNESS_KINDS) assert.ok(dts.includes(`"${kind}"`), kind)
  assert.ok(dts.includes('/kovo-sdk/examples/index.md'))
})
