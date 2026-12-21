/**
 * DEAD-WITNESS-FIELDS (DJ-PROCESS-V4 stream 2, V7 stream 2): four parser-only bug classes over non-test `src/server/**` sources
 * (detectors: `scripts/lib/dead-witness-field-check.mts`, read through the shared ctx; no TypeChecker program):
 *
 *   - DEAD_WITNESS_FIELD: an exported `*Witness*` / `*Custody*` function returns an object-literal property that no
 *     non-test `src/` file reads: the witness is computed and silently dropped (hollow wiring, seam rule R1).
 *   - UNREACHABLE_LITERAL_BRANCH: `x === 'lit'` / `case 'lit':` where `x` is declared with a closed string-literal
 *     union omitting `'lit'`, reached past tsc's overlap error by `as string` / `String(x)` widening: a dead branch.
 *   - OPTIONAL_CONTROL_FIELD: an optional `?` member of a `*State` / `*Deps` / `*Port` interface typed as a function,
 *     `Map`, `Set` or mutable record (`.agents/rules/seam-port-adts.md`): a silent `if (!deps.x) return` seam.
 *     Under `src/server/kernel/**` it also flags an optional member of a `*Arm` / `*Input` / `*Context` interface or
 *     type literal typed as a sealed graph/view/ledger/custody fact (`EvidenceFactGraph`, `FactGraph`, `*Ledger`,
 *     `*View`, `*Custody*`): the kernel must not silently skip a proof leg when the host forgot to seal it.
 *   - HOLLOW_BRANCH_WRAPPER: an exported `*Witness*` / `*Custody*` / `*Manifest*` function whose top-level
 *     `if/else`, `if (c) return A; return B` tail or `switch` returns one identical non-literal expression from every
 *     branch: a branch that looks like a decision but witnesses nothing. V9: also an exported `*TacticTable*` /
 *     `*BrokerTable*` / `*DispatchTable*` factory whose every returned entry is a static refusal record
 *     (`{ kind: 'declined' | 'unsupported' | 'unavailable' | 'noop' }`, no broker): a table that dispatches nothing.
 *
 * LEGACY_DEBT pins the hits on main when the rule landed by line-free fingerprint (shrink-only, in-module, never a
 * baseline JSON): an unpinned hit fails; a pin whose file still exists but whose hit is gone fails until the pin is
 * dropped in the same diff (a pin whose file was deleted is tolerated so concurrent deletions never bounce).
 */
import ts from 'typescript-v6'
import {
  deadWitnessFindings,
  finding,
  lineOf,
  nameText,
  serverSources,
  walk,
  type DeadWitnessFinding,
} from '../lib/dead-witness-field-check.mts'
import type {
  FixtureFiles,
  RepoInvariant,
  RepoInvariantContext,
} from '../check-repo-invariants.mts'

/** Shrink-only fingerprints of the hits on main when the rule landed (pay down by fixing, then delete the pin). */
const LEGACY_DEBT: readonly string[] = [
  'DEAD_WITNESS_FIELD src/server/boundary/browser/cross-site-cdp-witness.ts attachCrossSiteCdpWitness.oopifTargets',
  'DEAD_WITNESS_FIELD src/server/verify/coding-prove/prove-custody-gap-facts.ts privateReadCustodyGapOf.ownerResponseSteps',
  'DEAD_WITNESS_FIELD src/server/verify/coding-prove/prove-custody-gap-facts.ts privateReadCustodyGapOf.adoptedValues',
  'DEAD_WITNESS_FIELD src/server/verify/coding-prove/prove-tenancy-reject-facts.ts seedCustodyFactsOf.missingLeg',
  'DEAD_WITNESS_FIELD src/server/verify/coding-prove/prove-tenancy-reject-facts.ts seedCustodyFactsOf.remedy',
  'DEAD_WITNESS_FIELD src/server/verify/coding-prove/prove-tenancy-reject-facts.ts seedCustodyFactsOf.tier2JudgedEligible',
  // DJ-PROCESS-V9 landing: every settlement tactic still declines on main (pay down by binding a live broker).
  'HOLLOW_BRANCH_WRAPPER src/server/verify/coding-prove/opengoal-tactic-engine.ts settlementTacticTableOf.table',
  'OPTIONAL_CONTROL_FIELD src/server/app/compose/compose-run.ts RunComposeDeps.claimLiveAssignment',
  'OPTIONAL_CONTROL_FIELD src/server/app/compose/compose-run.ts RunComposeDeps.priorQuarantine',
  'OPTIONAL_CONTROL_FIELD src/server/core/ports/kernel-host-ports.ts KernelBrokerRequestPort.headers',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/fact-graph/types.ts RawFactExchangeInput.responseBinary',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/fact-graph/types.ts RawFactExchangeInput.wireAuthCustody',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/oracles/protocol-state-jwt.ts JwtOauthBypassInput.tokenCustody',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/support/tenancy-types.ts TenancyCanaryInput.bindingLedger',
  'OPTIONAL_CONTROL_FIELD src/server/engine/entity-factory.ts RunEntityFactoryDeps.mintCanary',
  'OPTIONAL_CONTROL_FIELD src/server/orchestration/assignments/exec-dispatch-runner.ts RunOrchestrationState.plannerTimerCancel',
  'OPTIONAL_CONTROL_FIELD src/server/orchestration/assignments/exec-dispatch-runner.ts RunOrchestrationState.stepIds',
  'OPTIONAL_CONTROL_FIELD src/server/orchestration/assignments/exec-dispatch-runner.ts RunOrchestrationState.runLifecycleUnsub',
  'OPTIONAL_CONTROL_FIELD src/server/orchestration/assignments/exec-dispatch-runner.ts RunOrchestrationState.detLeadConsumedIds',
  'OPTIONAL_CONTROL_FIELD src/server/orchestration/assignments/exec-dispatch-runner.ts RunOrchestrationState.stagingCreatedEntities',
  'OPTIONAL_CONTROL_FIELD src/server/verify/coding-prove/retest-prove-script.ts RetestProveScriptDeps.onCounter',
]

const CONTROL_HOST_NAME = /(?:State|Deps|Port)$/
const KERNEL_HOST_NAME = /(?:Arm|Input|Context)$/
const SEALED_FACT_TYPE = /^(?:EvidenceFactGraph|FactGraph|\w*Ledger|\w*View|\w*Custody\w*)$/
const SEALED_WRAPPERS = new Set(['Readonly'])
const isKernelSource = (rel: string): boolean => rel.startsWith('src/server/kernel/')
const MUTABLE_CONTAINERS = new Set(['Map', 'Set', 'WeakMap', 'WeakSet', 'Record'])

function controlShape(t: ts.TypeNode): string | null {
  if (ts.isParenthesizedTypeNode(t)) return controlShape(t.type)
  if (ts.isFunctionTypeNode(t)) return 'function'
  if (
    ts.isTypeReferenceNode(t) &&
    ts.isIdentifier(t.typeName) &&
    MUTABLE_CONTAINERS.has(t.typeName.text)
  )
    return t.typeName.text
  if (
    ts.isTypeLiteralNode(t) &&
    t.members.some(m => ts.isIndexSignatureDeclaration(m) && !m.modifiers?.length)
  )
    return 'mutable record'
  if (ts.isUnionTypeNode(t)) {
    for (const m of t.types) {
      const s = controlShape(m)
      if (s !== null) return s
    }
  }
  return null
}

/** The sealed graph/view/ledger/custody type name `t` carries (through `Readonly<>`, parens and unions), if any. */
function sealedShape(t: ts.TypeNode): string | null {
  if (ts.isParenthesizedTypeNode(t)) return sealedShape(t.type)
  if (ts.isTypeReferenceNode(t)) {
    const name = ts.isIdentifier(t.typeName) ? t.typeName.text : t.typeName.right.text
    if (SEALED_WRAPPERS.has(name) && t.typeArguments?.length === 1)
      return sealedShape(t.typeArguments[0]!)
    return SEALED_FACT_TYPE.test(name) ? `sealed ${name}` : null
  }
  if (ts.isUnionTypeNode(t)) {
    for (const m of t.types) {
      const s = sealedShape(m)
      if (s !== null) return s
    }
  }
  return null
}

function memberShape(m: ts.TypeElement, host: string, kernel: boolean): string | null {
  if (CONTROL_HOST_NAME.test(host)) {
    if (ts.isMethodSignature(m)) return 'function'
    const s = ts.isPropertySignature(m) && m.type ? controlShape(m.type) : null
    if (s !== null) return s
  }
  if (kernel && KERNEL_HOST_NAME.test(host) && ts.isPropertySignature(m) && m.type)
    return sealedShape(m.type)
  return null
}

function optionalControls(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const out: DeadWitnessFinding[] = []
  const kernel = isKernelSource(rel)
  const scan = (host: string, members: ts.NodeArray<ts.TypeElement>): void => {
    if (!CONTROL_HOST_NAME.test(host) && !(kernel && KERNEL_HOST_NAME.test(host))) return
    for (const m of members) {
      if (!m.questionToken) continue
      const member = `${host}.${nameText(m.name) ?? '?'}`
      const shape = memberShape(m, host, kernel)
      if (shape !== null)
        out.push(
          finding(
            'OPTIONAL_CONTROL_FIELD',
            rel,
            lineOf(sf, m),
            member,
            `${member}? is an optional ` + `${shape}: make it required or a tagged-union ADT`,
          ),
        )
    }
  }
  walk(sf, n => {
    if (ts.isInterfaceDeclaration(n)) scan(n.name.text, n.members)
    else if (ts.isTypeAliasDeclaration(n) && ts.isTypeLiteralNode(n.type))
      scan(n.name.text, n.type.members)
  })
  return out
}

const fileOfKey = (key: string): string => key.split(' ')[1]!

function deadWitnessViolations(
  findings: readonly DeadWitnessFinding[],
  exists: (rel: string) => boolean,
): string[] {
  const pinned = new Set(LEGACY_DEBT)
  const live = new Set(findings.map(f => f.key))
  const seen = new Set<string>()
  const out: string[] = []
  for (const f of findings) {
    if (pinned.has(f.key) || seen.has(f.key)) continue
    seen.add(f.key)
    out.push(`${f.kind}: ${f.file}:${f.line} ${f.detail}`)
  }
  for (const key of LEGACY_DEBT)
    if (!live.has(key) && exists(fileOfKey(key)))
      out.push(
        `stale pin: '${key}' no longer fires; drop it from LEGACY_DEBT (shrink-only) in the same diff`,
      )
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const server = serverSources(ctx)
  const findings = deadWitnessFindings(ctx, server)
  for (const rel of server)
    if (ctx.read(rel).includes('?')) findings.push(...optionalControls(rel, ctx.sourceFile(rel)))
  return deadWitnessViolations(findings, rel => ctx.exists(rel))
}

const CLEAN: FixtureFiles = {
  // Consumed witness: every returned property is read somewhere in src/.
  'src/server/verify/grant-witness.ts':
    'export function grantWitnessOf(seq: number) {\n  return { seq, owner: "a" as const }\n}\n',
  'src/server/verify/use-grant.ts':
    "import { grantWitnessOf } from './grant-witness.ts'\nconst { seq } = grantWitnessOf(1)\n" +
    'export const owner = grantWitnessOf(seq).owner\n',
  // Discriminated union handled only on its own members (exhaustive switch, no widening).
  'src/server/verify/verdict.ts':
    "type Verdict = 'confirmed' | 'rejected'\n" +
    "export function label(v: Verdict): string {\n  switch (v) {\n    case 'confirmed':\n      return 'c'\n" +
    "    case 'rejected':\n      return 'r'\n  }\n}\nexport const open = (s: string) => s === 'other'\n",
  // Required port members; optional plain data and readonly containers are fine.
  'src/server/core/ports/probe-port.ts':
    'export interface ProbePort {\n  send(req: string): Promise<string>\n  readonly seen: ReadonlySet<string>\n' +
    '  readonly label?: string\n}\nexport interface ProbeState {\n  readonly byId: Map<string, number>\n}\n',
  // Kernel arm with a required sealed graph; optional plain data on a kernel arm is fine.
  'src/server/kernel/oracles/anon-replay.ts':
    "import type { EvidenceFactGraph } from '../fact-graph/types.ts'\n" +
    'export interface AnonReplayArm {\n  readonly graph: EvidenceFactGraph\n  readonly note?: string\n}\n',
  // Branches that witness distinct facts; identical literal returns are not hollow wrappers.
  'src/server/verify/run-manifest.ts':
    'export function runManifestOf(live: boolean, a: string, b: string) {\n  if (live) {\n    return a\n  } else {\n' +
    '    return b\n  }\n}\nexport const isCustodyOpen = (k: string) => {\n  if (k) return true\n  return true\n}\n',
  // A tactic table with one live broker entry dispatches (refusal entries beside it are fine).
  'src/server/verify/probe-tactics.ts':
    "const none = { kind: 'declined', reason: 'no_host_broker' } as const\n" +
    'export function probeTacticTableOf(send: () => Promise<void>) {\n' +
    "  return { Anon: { kind: 'broker', discharge: send }, Peer: none }\n}\n",
  // Test files are out of scope.
  'src/server/core/ports/probe-port.test.ts':
    'export interface FakeDeps {\n  onTick?: () => void\n}\n',
}

export const invariant: RepoInvariant = {
  id: 'dead-witness-fields',
  description:
    'src/server: no unread *Witness*/*Custody* return property, no widened comparison against a literal outside ' +
    'its closed union, no optional function/Map/Set/mutable-record member on a *State/*Deps/*Port seam, no ' +
    'optional sealed graph/view/ledger/custody member on a src/server/kernel *Arm/*Input/*Context, no ' +
    '*Witness*/*Custody*/*Manifest* branch returning one identical expression from every arm, no ' +
    '*TacticTable*/*BrokerTable*/*DispatchTable* factory whose every entry is a static refusal record',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'src/server/verify/grant-witness.ts':
        'export function grantWitnessOf(seq: number) {\n  return { seq, owner: "a" as const, droppedLeg: true }\n}\n',
      'src/server/verify/verdict.ts':
        "type Verdict = 'confirmed' | 'rejected'\n" +
        "export const isSkip = (v: Verdict) => (v as string) === 'skipped'\n",
      'src/server/core/ports/probe-port.ts':
        'export interface ProbeDeps {\n  onCounter?: (n: number) => void\n  cache?: Map<string, number>\n}\n',
      'src/server/kernel/oracles/anon-replay.ts':
        "import type { EvidenceFactGraph } from '../fact-graph/types.ts'\n" +
        'export interface AnonReplayArm {\n  readonly graph?: EvidenceFactGraph\n  readonly note?: string\n}\n',
      'src/server/verify/run-manifest.ts':
        'export function runManifestOf(live: boolean, a: string, b: string) {\n  if (live) {\n    return a /* live */\n' +
        '  } else {\n    return a\n  }\n}\n',
      'src/server/verify/probe-tactics.ts':
        "const none = { kind: 'declined', reason: 'no_host_broker' } as const\n" +
        'export function probeTacticTableOf(live: boolean) {\n' +
        "  return { Anon: live ? { kind: 'unavailable' } : none, Peer: none }\n}\n",
    },
  },
}
