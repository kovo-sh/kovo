/**
 * DEAD-WITNESS-FIELDS (DJ-PROCESS-V4 stream 2, V7 stream 2): five parser-only bug classes over non-test `src/server/**` sources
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
 *   - BARE_BRANDED_ID: in one `src/server/kernel/**` file, a member typed with an optional-brand id alias
 *     (`string & { readonly [B]?: Space }`) in one interface and bare `string` in another. Such a brand accepts any
 *     plain string, so the bare spelling is never needed: it only lets an id of one space flow into another unseen.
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
  'OPTIONAL_CONTROL_FIELD src/server/app/compose/compose-run.ts RunComposeDeps.claimLiveAssignment',
  'OPTIONAL_CONTROL_FIELD src/server/app/compose/compose-run.ts RunComposeDeps.priorQuarantine',
  'OPTIONAL_CONTROL_FIELD src/server/core/ports/kernel-host-ports.ts KernelBrokerRequestPort.headers',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/fact-graph/types.ts RawFactExchangeInput.responseBinary',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/fact-graph/types.ts RawFactExchangeInput.wireAuthCustody',
  'OPTIONAL_CONTROL_FIELD src/server/kernel/support/tenancy-types.ts TenancyCanaryInput.bindingLedger',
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

/** `string & { [B]?: .. }`: a brand every plain string satisfies, so no producer ever needs the bare spelling. */
const isOptionalBrand = (t: ts.TypeNode): boolean =>
  ts.isIntersectionTypeNode(t) &&
  t.types.some(m => m.kind === ts.SyntaxKind.StringKeyword) &&
  t.types.some(
    m => ts.isTypeLiteralNode(m) && m.members.length > 0 && m.members.every(b => b.questionToken),
  )

/** The file's optional-brand id aliases: the brand itself and every alias naming one (`type A = FactId<'a'>`). */
function optionalBrandAliases(sf: ts.SourceFile): ReadonlySet<string> {
  const aliases = sf.statements.filter(ts.isTypeAliasDeclaration)
  const out = new Set(aliases.filter(a => isOptionalBrand(a.type)).map(a => a.name.text))
  for (let size = -1; size !== out.size;) {
    size = out.size
    for (const { name, type } of aliases)
      if (
        ts.isTypeReferenceNode(type) &&
        ts.isIdentifier(type.typeName) &&
        out.has(type.typeName.text)
      )
        out.add(name.text)
  }
  return out
}

function bareBrandedIds(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const brands = optionalBrandAliases(sf)
  if (brands.size === 0) return []
  const brandOf = new Map<string, string>()
  const bare: { readonly host: string; readonly name: string; readonly line: number }[] = []
  const scan = (host: string, members: ts.NodeArray<ts.TypeElement>): void => {
    for (const m of members) {
      const name = nameText(m.name)
      if (name === null || !ts.isPropertySignature(m) || !m.type) continue
      let brand: string | null = null
      let raw = false
      walk(m.type, t => {
        if (t.kind === ts.SyntaxKind.StringKeyword) raw = true
        else if (ts.isIdentifier(t) && brands.has(t.text)) brand ??= t.text
      })
      if (brand !== null) brandOf.set(name, brand)
      else if (raw) bare.push({ host, name, line: lineOf(sf, m) })
    }
  }
  walk(sf, n => {
    if (ts.isInterfaceDeclaration(n)) scan(n.name.text, n.members)
    else if (ts.isTypeAliasDeclaration(n) && ts.isTypeLiteralNode(n.type))
      scan(n.name.text, n.type.members)
  })
  return bare.flatMap(({ host, name, line }) => {
    const brand = brandOf.get(name)
    if (brand === undefined) return []
    const member = `${host}.${name}`
    const detail = `${member} is a bare string but the same id is ${brand} elsewhere in this file: use ${brand}`
    return [finding('BARE_BRANDED_ID', rel, line, member, detail)]
  })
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
  for (const rel of server) {
    if (!ctx.read(rel).includes('?')) continue
    findings.push(...optionalControls(rel, ctx.sourceFile(rel)))
    if (isKernelSource(rel)) findings.push(...bareBrandedIds(rel, ctx.sourceFile(rel)))
  }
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
  // Every spelling of one id carries its brand; a mandatory brand may still be minted from a bare string.
  'src/server/kernel/fact-graph/ids.ts':
    'declare const B: unique symbol\ntype Id<S extends string> = string & { readonly [B]?: S }\n' +
    "type HopId = Id<'hop'>\nexport interface Hop {\n  readonly hopId: HopId\n  readonly label: string\n}\n" +
    'export interface HopIndex {\n  readonly hopId: HopId | null\n}\n' +
    "type Minted = string & { readonly __brand: 'Minted' }\n" +
    'export interface Sealed {\n  readonly digest: Minted\n}\nexport interface Unsealed {\n  readonly digest: string\n}\n',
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
    '*TacticTable*/*BrokerTable*/*DispatchTable* factory whose every entry is a static refusal record, no ' +
    'kernel member spelled bare string beside its optional-brand id type',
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
      'src/server/kernel/fact-graph/ids.ts':
        'declare const B: unique symbol\ntype Id<S extends string> = string & { readonly [B]?: S }\n' +
        "type HopId = Id<'hop'>\nexport interface Hop {\n  readonly hopId: HopId\n}\n" +
        'export interface HopIndex {\n  readonly hopId: string | null\n}\n',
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
