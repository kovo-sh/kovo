/**
 * LEAD-PIPELINE-SINGLE-PATH: one run close reads its recorded evidence once, through `readRunEvidence`
 * (`src/server/orchestration/run-evidence.ts`), and the lead settlement and the post-loop review share that value.
 *
 * 1. `READS` pins every use of a run-wide read (or of a step that settles a lead witness) to its one owner: a second
 *    listing of `kernel_input_snapshots`, a second stream of `broker_exchanges`, a review that lists the stored leads
 *    again or another settlement of a witness is a violation, and so is a pin whose use is gone (fail closed).
 * 2. The retired second path never returns: neither the module `judged-lead-snapshots` nor any helper of `RETIRED`.
 *
 * A use is any value reference (a call, an alias, a destructured or string-keyed member, a renamed import), read off the
 * AST; its owner is the top-level declaration around it. Limit: a computed member name is not resolved.
 */
import { basename } from 'node:path/posix'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ORCHESTRATION = 'src/server/orchestration'
const LEADS = 'src/server/verify/leads'
const REVIEW = 'src/server/verify/policy-corroboration'
const EVIDENCE = `${ORCHESTRATION}/run-evidence.ts#readRunEvidence`
const SESSION_OPEN = `${ORCHESTRATION}/run-session-leads.ts#priorConfirmedOperationsOf`

/** The store itself: it defines the reads. */
const isStore = (rel: string): boolean =>
  rel === 'src/server/store.ts' || rel.startsWith('src/server/storage/')

interface PinnedRead {
  /** Only uses under this directory count. */
  readonly within: string
  /** `file#owner`, one entry per use. */
  readonly owners: readonly string[]
}
const inSrc = (...owners: string[]): PinnedRead => ({ within: 'src', owners })

const READS: Readonly<Record<string, PinnedRead>> = {
  // A resumed session reads its earlier confirmations when it opens.
  listKernelInputSnapshots: inSrc(EVIDENCE, SESSION_OPEN),
  listRunBrokerOriginRows: inSrc(`${LEADS}/run-wire-rows.ts#streamRunWireRows`),
  streamRunWireRows: inSrc(`${LEADS}/run-wire-rows.ts#streamRunWireSummaries`),
  streamRunWireSummaries: inSrc(EVIDENCE),
  hydrateWireFact: inSrc(EVIDENCE),
  authorityFlipReader: inSrc(EVIDENCE),
  readRunEvidence: inSrc(
    `${ORCHESTRATION}/run-session-close.ts#closeRunSession`,
    // The evidence so far, while the scan runs: nothing read there is recorded, and the close reads on from it.
    `${ORCHESTRATION}/streaming-tier2-coordinator.ts#createStreamingTier2Coordinator`,
  ),
  settleWitnessEffect: inSrc(
    // One round's own capsule while the scan runs, only to word its author's hint: it settles no lead.
    'src/server/verify/coding-prove/projector/authz-core-lane.ts#liveIntakeOf',
    // The same capsule as the review reads it, only when it is polluted: whether the suspected grants are the prober's own.
    'src/server/verify/coding-prove/projector/authz-core-lane.ts#chainWriteIntakeOf',
    `${REVIEW}/thin-wire-effect.ts#thinWireEffectOf`,
    `${REVIEW}/unified-intake.ts#chooseWitness`,
    // The same capsule with its pollution set aside, only for a lead excluded as polluted: what the exclusion records.
    `${REVIEW}/unified-intake.ts#chooseWitness`,
  ),
  statePollutionOf: inSrc(
    `${LEADS}/run-wire-dominance.ts#withRunDominance`,
    `${REVIEW}/thin-wire-effect.ts#settleWitnessEffect`,
  ),
  // Superseded rows: never what the review argues (`ReviewedRun.leadSet`).
  listVerificationLeadsForRun: {
    within: ORCHESTRATION,
    owners: [
      SESSION_OPEN,
      // The leads as they were before the save, for the run timeline's added / withdrawn rows alone.
      `${ORCHESTRATION}/run-session-leads.ts#settleRunSessionLeads`,
    ],
  },
}

const RETIRED_MODULE = 'judged-lead-snapshots'
/** The helpers of the retired second path, by exact identifier. */
const RETIRED: ReadonlySet<string> = new Set([
  'leadSnapshotSource',
  'sealedWireVetoesOf',
  'withAuthorityFlip',
  'ALTERNATE_WITNESSES_EVIDENCE_KEY',
  'alternateWitnessIdsOf',
  'isReplayedAttempt',
  'retractVerificationLead',
])

const ROOTS = ['src', 'scripts', 'worker'] as const
const SOURCE_FILE = /\.(?:m?ts|tsx|m?js)$/
const NAMES: readonly string[] = [...Object.keys(READS), ...RETIRED]

/** The name of the top-level declaration `node` sits in. */
function ownerOf(node: ts.Node): string {
  let top = node
  let declared: ts.VariableDeclaration | undefined
  while (!ts.isSourceFile(top.parent)) {
    if (ts.isVariableDeclaration(top)) declared = top
    top = top.parent
  }
  if (ts.isVariableStatement(top) && declared && ts.isIdentifier(declared.name))
    return declared.name.text
  const named = ts.isFunctionDeclaration(top) || ts.isClassDeclaration(top) ? top.name : undefined
  return named?.text ?? '<module>'
}

/** The name `node` uses as a value, or `null` (a declaration, a type, a plain import or an object key of its own). */
function usedName(node: ts.Node): string | null {
  const { parent } = node
  if (ts.isStringLiteralLike(node))
    return ts.isElementAccessExpression(parent) ||
      (ts.isBindingElement(parent) && parent.propertyName === node)
      ? node.text
      : null
  if (!ts.isIdentifier(node)) return null
  if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent))
    return parent.propertyName === node ? node.text : null
  if (ts.isBindingElement(parent))
    return parent.propertyName === node || parent.propertyName === undefined ? node.text : null
  const isOwnName =
    (ts.isFunctionLike(parent) ||
      ts.isVariableDeclaration(parent) ||
      ts.isParameter(parent) ||
      ts.isPropertyAssignment(parent) ||
      ts.isPropertyDeclaration(parent) ||
      ts.isPropertySignature(parent)) &&
    parent.name === node
  return isOwnName || ts.isTypeQueryNode(parent) ? null : node.text
}

interface Use {
  readonly name: string
  readonly line: number
  readonly owner: string
}

function scan(sf: ts.SourceFile): { uses: Use[]; retired: Omit<Use, 'owner'>[] } {
  const uses: Use[] = []
  const retired: Omit<Use, 'owner'>[] = []
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && RETIRED.has(node.text))
      retired.push({ name: node.text, line: lineOf(node) })
    const name = usedName(node)
    if (name !== null && Object.hasOwn(READS, name))
      uses.push({ name, line: lineOf(node), owner: ownerOf(node) })
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { uses, retired }
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const unseen = new Map(Object.entries(READS).map(([name, { owners }]) => [name, [...owners]]))
  for (const root of ROOTS) {
    if (!ctx.exists(root)) continue
    for (const rel of ctx.files(root)) {
      if (!SOURCE_FILE.test(rel)) continue
      if (basename(rel).startsWith(`${RETIRED_MODULE}.`))
        out.push(`${rel}: the retired second lead hydration; read it off \`readRunEvidence\``)
      const text = ctx.read(rel)
      if (!NAMES.some(name => text.includes(name))) continue
      const { uses, retired } = scan(ctx.sourceFile(rel))
      for (const { name, line } of retired)
        out.push(`${rel}:${line} \`${name}\` is retired: the lead pipeline has one path`)
      if (isStore(rel)) continue
      for (const { name, line, owner } of uses) {
        if (!rel.startsWith(`${READS[name]!.within}/`)) continue
        const pins = unseen.get(name)!
        const at = pins.indexOf(`${rel}#${owner}`)
        if (at >= 0) pins.splice(at, 1)
        else
          out.push(
            `${rel}:${line} \`${name}\` in \`${owner}\` is a second path: a run close reads its evidence once ` +
              '(`readRunEvidence`); take the value it already holds',
          )
      }
    }
  }
  for (const [name, pins] of unseen)
    for (const pin of pins)
      out.push(`stale pin: ${pin} no longer uses \`${name}\`; update READS in the same change`)
  return out
}

/** One stand-in per pinned file, each owner using its reads exactly as pinned. */
function pinnedTree(): Record<string, string> {
  const usesOf = new Map<string, Map<string, string[]>>()
  for (const [name, { owners }] of Object.entries(READS))
    for (const pin of owners) {
      const [file, owner] = pin.split('#') as [string, string]
      const owned = usesOf.get(file) ?? new Map<string, string[]>()
      usesOf.set(file, owned.set(owner, [...(owned.get(owner) ?? []), `  ${name}(x)\n`]))
    }
  return Object.fromEntries(
    [...usesOf].map(([file, owned]) => [
      file,
      [...owned].map(([fn, body]) => `export function ${fn}(x) {\n${body.join('')}}\n`).join(''),
    ]),
  )
}

const CLEAN: Readonly<Record<string, string>> = {
  ...pinnedTree(),
  'src/server/store.ts':
    'export class Store {\n  listKernelInputSnapshots() { return this.repo.listRunBrokerOriginRows() }\n}\n',
  // A port type, a plain import and an adapter key read nothing.
  'src/server/port.ts':
    "import { readRunEvidence } from './orchestration/run-evidence.ts'\n" +
    "export type Port = Pick<Store, 'listKernelInputSnapshots'> & { listRunBrokerOriginRows(): void }\n" +
    'export type Evidence = ReturnType<typeof readRunEvidence>\n' +
    'export const adapter = rows => ({ listKernelInputSnapshots: () => rows })\n',
}

export const invariant: RepoInvariant = {
  id: 'lead-pipeline-single-path',
  description:
    'a run close reads kernel_input_snapshots and broker_exchanges once, through readRunEvidence, and no retired path returns',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${ORCHESTRATION}/${RETIRED_MODULE}.ts`]:
        'export const leadSnapshotSource = storage => storage.listKernelInputSnapshots()\n',
    },
  },
}
