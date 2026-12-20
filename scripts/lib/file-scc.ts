import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'
import { matchesAnyGlob, matchesGlob } from './layer-map.ts'
import type { LayerMap, SublayerDef } from './layer-map.ts'
import { liveShimSplits, resolveHistoricalSources, validateLedgerEntries } from './path-aliases.ts'
import type { PathMoveLedger } from './path-aliases.ts'
import { enforceBaseRatchet } from './ratchet-base-compare.ts'
import type { ResolvedImportEdge } from './ts-imports.ts'

type FileEdge = readonly [from: string, to: string]

/** Tarjan SCCs over resolved file edges, including singleton self-loops. */
export function fileSccs(edges: Iterable<FileEdge>): string[][] {
  const adjacent = new Map<string, Set<string>>()
  for (const [from, to] of edges) {
    if (!adjacent.has(from)) adjacent.set(from, new Set())
    if (!adjacent.has(to)) adjacent.set(to, new Set())
    adjacent.get(from)!.add(to)
  }

  let nextIndex = 0
  const index = new Map<string, number>()
  const low = new Map<string, number>()
  const componentStack: string[] = []
  const onStack = new Set<string>()
  const result: string[][] = []
  // Keep DFS frames on the heap so a long import chain cannot exhaust the call stack.
  const enter = (file: string) => {
    index.set(file, nextIndex)
    low.set(file, nextIndex++)
    componentStack.push(file)
    onStack.add(file)
    return { file, neighbors: adjacent.get(file)!.values() }
  }
  for (const root of adjacent.keys()) {
    if (index.has(root)) continue
    const stack = [enter(root)]
    while (stack.length) {
      const { file, neighbors } = stack[stack.length - 1]!
      const next = neighbors.next()
      if (!next.done) {
        const neighbor = next.value
        if (!index.has(neighbor)) stack.push(enter(neighbor))
        else if (onStack.has(neighbor))
          low.set(file, Math.min(low.get(file)!, index.get(neighbor)!))
        continue
      }

      stack.pop()
      const parent = stack[stack.length - 1]?.file
      if (parent !== undefined) low.set(parent, Math.min(low.get(parent)!, low.get(file)!))
      if (low.get(file) !== index.get(file)) continue
      const members: string[] = []
      let member: string
      do {
        member = componentStack.pop()!
        onStack.delete(member)
        members.push(member)
      } while (member !== file)
      if (members.length > 1 || adjacent.get(file)!.has(file)) result.push(members.sort())
    }
  }
  return result.sort(compareSccs)
}

function compareSccs(a: readonly string[], b: readonly string[]): number {
  // Components are disjoint, so their first sorted members are unique.
  return a[0]! < b[0]! ? -1 : a[0]! > b[0]! ? 1 : 0
}

/** `from -> split targets` of every live-shim split whose ledger entries validate on disk (pure re-export shim). */
type LiveShimSlots = ReadonlyMap<string, readonly string[]>

/** Validated `liveShimUntil` splits under `root`; a split whose entries fail validation earns no SCC pooling. */
function validatedLiveShimSlots(root: string, ledger: PathMoveLedger): LiveShimSlots {
  const slots = new Map<string, readonly string[]>()
  for (const [from, targets] of liveShimSplits(ledger)) {
    const own = { version: 1 as const, moves: ledger.moves.filter(m => m.from === from) }
    if (validateLedgerEntries(root, own).ok) slots.set(from, targets)
  }
  return slots
}

/**
 * One old member set can cover at most one current SCC, which must be a subset. A member resolves through its
 * `scripts/path-moves.json` historical sources, so a ledger-recorded move keeps its old SCC membership.
 * Conserved mass: a validated live-shim split of a baseline member pools its targets into that member's slot, and the
 * slot may then cover several current SCCs (the monolith's cycle mass split across smaller files). Every pooled SCC
 * must still lie inside the slot, so a cycle through any file outside it stays an added SCC (fail closed).
 */
function addedSccs(
  base: FileGateBaseline,
  current: FileGateBaseline,
  ledger: PathMoveLedger,
  liveShims: LiveShimSlots,
) {
  const owner = new Map(base.fileSccs.flatMap(scc => scc.map(file => [file, scc] as const)))
  const pooled = new Set<readonly string[]>()
  for (const [from, targets] of liveShims) {
    const slot = owner.get(from)
    if (!slot) continue
    pooled.add(slot)
    for (const target of targets) if (!owner.has(target)) owner.set(target, slot)
  }
  const ownerOf = (file: string) =>
    owner.get(file) ??
    resolveHistoricalSources(file, ledger)
      .map(source => owner.get(source))
      .find(scc => scc !== undefined)
  const covered = new Set<readonly string[]>()
  return current.fileSccs.filter(scc => {
    const old = ownerOf(scc[0]!)
    if (!old || !scc.every(file => ownerOf(file) === old)) return true
    if (covered.has(old) && !pooled.has(old)) return true
    covered.add(old)
    return false
  })
}

const EXCEPTION_KINDS = ['upward-sublayer-import', 'peer-oracle-import', 'declare-module'] as const
type ExceptionKind = (typeof EXCEPTION_KINDS)[number]
type Exceptions = Record<ExceptionKind, Record<string, string[]>>
export type FileGateViolationKind =
  | ExceptionKind
  | 'file-cycle'
  | 'sublayer-assignment'
  | 'file-baseline'
export interface FileGateViolation {
  readonly kind: FileGateViolationKind
  readonly file?: string
  readonly line?: number
  readonly detail: string
}

interface Finding {
  readonly kind: ExceptionKind
  readonly file: string
  readonly line: number
  readonly target: string
  readonly detail: string
}

interface FileGateBaseline {
  readonly version: 1
  readonly fileSccs: string[][]
  readonly exceptions: Exceptions
}

export const FILE_CYCLE_BASELINE = 'scripts/kernel-cycle-baseline.json'

function emptyBaseline(fileSccs: string[][] = []): FileGateBaseline {
  return {
    version: 1,
    fileSccs,
    exceptions: { 'upward-sublayer-import': {}, 'peer-oracle-import': {}, 'declare-module': {} },
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isSourcePath(path: unknown): path is string {
  return (
    typeof path === 'string' &&
    /^(src|worker)\/(?:[^/\\]+\/)*[^/\\]+\.[cm]?tsx?$/.test(path) &&
    !path.split('/').some(part => part === '.' || part === '..')
  )
}

/** Shape-only parse: also reads a base ref's baseline that predates the F3 ban (`parseBaseline` is the strict one). */
function parseBaselineShape(text: string, label: string): FileGateBaseline {
  const raw: unknown = JSON.parse(text)
  const invalid = (detail: string) => new Error(`${label}: invalid file cycle baseline (${detail})`)
  if (
    !isRecord(raw) ||
    raw.version !== 1 ||
    !Array.isArray(raw.fileSccs) ||
    !isRecord(raw.exceptions)
  )
    throw invalid('expected version 1, fileSccs and exceptions')
  const seen = new Set<string>()
  const baseline = emptyBaseline()
  for (const scc of raw.fileSccs) {
    if (!Array.isArray(scc) || scc.length === 0 || !scc.every(isSourcePath))
      throw invalid('every SCC must be a non-empty set of source paths')
    for (const file of scc) {
      if (seen.has(file)) throw invalid(`duplicate SCC member '${file}'`)
      seen.add(file)
    }
    baseline.fileSccs.push([...scc].sort())
  }
  baseline.fileSccs.sort(compareSccs)
  if (Object.keys(raw.exceptions).length !== EXCEPTION_KINDS.length)
    throw invalid('unknown or missing exception rule')
  for (const kind of EXCEPTION_KINDS) {
    const byFile = raw.exceptions[kind]
    if (!isRecord(byFile)) throw invalid(`missing exception table '${kind}'`)
    for (const [file, targets] of Object.entries(byFile)) {
      if (
        !isSourcePath(file) ||
        !Array.isArray(targets) ||
        targets.length === 0 ||
        !targets.every(
          target =>
            typeof target === 'string' &&
            (kind === 'declare-module' ||
              (/^(typeOnly|value):/.test(target) &&
                isSourcePath(target.slice(target.indexOf(':') + 1)))),
        )
      ) {
        throw invalid(`bad ${kind} targets for '${file}'`)
      }
      if (kind !== 'declare-module' && new Set(targets).size !== targets.length)
        throw invalid(`duplicate ${kind} targets for '${file}'`)
      baseline.exceptions[kind][file] = [...targets].sort()
    }
  }
  return baseline
}

const PROOF_KERNEL_PREFIX = 'src/server/proof-kernel/'

/**
 * DJ-BL4 S3 F3: the committed baseline never names a `src/server/proof-kernel/**` file (an SCC member, an exception
 * file or an exception target): a proof-kernel cycle is non-baselinable forever (`PROOF_KERNEL_CYCLE_FORBIDDEN`), so
 * the only fix is to break the cycle. The base-ref ratchet reads its side with `parseBaselineShape`: a base that
 * predates F3 still parses, and the shrink-only compare plus this ban keep the branch side clean.
 */
function parseBaseline(text: string, label: string): FileGateBaseline {
  const baseline = parseBaselineShape(text, label)
  const named = [
    ...baseline.fileSccs.flat(),
    ...EXCEPTION_KINDS.flatMap(kind =>
      Object.entries(baseline.exceptions[kind]).flatMap(([file, targets]) => [
        file,
        ...targets.map(target => target.slice(target.indexOf(':') + 1)),
      ]),
    ),
  ]
  const forbidden = [...new Set(named.filter(path => path.startsWith(PROOF_KERNEL_PREFIX)))].sort()
  if (forbidden.length > 0)
    throw new Error(
      `${label}: PROOF_KERNEL_CYCLE_FORBIDDEN: proof-kernel files are never baselinable ` +
        `(${forbidden.join(', ')}); break the cycle instead`,
    )
  return baseline
}

function exceptionKeys(baseline: FileGateBaseline): string[] {
  return EXCEPTION_KINDS.flatMap(kind =>
    Object.entries(baseline.exceptions[kind]).flatMap(([file, targets]) =>
      targets.map(target => exceptionKey(kind, file, target)),
    ),
  )
}

const exceptionKey = (kind: ExceptionKind, file: string, target: string): string =>
  JSON.stringify([kind, file, target])

/** Multiset difference, so a second declaration for the same module still fails. */
function uncovered<T>(
  allowed: readonly string[],
  entries: readonly T[],
  key: (entry: T) => string,
): T[] {
  const remaining = new Map<string, number>()
  for (const item of allowed) remaining.set(item, (remaining.get(item) ?? 0) + 1)
  return entries.filter(entry => {
    const id = key(entry)
    const available = remaining.get(id) ?? 0
    if (available === 0) return true
    remaining.set(id, available - 1)
    return false
  })
}

const describeScc = (scc: readonly string[]) => `cyclic file SCC {${scc.join(', ')}}`

function compareBaselines(
  base: FileGateBaseline,
  current: FileGateBaseline,
  ledger: PathMoveLedger,
  liveShims: LiveShimSlots,
): string[] {
  return [
    ...addedSccs(base, current, ledger, liveShims).map(describeScc),
    ...uncovered(exceptionKeys(base), exceptionKeys(current), key => key),
  ]
}

function ambientModules(file: string, text: string): Finding[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest)
  const findings: Finding[] = []
  const visit = (node: ts.Node) => {
    if (
      ts.isModuleDeclaration(node) &&
      (ts.isStringLiteral(node.name) ||
        ((node.flags & ts.NodeFlags.Namespace) === 0 &&
          node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword)))
    ) {
      const target = node.name.text
      const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1
      findings.push({
        kind: 'declare-module',
        file,
        line,
        target,
        detail: `ambient module '${target}' is forbidden`,
      })
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return findings
}

interface FileGateInput {
  readonly root: string
  readonly map: LayerMap
  readonly files: readonly string[]
  readonly layerOf: (file: string) => string | null
  readonly textOf: (file: string) => string
  readonly importsOf: (file: string) => readonly ResolvedImportEdge[]
  readonly writeBaseline: boolean
  readonly requireHeadBootstrap: boolean
  /** Move ledger: SCC members resolve through recorded historical paths in the baseline ratchet. */
  readonly ledger: PathMoveLedger
}

function inspectFiles(input: FileGateInput, violations: FileGateViolation[]) {
  const groups = new Map<string, string[]>()
  const layers = Object.entries(input.map.layers)
  const rankedGlobs = layers.flatMap(([layer, def]) =>
    def.sublayers ? def.globs.map(glob => ({ layer, glob })) : [],
  )
  const ambientGlobs = layers.flatMap(([, def]) => def.forbidDeclareModule ?? [])
  const findings: Finding[] = []
  for (const file of input.files) {
    if (matchesAnyGlob(file, ambientGlobs))
      findings.push(...ambientModules(file, input.textOf(file)))
    const layer = input.layerOf(file)
    const ranked = rankedGlobs.find(({ glob }) => matchesGlob(file, glob))
    if (ranked && layer !== ranked.layer)
      violations.push({
        kind: 'sublayer-assignment',
        file,
        detail: `matches ${ranked.layer} layer glob '${ranked.glob}' but resolves to ${layer ?? 'no layer'}`,
      })
    if (!layer) continue
    if (!input.map.layers[layer]!.fileAcyclic) continue
    if (!groups.has(layer)) groups.set(layer, [])
    groups.get(layer)!.push(file)
  }

  const components: string[][] = []
  for (const [layer, files] of groups) {
    const { sublayers, fileAcyclicGlobs } = input.map.layers[layer]!
    const scope =
      fileAcyclicGlobs && new Set(files.filter(file => matchesAnyGlob(file, fileAcyclicGlobs)))
    const assignments = new Map<string, { name: string; rule: SublayerDef }>()
    if (sublayers) {
      const globs = Object.entries(sublayers).flatMap(([name, rule]) =>
        rule.globs.map(glob => ({ name, rule, glob })),
      )
      for (const file of files) {
        const matches = globs.filter(({ glob }) => matchesGlob(file, glob))
        if (matches.length !== 1) {
          const hits = matches.map(({ name, glob }) => `${name} (${glob})`).join(', ')
          violations.push({
            kind: 'sublayer-assignment',
            file,
            detail: `expected exactly one ${layer} sublayer glob, matched ${matches.length}${hits ? `: ${hits}` : ''}`,
          })
        } else assignments.set(file, matches[0]!)
      }
    }

    const members = new Set(files)
    const edges: FileEdge[] = []
    const seenImports = new Set<string>()
    for (const file of files)
      for (const edge of input.importsOf(file)) {
        const to = edge.resolved
        if (to === null || !members.has(to)) continue
        edges.push([file, to])
        const fromRank = assignments.get(file)
        const toRank = assignments.get(to)
        if (!fromRank || !toRank || file === to) continue
        let kind: ExceptionKind
        let detail: string
        if (fromRank.rule.rank < toRank.rule.rank) {
          kind = 'upward-sublayer-import'
          detail = `${layer}.${fromRank.name} -> ${layer}.${toRank.name} imports upward (${edge.kind}) from '${to}'`
        } else if (fromRank.name === toRank.name && fromRank.rule.forbidPeerOracleImports) {
          kind = 'peer-oracle-import'
          detail = `${layer}.${fromRank.name} forbids direct peer imports (${edge.kind}) from '${to}'`
        } else continue
        const target = `${edge.kind}:${to}`
        const key = exceptionKey(kind, file, target)
        if (seenImports.has(key)) continue
        seenImports.add(key)
        findings.push({ kind, file, line: edge.line, target, detail })
      }
    components.push(...fileSccs(edges).filter(scc => !scope || scc.some(file => scope.has(file))))
  }
  return { components: components.sort(compareSccs), findings }
}

function requireCleanHead(input: FileGateInput): void {
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', input.root, ...args], { encoding: 'utf8' })
  const paths = ['src', 'worker', 'tsconfig.json']
  const changed = git('diff', '--name-only', '-z', 'HEAD', '--', ...paths)
    .split('\0')
    .filter(Boolean)
  const untracked = new Set(git('ls-files', '--others', '-z', '--', ...paths).split('\0'))
  if (
    changed.length ||
    untracked.has('tsconfig.json') ||
    input.files.some(file => untracked.has(file))
  )
    throw new Error(
      `${FILE_CYCLE_BASELINE}: initial --write-baseline requires source and tsconfig to match HEAD`,
    )
}

export function checkFileGate(input: FileGateInput) {
  const violations: FileGateViolation[] = []
  const active = Object.values(input.map.layers).some(
    layer => layer.fileAcyclic || layer.forbidDeclareModule,
  )
  if (!active) return null
  const path = join(input.root, FILE_CYCLE_BASELINE)
  const baseline = existsSync(path) ? parseBaseline(readFileSync(path, 'utf8'), path) : null
  const { components, findings } = inspectFiles(input, violations)
  const liveShims = validatedLiveShimSlots(input.root, input.ledger)
  const current = emptyBaseline(components)
  for (const { kind, file, target } of findings)
    (current.exceptions[kind][file] ??= []).push(target)
  for (const kind of EXCEPTION_KINDS) {
    const byFile = current.exceptions[kind]
    current.exceptions[kind] = Object.fromEntries(
      Object.keys(byFile)
        .sort()
        .map(file => [file, byFile[file]!.sort()]),
    )
  }

  for (const baseRef of new Set(['HEAD', process.env.KOVO_GATE_BASE_REF?.trim() || 'HEAD'])) {
    const result = enforceBaseRatchet({
      root: input.root,
      baselineRel: FILE_CYCLE_BASELINE,
      candidate: baseline,
      parse: parseBaselineShape,
      compare: (base, candidate) => compareBaselines(base, candidate, input.ledger, liveShims),
      baseRef,
    })
    for (const detail of result.messages) violations.push({ kind: 'file-baseline', detail })
  }
  if (baseline || !input.writeBaseline) {
    const allowed = baseline ?? emptyBaseline()
    for (const scc of addedSccs(allowed, current, input.ledger, liveShims))
      violations.push({
        kind: 'file-cycle',
        file: scc[0],
        detail: `${describeScc(scc)} exceeds the shrink-only baseline`,
      })
    const added = uncovered(exceptionKeys(allowed), findings, ({ kind, file, target }) =>
      exceptionKey(kind, file, target),
    )
    for (const { kind, file, line, detail } of added) violations.push({ kind, file, line, detail })
    if (!baseline)
      violations.push({ kind: 'file-baseline', detail: `missing ${FILE_CYCLE_BASELINE}` })
  } else if (input.requireHeadBootstrap && violations.length === 0) requireCleanHead(input)

  const staleEntries = baseline
    ? uncovered(
        current.fileSccs.map(scc => JSON.stringify(scc)),
        baseline.fileSccs,
        scc => JSON.stringify(scc),
      ).length + uncovered(exceptionKeys(current), exceptionKeys(baseline), key => key).length
    : 0
  const update =
    input.writeBaseline && violations.length === 0 && (!baseline || staleEntries > 0)
      ? { path, text: JSON.stringify(current, null, 2) + '\n' }
      : undefined
  return { violations, components, staleEntries, update }
}
