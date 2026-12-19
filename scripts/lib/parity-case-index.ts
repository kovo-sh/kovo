import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, posix, relative, resolve } from 'node:path'
import { loadRepoMoveLedger, resolveSplitTargets } from './path-aliases.ts'
import { listFastTests, toPosixRel } from './test-impact.ts'
import { extractResolvedImports, loadResolverConfig, toPosix } from './ts-imports.ts'

const CORPUS_DIR = 'tests/parity/corpus'
const SIGNATURE_DIR = 'tests/parity/pin-signatures'
const MODULE_FILE = /\.[cm]?[jt]sx?$/

interface ParityCase {
  readonly id: string
  readonly file: string
  readonly oracleIds: readonly string[]
  readonly coveredFiles: readonly string[]
  readonly side: 'tp' | 'fp' | 'retest'
}

interface FilenameDrift {
  readonly file: string
  readonly filenameId: string
  readonly caseId: string
}

interface ParityCaseIndex {
  readonly byId: ReadonlyMap<string, ParityCase>
  readonly byOracle: ReadonlyMap<string, readonly ParityCase[]>
  readonly filenameDrift: readonly FilenameDrift[]
}

export type OracleGateTarget =
  | { readonly mode: 'oracle'; readonly oracleId: string }
  | { readonly mode: 'changed'; readonly changedFiles: readonly string[] }

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined
}

function embeddedId(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

function repoPath(root: string, file: string): string {
  const rel = toPosix(relative(root, resolve(root, toPosixRel(file))))
  if (!rel || rel === '..' || rel.startsWith('../')) {
    throw new Error(`Expected a file inside the worktree: ${file}`)
  }
  return rel
}

function readParityJson(root: string, file: string): unknown {
  const text = readFileSync(join(root, file), 'utf8')
  try {
    return JSON.parse(text)
  } catch (error) {
    throw new Error(`${file}: invalid JSON`, { cause: error })
  }
}

function readCase(root: string, file: string): ParityCase {
  const data = object(readParityJson(root, file))
  if (!data || !embeddedId(data.id)) throw new Error(`${file}: missing embedded case id`)
  const { id, side } = data
  if (side !== 'tp' && side !== 'fp' && side !== 'retest') {
    throw new Error(`${file}: expected side tp, fp, or retest`)
  }

  // The corpus carries identifiers at the case, canonical label, and replay dispatch seams.
  const composite = object(data.composite)
  const oracleIds = [
    ...new Set(
      [
        data.oracleId,
        data.vulnClass,
        object(data.canonicalLabel)?.vulnClass,
        object(data.proofReceipt)?.vulnClass,
        composite?.terminalVulnClass,
        composite?.oracleFamily === 'none' ? undefined : composite?.oracleFamily,
        object(composite?.v8OracleInput)?.family,
        object(data.compositeRejected)?.terminalVulnClass,
      ].filter(embeddedId),
    ),
  ].sort()
  if (oracleIds.length === 0) throw new Error(`${file}: missing embedded oracle or vulnClass id`)

  const covered = object(data.covers)?.files
  if (covered !== undefined && (!Array.isArray(covered) || !covered.every(embeddedId))) {
    throw new Error(`${file}: covers.files must contain worktree paths`)
  }
  const coveredFiles = [...new Set((covered ?? []).map(path => repoPath(root, path)))].sort()
  return { id, file, oracleIds, coveredFiles, side }
}

export function loadParityCaseIndex(root: string): ParityCaseIndex {
  const byId = new Map<string, ParityCase>()
  const byOracle = new Map<string, ParityCase[]>()
  const filenameDrift: FilenameDrift[] = []
  const files = readdirSync(join(root, CORPUS_DIR))
    .filter(file => file.endsWith('.json'))
    .sort()
  for (const name of files) {
    const entry = readCase(root, `${CORPUS_DIR}/${name}`)
    const previous = byId.get(entry.id)
    if (previous) throw new Error(`Duplicate case id ${entry.id}: ${previous.file}, ${entry.file}`)
    byId.set(entry.id, entry)
    for (const oracleId of entry.oracleIds) {
      const cases = byOracle.get(oracleId)
      if (cases) cases.push(entry)
      else byOracle.set(oracleId, [entry])
    }
    const filenameId = posix.basename(name, '.json')
    if (filenameId !== entry.id)
      filenameDrift.push({ file: entry.file, filenameId, caseId: entry.id })
  }
  return { byId, byOracle, filenameDrift }
}

/** Build file-level reverse edges with the same AST import parser and resolver as the layer gate. */
function reverseImports(root: string, roots: readonly string[]): Map<string, Set<string>> {
  const config = loadResolverConfig(root)
  const reverse = new Map<string, Set<string>>()
  const pending = new Set(roots)
  for (const file of pending) {
    for (const { resolved } of extractResolvedImports(file, config)) {
      if (!resolved || resolved.startsWith('../')) continue
      const importers = reverse.get(resolved)
      if (importers) importers.add(file)
      else reverse.set(resolved, new Set([file]))
      if (MODULE_FILE.test(resolved)) pending.add(resolved)
    }
  }
  return reverse
}

function importerClosure(
  seeds: readonly string[],
  reverse: ReadonlyMap<string, ReadonlySet<string>>,
): Set<string> {
  const reached = new Set(seeds)
  for (const file of reached) {
    for (const importer of reverse.get(file) ?? []) reached.add(importer)
  }
  return reached
}

export function selectOracleGate(root: string, index: ParityCaseIndex, target: OracleGateTarget) {
  const declared = target.mode === 'oracle' ? index.byOracle.get(target.oracleId) : undefined
  if (target.mode === 'oracle' && !declared?.length) {
    throw new Error(`No corpus cases declare oracle ${JSON.stringify(target.oracleId)}`)
  }
  const changed =
    target.mode === 'changed'
      ? [...new Set(target.changedFiles.map(file => repoPath(root, file)))].sort()
      : []
  const changedPins = new Set<string>()
  for (const file of changed) {
    if (posix.dirname(file) !== SIGNATURE_DIR || !file.endsWith('.json')) continue
    const pin = object(readParityJson(root, file))
    if (!embeddedId(pin?.id) || !index.byId.has(pin.id)) {
      throw new Error(`${file}: the embedded pin ID must identify a corpus case`)
    }
    changedPins.add(pin.id)
  }
  const ledger = loadRepoMoveLedger(root)
  const pathsWithMoves = (file: string) => [file, ...resolveSplitTargets(file, ledger)]
  const covered = [...(declared ?? index.byId.values())].map(entry => ({
    entry,
    files: [...new Set(entry.coveredFiles.flatMap(pathsWithMoves))],
  }))
  const coveredFiles = [...new Set(covered.flatMap(({ files }) => files))]
  const { universe } = listFastTests(root, changed)
  const roots = [
    ...universe,
    ...coveredFiles.filter(file => MODULE_FILE.test(file) && existsSync(join(root, file))),
  ]
  const reached = importerClosure(
    declared
      ? [...coveredFiles, ...declared.map(entry => entry.file)]
      : changed.flatMap(pathsWithMoves),
    reverseImports(root, roots),
  )
  const cases =
    declared ??
    covered
      .filter(
        ({ entry, files }) =>
          changedPins.has(entry.id) ||
          reached.has(entry.file) ||
          files.some(file => reached.has(file)),
      )
      .map(({ entry }) => entry)
  return {
    changedFiles: changed,
    cases: [...cases].sort((a, b) => a.id.localeCompare(b.id)),
    testFiles: universe.filter(file => reached.has(file)),
  }
}
