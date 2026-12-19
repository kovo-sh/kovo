/**
 * Pre-enqueue parity pin-signature guard (GATE-AUDIT-4 a): a branch that adds or changes a rejecting FP parity
 * corpus case (`tests/parity/corpus/<file>.json`) or a pin signature (`tests/parity/pin-signatures/<id>.json`) must
 * leave every such case pinned in the merged tree, else `tests/kernel-parity-pin.test.ts` ("FP corpus cases not
 * pinned") and `tests/kernel-parity-pin-per-file-directory.test.ts` bounce a whole merge-train batch.
 *
 * `checkMergedTree` (pre-enqueue-tree-check.mts) runs this first, so every pre-enqueue path (job-done, the R3-05
 * pin-only re-run, remote tree mode) refuses the branch with the typed `parity-pin` reason naming each unpinned
 * case id and its `node scripts/add-parity-pin.mts --case <file>` fix. A case is pinnable exactly when
 * `validateCorpusCase` (the add-parity-pin CLI's own validation) accepts it; the guard keys on its `side: "fp"`,
 * never the file name. A case that CLI cannot pin (retest, modernSaas-only, malformed) is left to the parity suites.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ParityPinError, validateCorpusCase } from '../add-parity-pin.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'

const CORPUS_DIR = 'tests/parity/corpus'
const PIN_DIR = 'tests/parity/pin-signatures'
/** Flat `.json` entries of the two parity registries (nested paths are not corpus cases or pins). */
const CORPUS_FILE_RE = /^tests\/parity\/corpus\/([^/]+\.json)$/
const PIN_FILE_RE = /^tests\/parity\/pin-signatures\/([^/]+)\.json$/

/** One FP corpus case of the merged tree with no `pin-signatures/<id>.json`. */
interface UnpinnedParityCase {
  id: string
  /** Repo-relative corpus case path (the `add-parity-pin --case` argument). */
  casePath: string
}

type CaseRead =
  | { kind: 'fp'; id: string }
  | { kind: 'not-pinnable' }
  | { kind: 'unreadable'; error: string }

function readCase(wt: string, rel: string): CaseRead {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(join(wt, rel), 'utf8'))
  } catch (err) {
    return { kind: 'unreadable', error: (err as Error).message }
  }
  try {
    const c = validateCorpusCase(raw, rel)
    return c.side === 'fp' ? { kind: 'fp', id: c.id } : { kind: 'not-pinnable' }
  } catch (err) {
    if (err instanceof ParityPinError) return { kind: 'not-pinnable' }
    throw err
  }
}

/**
 * The corpus case files a changed pin signature `<id>.json` belongs to: `corpus/<id>.json` when present, else every
 * corpus case whose `id` is `<id>` (a case file need not be named after its id).
 */
function casesForPin(wt: string, id: string, index: () => Map<string, string[]>): string[] {
  const named = `${CORPUS_DIR}/${id}.json`
  return existsSync(join(wt, named)) ? [named] : (index().get(id) ?? [])
}

function corpusIdIndex(wt: string): Map<string, string[]> {
  const out = new Map<string, string[]>()
  const dir = join(wt, CORPUS_DIR)
  if (!existsSync(dir)) return out
  for (const name of readdirSync(dir).filter(n => n.endsWith('.json'))) {
    const rel = `${CORPUS_DIR}/${name}`
    const read = readCase(wt, rel)
    if (read.kind === 'fp') out.set(read.id, [...(out.get(read.id) ?? []), rel])
  }
  return out
}

type PinSignatureScan = {
  unpinned: UnpinnedParityCase[]
  unreadable: { casePath: string; error: string }[]
}

/** The changed (present) corpus cases and the cases of changed pins, checked against the merged tree `wt`. */
function scanPinSignatures(wt: string, changedFiles: readonly string[]): PinSignatureScan {
  let index: Map<string, string[]> | undefined
  const cases = new Set<string>()
  for (const f of changedFiles) {
    const corpus = CORPUS_FILE_RE.exec(f)
    if (corpus && existsSync(join(wt, f))) cases.add(f)
    const pin = PIN_FILE_RE.exec(f)
    if (pin)
      for (const c of casesForPin(wt, pin[1]!, () => (index ??= corpusIdIndex(wt)))) cases.add(c)
  }
  const scan: PinSignatureScan = { unpinned: [], unreadable: [] }
  for (const casePath of [...cases].sort()) {
    const read = readCase(wt, casePath)
    if (read.kind === 'unreadable') scan.unreadable.push({ casePath, error: read.error })
    else if (read.kind === 'fp' && !existsSync(join(wt, PIN_DIR, `${read.id}.json`)))
      scan.unpinned.push({ id: read.id, casePath })
  }
  return scan
}

/** The typed `parity-pin` refusal for `changedFiles` merged into `wt`, or null when every changed FP case is pinned. */
export function pinSignatureFailure(
  wt: string,
  changedFiles: readonly string[],
): PreEnqueueFailure | null {
  const { unpinned, unreadable } = scanPinSignatures(wt, changedFiles)
  const rows = [
    ...unpinned.map(
      u =>
        `PRE_ENQUEUE_PARITY_PIN_MISSING case=${u.id} file=${u.casePath}: rejecting FP corpus case has no ` +
        `${PIN_DIR}/${u.id}.json; fix: node scripts/add-parity-pin.mts --case ${u.casePath}`,
    ),
    ...unreadable.map(
      u =>
        `PRE_ENQUEUE_PARITY_CASE_UNREADABLE file=${u.casePath}: ${u.error}; fix the JSON, then ` +
        `node scripts/add-parity-pin.mts --case ${u.casePath}`,
    ),
  ]
  if (rows.length === 0) return null
  return {
    reason: 'parity-pin',
    detail: rows.join('\n'),
    failedFiles: [...unpinned, ...unreadable].map(u => u.casePath),
    firstError: rows[0]!,
  }
}
