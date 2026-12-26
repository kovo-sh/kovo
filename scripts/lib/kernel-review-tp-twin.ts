/**
 * TP-twin parity rule of the R3-05 range gate (`scripts/check-kernel-review.ts`; R3-05 rule 8): a behavioral diff that
 * pins a rejecting FP case also ships, or names, a confirming TP twin on the same boundary, so a new veto cannot
 * silently swallow the genuine finding beside it. Pure: `kernel-review-tp-twin-range.ts` reads the facts from git.
 *
 * Pins and twins count only when the range introduces them:
 *   - a parity corpus case (`side` + `expected.confirmed`); its targets are `covers.files`;
 *   - a `tests/**.test.ts` case whose title label (the text before the first `:`) names its arm: `FP` or `clean twin`
 *     rejects, `TP` or `vulnerable twin` confirms (`FP pin: ...`, `TP twin (read): ...`); its targets are the files
 *     the test imports.
 * An existing twin is named with a `TP-twin: <corpus-case-id | tests/<file>.test.ts>` git trailer.
 *
 * A pin's boundary is the changed monitored files it targets. A pin that targets none of them is tied to the ones
 * edited by the same commit (plus its own targets), so unrelated branches merged into one range never couple.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { isParityCorpusFile } from '../check-contract-change.ts'
import { isRejectingFpCase, trailerValues } from './kernel-post-review.ts'
import { extractImports } from './ts-imports.ts'

const TEST_FILE_RE = /\.(?:test|spec)\.[^./]+$/

interface TwinCase {
  readonly id: string
  readonly file: string
  readonly polarity: 'fp' | 'tp'
  readonly targets: readonly string[]
}

/** Committed text by repo path; a path absent on that side of the range has no entry. */
export type FileTexts = ReadonlyMap<string, string>

export interface TpTwinFacts {
  /** The changed corpus and test files (`isTwinCaseFile`) at the base and at HEAD. */
  readonly base: FileTexts
  readonly head: FileTexts
  /** HEAD text of the files `namedTwinFiles` lists. */
  readonly named: FileTexts
  readonly commitMessages: string
  /** The changed monitored files not proven behavior-preserving; read only when the range adds a pin. */
  readonly behavioral: () => ReadonlySet<string>
  /** The file set of every non-merge commit in the range. */
  readonly commits: ReadonlyArray<ReadonlySet<string>>
  /** An authenticated `Expedited-kernel-fix:` override: a missing twin warns instead of failing. */
  readonly expedited: boolean
}

export interface TpTwinFindings {
  readonly violations: string[]
  readonly warnings: string[]
}

export const isTestFile = (file: string): boolean => TEST_FILE_RE.test(file)

/** Files that can hold a pin or a twin. */
export const isTwinCaseFile = (file: string): boolean =>
  isParityCorpusFile(file) || (file.startsWith('tests/') && isTestFile(file))

/** The file each `TP-twin:` trailer names, by trailer value. */
export function namedTwinFiles(commitMessages: string): Map<string, string> {
  const names = trailerValues(commitMessages, 'TP-twin').map(v => v.split(/\s+/)[0] ?? '')
  return new Map(names.map(n => [n, isTwinCaseFile(n) ? n : `tests/parity/corpus/${n}.json`]))
}

function corpusCases(file: string, text: string): TwinCase[] {
  let doc: {
    id?: unknown
    side?: unknown
    expected?: { confirmed?: unknown } | null
    covers?: { files?: unknown } | null
  } | null
  try {
    doc = JSON.parse(text)
  } catch {
    return [] // never a pin or a twin; the parity suite fails on an unparsable case
  }
  if (typeof doc?.id !== 'string') return []
  const files = doc.covers?.files
  const targets = Array.isArray(files) ? files.map(String) : []
  if (isRejectingFpCase(doc)) return [{ id: doc.id, file, polarity: 'fp', targets }]
  const confirms = doc.side === 'tp' && doc.expected?.confirmed === true
  return confirms ? [{ id: doc.id, file, polarity: 'tp', targets }] : []
}

/** The arm a title's label names; a label naming both arms is its own twin, so it is neither. */
function titlePolarity(title: string): TwinCase['polarity'] | null {
  const colon = title.indexOf(':')
  if (colon < 0) return null
  const label = title.slice(0, colon)
  const fp = /\bFP\b|\bclean twin\b/.test(label)
  if (fp === /\bTP\b|\bvulnerable twin\b/.test(label)) return null
  return fp ? 'fp' : 'tp'
}

/** A test title's text; a template substitution reads as one placeholder. */
function titleText(node: ts.Node | undefined): string | null {
  if (!node) return null
  if (ts.isStringLiteralLike(node)) return node.text
  if (!ts.isTemplateExpression(node)) return null
  return node.head.text + node.templateSpans.map(s => `\${…}${s.literal.text}`).join('')
}

function testCases(file: string, text: string): TwinCase[] {
  const targets = extractImports(text, file)
    .filter(e => e.specifier.startsWith('.'))
    .map(e => posix.join(posix.dirname(file), e.specifier))
  const out: TwinCase[] = []
  const visit = (node: ts.Node): void => {
    // `test.skip` / `it.todo` are property accesses, so a case that never runs is no twin.
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      (node.expression.text === 'test' || node.expression.text === 'it')
    ) {
      const title = titleText(node.arguments[0])
      const polarity = title === null ? null : titlePolarity(title)
      if (title !== null && polarity) out.push({ id: title, file, polarity, targets })
    }
    ts.forEachChild(node, visit)
  }
  visit(ts.createSourceFile(file, text, ts.ScriptTarget.Latest))
  return out
}

const casesIn = (texts: FileTexts): TwinCase[] =>
  [...texts].flatMap(([file, text]) =>
    isParityCorpusFile(file) ? corpusCases(file, text) : testCases(file, text),
  )

/** Every rejecting FP pin the range adds beside a monitored behavioral change needs a confirming TP twin. */
export function judgeTpTwins(facts: TpTwinFacts): TpTwinFindings {
  const none: TpTwinFindings = { violations: [], warnings: [] }
  const key = (c: TwinCase) => `${c.polarity}\0${c.id}`
  const atBase = new Set(casesIn(facts.base).map(key))
  const added = casesIn(facts.head).filter(c => !atBase.has(key(c)))
  const pins = added.filter(c => c.polarity === 'fp')
  if (pins.length === 0) return none
  const changed = facts.behavioral()
  if (changed.size === 0) return none

  const named = casesIn(facts.named)
  const twins = [...added, ...named].filter(c => c.polarity === 'tp')
  const refused = [...namedTwinFiles(facts.commitMessages)]
    .filter(([, file]) => !named.some(c => c.file === file && c.polarity === 'tp'))
    .map(([name]) => `; "TP-twin: ${name}" names no confirming case at HEAD`)
    .join('')
  const missing: string[] = []
  for (const pin of pins) {
    const direct = pin.targets.filter(f => changed.has(f))
    const coupled = facts.commits
      .filter(files => files.has(pin.file))
      .flatMap(files => [...files].filter(f => changed.has(f)))
    const boundary = direct.length > 0 ? direct : [...new Set(coupled)]
    if (boundary.length === 0) continue
    const accepted = new Set(direct.length > 0 ? direct : [...boundary, ...pin.targets])
    if (twins.some(t => t.file === pin.file || t.targets.some(f => accepted.has(f)))) continue
    missing.push(
      `Rejecting FP pin "${pin.id}" (${pin.file}) has no confirming TP twin on ${boundary.join(', ')}: ` +
        `add a confirming TP twin beside "${pin.id}" (a "side": "tp" corpus case whose covers.files lists one of ` +
        'those files, or a "TP twin: ..." test beside the pin or importing one of them), or name an existing one ' +
        `with a "TP-twin: <case-id>" trailer${refused}.`,
    )
  }
  return facts.expedited
    ? { violations: [], warnings: missing }
    : { violations: missing, warnings: [] }
}
