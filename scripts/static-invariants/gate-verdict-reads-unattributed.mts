/**
 * A verdict about a whole red gate ("flaky", "main is red", "cleared on another host") drawn from the failing test files
 * its log NAMES misses every failure that names none (a STALE quarantine entry, a bare `FAIL:`), so the branch's own
 * failure is never blamed. `readGateFailures` (scripts/lib/gate-failure-naming.mts) returns both halves.
 *
 * Every scripts/ module that reads the named half alone (`failingTestFilesFromGateLog`, `gateFailFile`) either reads
 * `unattributed` from `readGateFailures` as well, or is one of NAMED_ONLY_READERS: they list, count or blame the named files
 * and clear no gate. A module that calls `readGateFailures` and never reads `unattributed` fails too. The list only shrinks:
 * an entry that reads neither name any more, or reads `unattributed` now, must go.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const HELPER = 'scripts/lib/gate-failure-naming.mts'
/** Defines `gateFailFile`, the one-line parser under the helper. */
const LINE_PARSER = 'scripts/lib/merge-train-red-lock.mts'
const NAMED_READS: ReadonlySet<string> = new Set(['failingTestFilesFromGateLog', 'gateFailFile'])
const SCRIPT_FILE = /(?<!\.d)\.(?:mjs|mts|js|ts)$/

const NAMED_ONLY_READERS: readonly string[] = [
  'scripts/find-red-culprit.mts', // counts the named files against the summaries itself
  'scripts/lib/ci-heal-local-verify.mts', // same
  'scripts/lib/gate-worker-health-evidence.mts',
  'scripts/lib/kovo-dispatch-gate-repair.mts',
  'scripts/lib/kovo-dispatch-repair-brief.mts',
  'scripts/lib/merge-batch-decision-ledger.mts',
  'scripts/lib/merge-batch-settle-red.mts',
  'scripts/lib/merge-batch-smart-triage.mts',
  'scripts/lib/merge-batch-static-attribution.mts',
  'scripts/lib/post-merge-full-sweep.mts',
  'scripts/lib/pre-enqueue-refail.mts',
  'scripts/lib/preflight-gate-cause.mts',
]

interface Reads {
  /** Reads the named half by itself. */
  readonly named: boolean
  readonly helper: boolean
  readonly unattributed: boolean
}

/** What `sf` reads, by identifier; a re-export reads nothing. */
function readsOf(sf: ts.SourceFile): Reads {
  const seen = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isExportDeclaration(n)) return
    if (ts.isIdentifier(n)) seen.add(n.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return {
    named: [...NAMED_READS].some(name => seen.has(name)),
    helper: seen.has('readGateFailures'),
    unattributed: seen.has('unattributed'),
  }
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const allowed = new Set(NAMED_ONLY_READERS)
  for (const rel of ctx.files('scripts')) {
    if (!SCRIPT_FILE.test(rel) || rel === HELPER || rel === LINE_PARSER) continue
    if (rel.startsWith('scripts/static-invariants/')) continue
    const src = ctx.read(rel)
    const mentions = src.includes('readGateFailures') || [...NAMED_READS].some(n => src.includes(n))
    const reads = mentions
      ? readsOf(ctx.sourceFile(rel))
      : { named: false, helper: false, unattributed: false }
    const whole = reads.helper && reads.unattributed
    if (allowed.has(rel)) {
      if (!reads.named || whole) out.push(`${rel}: drop it from NAMED_ONLY_READERS`)
    } else if (reads.helper && !reads.unattributed)
      out.push(`${rel}: calls readGateFailures and never reads its unattributed failures`)
    else if (reads.named && !whole)
      out.push(
        `${rel}: reads the failing files a gate log names, not the failures it leaves unnamed: use readGateFailures (${HELPER})`,
      )
  }
  return out
}

const LISTED = Object.fromEntries(
  NAMED_ONLY_READERS.map(rel => [
    rel,
    'export const f = log => failingTestFilesFromGateLog(log)\n',
  ]),
)
const SITE = 'scripts/lib/verdict.mts'

export const invariant: RepoInvariant = {
  id: 'gate-verdict-reads-unattributed',
  description:
    'a verdict on a whole red gate reads the failures its log leaves unnamed (readGateFailures), not only the named files',
  check,
  fixtures: {
    clean: {
      ...LISTED,
      [SITE]:
        "import { readGateFailures } from './gate-failure-naming.mts'\n" +
        "export { failingTestFilesFromGateLog } from './gate-failure-naming.mts'\n" +
        "export const flaky = log => {\n  const { named, unattributed } = readGateFailures(log, 'log')\n" +
        '  return named.length > 0 && unattributed.length === 0\n}\n',
    },
    violating: {
      ...LISTED,
      [SITE]:
        "import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'\n" +
        'export const flaky = log => failingTestFilesFromGateLog(log).every(isFlaky)\n',
      'scripts/lib/half.mts':
        "export const red = log => readGateFailures(log, 'log').named.every(isRed)\n",
    },
  },
}
