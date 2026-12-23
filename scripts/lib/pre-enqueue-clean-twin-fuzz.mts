/**
 * Pre-enqueue clean-twin fuzz gate: a branch touching any kernel-lane path (`kernelLaneOf`) has its merged tree's `src`
 * fuzzed by the BASE (main) commit's `scripts/kernel-clean-twin-fuzzer.mts --fast` (base-pinned-grader.mts: the fuzzer,
 * its mutators, its test helpers and the parity corpus all come from `base`; only `src` — the kernel under test — comes
 * from the candidate). Every `CLEAN_TWIN_MUTATORS` mutator over the corpus seeds, every constructive BMC family and the
 * Tier-B axiom check run in `~4s`, `$0`, offline, so a clean-twin FP is refused before enqueue instead of at the R3-05
 * review, and a branch that rewrites the fuzzer to exit 0 is still graded by main's copy.
 *
 * - non-kernel diff: nothing runs, no line.
 * - exit 0 passes; exit 1 (a confirming mutant / BMC cell / axiom edit: `CLEAN_TWIN_FP` lines) and exit 2 (a
 *   vacuous lane or an unloadable seed) fail closed `reason: 'static'`; any other end (spawn error, signal, timeout,
 *   a base grader that cannot be materialized, exit 75 = a pool worker that crashed or never reported) is
 *   `inconclusive`, never a blame.
 * - R3-05 closed loop (`ENCODE-R305-CLOSED-LOOP`): a kernel P0 fix — a branch commit carrying a `Fixes-kernel-review:`
 *   trailer or a `Fixes-post-merge:` line naming a kernel review P0 id (post-merge-p0-id.mts `kind: 'kernel'`) — must
 *   teach the fuzzer the FP class it fixes, by any of: its diff edits `scripts/lib/clean-twin-mutator*.mts` or a BMC
 *   family (`scripts/lib/clean-twin-bmc-family-*.mts`), or a commit carries `Mutator-family: <name>` naming a registered
 *   `CLEAN_TWIN_MUTATORS` mutator or `Bmc-family: <id>` naming a `BMC_FAMILY_IDS` family. A single-case corpus pin is no
 *   link: it replays one witness, never the class. None (or any unknown name) fails
 *   closed `reason: 'static'`. The fix is identified from commit content only (trailers in `main..HEAD`), never from
 *   host branch refs: a pool node holds only the transfer refs, so a ref lookup would make the verdict placement-bound.
 * Every kernel-lane run emits one `PRE_ENQUEUE_CLEAN_TWIN_FUZZ elapsed_ms=<ms> status=<status>` telemetry line.
 */
import type { SpawnSyncReturns } from 'node:child_process'
import { runBasePinnedGrader } from './base-pinned-grader.mts'
import { BMC_FAMILY_IDS } from './clean-twin-bmc-ids.mts'
import { cleanTwinFuzzGrader } from './clean-twin-fuzz-grader.mts'
import { CLEAN_TWIN_MUTATORS } from './clean-twin-mutator.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  conclusive,
  inconclusive,
  type InfraVerdict,
  verdictExits,
} from './merge-infra-verdict.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { parseFixesPostMergeIds } from './post-merge-p0-fixes-line.mts'
import { parseP0Id } from './post-merge-p0-id.mts'
import { PROOF_GT_REPLAY_TIMEOUT_MS } from './pre-enqueue-proof-gt-replay.mts'
import { kernelLaneOf } from './kernel-lane.mts'

type Env = Readonly<Record<string, string | undefined>>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Git = (cwd: string, args: string[]) => { code: number; stdout: string; stderr?: string }

export const CLEAN_TWIN_FUZZ_TAG = 'PRE_ENQUEUE_CLEAN_TWIN_FUZZ'
const FUZZ_MAX_BUFFER_BYTES = 64 << 20
/** kernel-clean-twin-fuzzer.mts: 0 OK, 1 counterexample / stale pin, 2 vacuous / usage / unloadable seed. */
const FUZZER_EXITS = verdictExits({ 0: 'pass', 1: 'fp', 2: 'vacuous' })
const TAIL_LINES = 20

const FIX_TRAILER = 'Fixes-kernel-review:'
const MUTATOR_TRAILER = 'Mutator-family:'
const FIXES_POST_MERGE = 'Fixes-post-merge:'
const MUTATOR_LIB_PREFIX = 'scripts/lib/clean-twin-mutator'
const BMC_FAMILY_TRAILER = 'Bmc-family:'
const BMC_FAMILY_LIB_PREFIX = 'scripts/lib/clean-twin-bmc-family-'

type FuzzStatus = 'pass' | 'fail' | 'inconclusive' | 'mutator_link_missing'
interface FuzzDeps {
  readonly env: Env
  readonly git: Git
  readonly spawn?: SpawnText
  readonly log?: (line: string) => void
  readonly now?: () => number
}

const outputTail = (text: string): string =>
  text
    .split('\n')
    .map(l => l.trimEnd())
    .filter(Boolean)
    .slice(-TAIL_LINES)
    .join('\n')

/** Every value of trailer `key` across commit messages `text` (one `Key: value` per line). */
const trailerValues = (text: string, key: string): string[] =>
  text
    .split('\n')
    .map(l => l.trim())
    .filter(l => l.startsWith(key))
    .map(l => l.slice(key.length).trim())
    .filter(Boolean)

/**
 * The R3-05 closed-loop verdict of the merged tree `wt` (HEAD = the merged commit, `main` = its base): conclusive null
 * = not an R3-05 kernel P0 fix, or its fix is linked to a mutator or a BMC family; a failure names what is missing.
 */
function mutatorLinkFailure(
  wt: string,
  prep: { readonly main: string; readonly changedFiles: readonly string[] },
  git: Git,
): InfraVerdict<PreEnqueueFailure | null> {
  const range = `${prep.main}..HEAD`
  const log = git(wt, ['log', '--format=%B', range])
  if (log.code !== 0) return inconclusive('setup', `git log ${range}: ${log.stderr ?? ''}`.trim())
  const fixes = [
    ...trailerValues(log.stdout, FIX_TRAILER).map(v => `${FIX_TRAILER} ${v}`),
    ...parseFixesPostMergeIds(log.stdout)
      .filter(id => parseP0Id(id)?.kind === 'kernel')
      .map(id => `${FIXES_POST_MERGE} ${id}`),
  ]
  if (fixes.length === 0) return conclusive(null)
  const teaches = (f: string): boolean =>
    f.endsWith('.mts') && (f.startsWith(MUTATOR_LIB_PREFIX) || f.startsWith(BMC_FAMILY_LIB_PREFIX))
  if (prep.changedFiles.some(teaches)) return conclusive(null)
  const links: readonly { readonly trailer: string; readonly known: ReadonlySet<string> }[] = [
    { trailer: MUTATOR_TRAILER, known: new Set(CLEAN_TWIN_MUTATORS.map(m => m.name)) },
    { trailer: BMC_FAMILY_TRAILER, known: new Set(BMC_FAMILY_IDS) },
  ]
  const named = links.flatMap(({ trailer, known }) =>
    trailerValues(log.stdout, trailer).map(name => ({ name, known: known.has(name) })),
  )
  const unknown = named.filter(n => !n.known).map(n => n.name)
  if (named.length > 0 && unknown.length === 0) return conclusive(null)
  const why = fixes[0]
  const first =
    `${CLEAN_TWIN_FUZZ_TAG} R3-05 closed loop: kernel P0 fix (${why}) adds no clean-twin mutator or BMC family — edit ` +
    `${MUTATOR_LIB_PREFIX}*.mts or ${BMC_FAMILY_LIB_PREFIX}*.mts, or add a commit trailer: ` +
    `\`${MUTATOR_TRAILER} <name>\` naming a registered CLEAN_TWIN_MUTATORS mutator, or ` +
    `\`${BMC_FAMILY_TRAILER} <id>\` naming one of ${BMC_FAMILY_IDS.join(', ')}` +
    (unknown.length > 0 ? ` (unknown: ${unknown.join(', ')})` : ' (none given)')
  return conclusive({ reason: 'static', detail: first, failedFiles: [], firstError: first })
}

/**
 * The merged tree `wt`'s clean-twin fuzz verdict for `changedFiles`, graded by `prep.main`'s fuzzer: conclusive null
 * = passed / not a kernel-lane diff, conclusive failure = a `static` failure, inconclusive = the run named no verdict.
 */
export function cleanTwinFuzzFailure(
  wt: string,
  prep: { readonly main: string; readonly changedFiles: readonly string[] },
  deps: FuzzDeps,
): InfraVerdict<PreEnqueueFailure | null> {
  if (kernelLaneOf(wt, prep.changedFiles).length === 0) return conclusive(null)
  const now = deps.now ?? Date.now
  const log = deps.log ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const started = now()
  const emit = (status: FuzzStatus, extra = '') =>
    log(`${CLEAN_TWIN_FUZZ_TAG} elapsed_ms=${now() - started} status=${status}${extra}`)
  const link = mutatorLinkFailure(wt, prep, deps.git)
  if (link.kind === 'inconclusive') {
    emit('inconclusive', ` fault=${link.fault}`)
    return link
  }
  if (link.value !== null) {
    emit('mutator_link_missing')
    return link
  }
  const grader = cleanTwinFuzzGrader(prep.main)
  const r = runBasePinnedGrader(grader, {
    cwd: wt,
    env: deps.env,
    timeoutMs: PROOF_GT_REPLAY_TIMEOUT_MS,
    maxBufferBytes: FUZZ_MAX_BUFFER_BYTES,
    ...(deps.spawn ? { spawn: deps.spawn } : {}),
  })
  const verdict = syncGateVerdict(r, 'kernel-clean-twin-fuzzer', FUZZER_EXITS)
  if (verdict.kind === 'inconclusive') {
    emit('inconclusive', ` fault=${verdict.fault}`)
    return verdict
  }
  if (verdict.value === 'pass') {
    emit('pass')
    return conclusive(null)
  }
  const how = `exit ${r.status} (${verdict.value})`
  emit('fail', ` exit=${r.status}`)
  const fp = String(r.stderr ?? '')
    .split('\n')
    .find(l => l.startsWith('CLEAN_TWIN_FP '))
  const first = `${CLEAN_TWIN_FUZZ_TAG} FAIL: node ${grader.entry}@${prep.main.slice(0, 12)} ${grader.args.join(' ')} -> ${how}`
  const tail = outputTail(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)
  return conclusive({
    reason: 'static',
    detail: [first, tail].filter(Boolean).join('\n'),
    failedFiles: [],
    firstError: fp ?? first,
  })
}
