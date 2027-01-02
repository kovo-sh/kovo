/**
 * Merge train: auto-file ONE systemic backlog ticket when one failure class repeats (AGENTS.md "Systemic fixes over
 * point patches" rule 6; operator decision TRAIN-SPEED-2: d).
 *
 * Every orphan sweep (merge-train-orphan-sweep.mts) classifies each settled `failed` queue ticket of the last 24h
 * once, from its failure record and gate log:
 *   - the failing gate phases (`worker-gate: FAILED_PHASES=`, root-cause FAIL phases over collateral ABORTED ones),
 *   - check names, failing test files and conflict files found in the failure summary + those phases' log tails
 *     (`repairFailureFingerprint`; a whole log would also name every PASSING check),
 *   - the failure summary with paths, shas, gate hosts and numbers stripped.
 * A merge conflict yields one class per conflicting file (status + file, whichever train step worded it): branches
 * conflicting on different files share no cause, so a conflict that names no file yields no class: the CONFLICT_DEFERRED
 * status alone makes it one, even when its message is in no known wording (the perf digest counts those). A test
 * failure yields one class per failing test file (status + phases + message + test file); any other failure one class
 * (status + phases + check names + conflict files + message).
 * A head its pre-enqueue check refused has no gate log, and its refusal line names only the kind of check: its classes
 * come from the ledgered verdict (`refusedHeadVerdict`), one per failing file, or the first error when it names no file.
 * With no readable verdict it yields no class: the refusal wording is shared by every refused head.
 *
 * The queue keeps only a branch's latest state (a later landing erases the failure), so each classification is
 * appended to `<state>/merge-train-failure-classes.json` (rows and readers: merge-train-failure-ledger.mts; the
 * pre-enqueue selection reads the failing tests from it too), pruned to the 24h window. When one class has failed 3+
 * distinct branches in the window and the coordinator backlog has no open/claimed item for it (`ref`
 * `merge-train-failure-class:<key>`), a brief is written to `<state>/failure-classes/<key>.md` and the class is
 * filed as a `coord-backlog` `pull` item (lib addItem, the CLI's own path), then recorded under `filed`. A filed class whose backlog item is
 * done only re-files on 3+ distinct branches failing in it AFTER that filing. All of this runs under the ledger's
 * file lock, so concurrent sweepers file a class once.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  addItem,
  defaultBacklogPath,
  mutateBacklog,
  readBacklog,
  validateInput,
  writeFileAtomic,
} from './coord-backlog.mts'
import { withFileLockSync } from './file-lock.mts'
import { repairFailureFingerprint } from './kovo-dispatch-repair-brief.mts'
import { parseConflictMessage } from './merge-conflict-message.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import {
  isFailRefusal,
  refusedHeadVerdict,
  type PreEnqueueFailedVerdict,
} from './pre-enqueue-deferral.mts'
import {
  inRepeatWindow,
  LEDGER_FILE,
  readLedger,
  type FailureClass,
  type Observation,
} from './merge-train-failure-ledger.mts'
import type { QueueEntry } from './merge-train-orphan-sweep.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { generatedRawFactsLine } from './raw-facts-justification.mts'
import { neutralizeBriefWording } from './worker-brief-neutral.mts'
import { writeGeneratedBrief } from './log-redact.mts'

type Env = Record<string, string | undefined>

/** Distinct failing branches in the window that make a class systemic (TRAIN-SPEED-2). */
const REPEAT_BRANCHES = 3
const BRIEF_DIR = 'failure-classes'
const REF_PREFIX = 'merge-train-failure-class:'
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'merge-train-failure-classes',
  busyCode: 'FAILURE_CLASS_LEDGER_BUSY',
}

const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].filter(Boolean).sort()
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const sameTicket = (o: Observation, e: QueueEntry) =>
  o.branch === e.branch && o.sha === e.sha && o.status === String(e.status) && o.at === e.updatedAt

/** Failure summary without run-specific noise: paths (incl. branch names), shas, gate hosts and numbers. */
function normalizeMessage(text: string): string {
  return text
    .replace(/[~.\w@-]*\/[\w./@-]+/g, '<path>')
    .replace(/\b[0-9a-f]{7,64}\b/g, '<sha>')
    .replace(/@[\w.-]+/g, '@<host>')
    .replace(/\d+(?:\.\d+)?/g, '#')
    .replace(/\s+/g, ' ')
    .trim()
}

/** The script behind each failing check name, when the repo has one. */
function checkScripts(repo: string, checks: readonly string[]): string[] {
  return checks.flatMap(c =>
    ['ts', 'mts', 'mjs'].map(ext => `scripts/${c}.${ext}`).filter(f => existsSync(join(repo, f))),
  )
}

function failureClass(
  parts: Record<string, unknown>,
  files: readonly string[],
  test: string | null,
): FailureClass {
  const key = createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 12)
  const label = Object.entries(parts)
    .filter(([, v]) => (Array.isArray(v) ? v.length > 0 : v !== ''))
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : JSON.stringify(v)}`)
    .join(' ')
  // No named file: the gate that reported the phase is the file involved.
  return {
    key,
    label,
    files: files.length ? sortedUnique(files) : ['scripts/worker-gate.sh'],
    test,
  }
}

/** Classes of a head its pre-enqueue check refused, from that check's ledgered verdict (null: none readable). */
function refusalClasses(
  status: string,
  verdict: PreEnqueueFailedVerdict | null,
  repo: string,
): FailureClass[] {
  if (verdict === null) return []
  const base = { status, check: verdict.reason }
  const isTest = verdict.reason === 'fast-test' || verdict.reason === 'docker-suite'
  if (verdict.failedFiles.length)
    return sortedUnique(verdict.failedFiles).map(file =>
      failureClass({ ...base, [isTest ? 'test' : 'file']: file }, [file], isTest ? file : null),
    )
  const line = verdict.firstError ?? ''
  const message = normalizeMessage(line)
  if (!message) return []
  const { checks } = repairFailureFingerprint({ detail: status, merge: { line, summary: '' } })
  return [failureClass({ ...base, message, checks }, checkScripts(repo, checks), null)]
}

/** Classes of one failed ticket (see the module doc) from its summary, gate log text and pre-enqueue verdict. */
function classify(
  entry: QueueEntry,
  log: string,
  { repo, stateDir }: { readonly repo: string; readonly stateDir: string },
): FailureClass[] {
  const status = String(entry.status ?? '')
  const summary = entry.failure?.summary || entry.reason || ''
  const conflict = parseConflictMessage(summary)
  if (conflict.kind === 'named')
    return conflict.files.map(file => failureClass({ status, conflict: file }, [file], null))
  if (conflict.kind === 'unnamed' || status === MERGE_STATUS.CONFLICT_DEFERRED) return []
  if (isFailRefusal(entry.reason))
    return refusalClasses(status, refusedHeadVerdict(stateDir, entry), repo)
  const all = parseFailedPhases(log)
  const root = all.filter(p => p.status === 'FAIL')
  const phases = root.length ? root : all
  const tails = phases.flatMap(p => p.tail).join('\n')
  const fp = repairFailureFingerprint({ detail: status, merge: { line: summary, summary: tails } })
  const base = {
    status,
    phases: sortedUnique(phases.map(p => p.label)),
    message: normalizeMessage(summary),
  }
  if (fp.tests.length) return fp.tests.map(test => failureClass({ ...base, test }, [test], test))
  const parts = { ...base, checks: fp.checks, conflicts: fp.conflicts }
  return [failureClass(parts, [...fp.conflicts, ...checkScripts(repo, fp.checks)], null)]
}

/** The gate log text ('' when none is recorded or it was rotated away); other read errors are reported. */
function readGateLog(logPath: string | null, say: (line: string) => void): string {
  if (!logPath) return ''
  try {
    return readFileSync(logPath, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code !== 'ENOENT')
      say(`merge-train: FAILURE_CLASS_LOG_UNREADABLE log=${logPath} error=${code ?? errText(err)}`)
    return ''
  }
}

function briefText(cls: FailureClass, examples: readonly Observation[], branches: number): string {
  return neutralizeBriefWording(
    [
      `# Systemic fix: repeat merge-train failure class ${cls.key}`,
      '',
      generatedRawFactsLine('repair'),
      '',
      `One failure class failed ${branches} distinct branches in the last 24h. AGENTS.md "Systemic fixes over`,
      'point patches" rule 6: fix the class at its source, not with another point repair per branch.',
      '',
      `Class: ${cls.label}`,
      '',
      'Examples (branch @ sha, status, settled at, gate log):',
      ...examples.map(
        o =>
          `- ${o.branch} @ ${o.sha.slice(0, 12)}, ${o.status}, ${o.at}, log: ${o.logPath ?? '(none)'}`,
      ),
      '',
      'Files involved:',
      ...cls.files.map(f => `- ${f}`),
      '',
      'Find the shared cause across these branches (for example a test coupled to live repo files, or a helper',
      'duplicated across sibling modules), fix it once at the source, and add a fast worker-gate guard so the',
      'class cannot recur. Commit on your assigned branch; do not push or merge.',
    ].join('\n'),
  )
}

/**
 * File one class as a `pull` backlog item through the backlog library (the same validate + add the
 * `coord-backlog add` CLI runs, under its file lock); returns the item id. Never drives the CLI and scrapes its stdout.
 */
function fileBacklogItem(
  cls: FailureClass,
  briefPath: string,
  branches: number,
  { repo, env }: { repo: string; env: Env },
): string {
  const summary = `Systemic fix: merge failure class ${cls.key} hit ${branches} branches in 24h (${cls.label})`
  const input = validateInput(
    {
      source: 'merge-train',
      track: 'systemic',
      priority: 'p1',
      urgency: 'pull',
      files: cls.files,
      summary,
      ref: `${REF_PREFIX}${cls.key}`,
      briefPath,
    },
    repo,
  )
  return mutateBacklog(defaultBacklogPath(env), items => {
    const out = addItem(items, input, new Date().toISOString())
    return { items: out.items, result: out.item.id }
  })
}

export interface FailureClassSweep {
  readonly queue: { readonly entries: readonly QueueEntry[] }
  readonly repo: string
  /** The merge-train state dir (`queueStateDir`): holds the ledger and the briefs. */
  readonly stateDir: string
  readonly env: Env
  readonly nowMs: number
  readonly say: (line: string) => void
}

/** Record this sweep's newly settled failures and file every class that has turned systemic (module doc). */
export function fileRepeatFailureClasses(o: FailureClassSweep): void {
  const { queue, repo, stateDir, env, nowMs, say } = o
  const inWindow = (at: string) => inRepeatWindow(at, nowMs)
  const ledgerFile = join(stateDir, LEDGER_FILE)
  withFileLockSync(
    ledgerFile,
    () => {
      const ledger = readLedger(ledgerFile)
      const observations = ledger.observations.filter(x => inWindow(x.at))
      const fresh = queue.entries.filter(
        e =>
          e.state === 'failed' &&
          inWindow(e.updatedAt) &&
          !observations.some(x => sameTicket(x, e)),
      )
      for (const e of fresh) {
        const logPath = e.logPath ?? null
        const classes = classify(e, readGateLog(logPath, say), { repo, stateDir })
        observations.push({
          branch: e.branch,
          sha: e.sha,
          status: String(e.status),
          at: e.updatedAt,
          logPath,
          classes,
        })
      }
      // Older filings no longer bound any in-window observation; an open item is found by its backlog ref.
      let filed = ledger.filed.filter(f => inWindow(f.filedAt))
      const open = new Set(
        readBacklog(defaultBacklogPath(env))
          .filter(i => i.status !== 'done' && i.ref?.startsWith(REF_PREFIX))
          .map(i => i.ref),
      )
      const byKey = new Map<string, { cls: FailureClass; obs: Observation[] }>()
      for (const x of observations)
        for (const cls of x.classes) {
          const group = byKey.get(cls.key) ?? { cls, obs: [] }
          byKey.set(cls.key, group)
          group.obs.push(x)
        }
      for (const [key, { cls, obs }] of byKey) {
        if (open.has(`${REF_PREFIX}${key}`)) continue
        const prior = filed.find(f => f.key === key)
        const since = obs.filter(x => !prior || Date.parse(x.at) > Date.parse(prior.filedAt))
        const branches = new Set(since.map(x => x.branch)).size
        if (branches < REPEAT_BRANCHES) continue
        const briefPath = join(stateDir, BRIEF_DIR, `${key}.md`)
        writeGeneratedBrief(briefPath, `${briefText(cls, since, branches)}\n`)
        const backlogId = fileBacklogItem(cls, briefPath, branches, { repo, env })
        filed = [
          ...filed.filter(f => f.key !== key),
          { key, backlogId, filedAt: new Date(nowMs).toISOString() },
        ]
        say(
          `merge-train: FAILURE_CLASS_FILED class=${key} branches=${branches} backlog=${backlogId} ${cls.label}`,
        )
      }
      const unchanged =
        observations.length === ledger.observations.length &&
        filed.length === ledger.filed.length &&
        filed.every((f, i) => f === ledger.filed[i])
      if (!unchanged)
        writeFileAtomic(ledgerFile, `${JSON.stringify({ observations, filed }, null, 2)}\n`)
    },
    LOCK_OPTS,
  )
}
