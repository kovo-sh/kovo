/** The command line of scripts/check-post-merge-review.mts; its header describes every mode. */
import { resolve } from 'node:path'
import { ledgerPath, resolveStateDir } from './post-merge-review-ledger.mts'

export interface Opts {
  mode: 'list' | 'fail' | 'file' | 'close' | 'dispatch' | 'replay' | 'prove' | 'except' | 'help'
  json: boolean
  /** --fail-on-open only: wait for the reviews pending at gate start, ignore reviews started later. */
  snapshotPendingWait: boolean
  /** --replay-errors, --file: print what would be done and write nothing. --prove-absent, --except: print the record instead of writing it. */
  dryRun: boolean
  concurrency: number
  /** Merge-train queue file for --replay-errors ('' = merge-train-queue-store.mts queuePath(env)). */
  queue: string
  stateDir: string
  ledger: string
  root: string
  /** The finding to close, prove absent or except, or the backlog row to file. */
  id: string
  /** --file only: the JSON file with the findings. */
  findings: string
  /** --close: the fix commit. --except: who decided. */
  by: string
  /** --close: why a closed finding whose fix was reverted no longer holds ('' = `by` is its fix). --except: why it ships. */
  reason: string
  /** The release commit. --fail-on-open: its history decides which open P0s block ('' = every one does). */
  commit: string
  /** --prove-absent only: the test that shows a wanted match, and the patch that adapts the tests ('' = none). */
  control: string
  adaptedTests: string
  /** --except only: the tag of the decision card. */
  decision: string
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Opts {
  const o: Opts = {
    mode: 'help',
    json: false,
    snapshotPendingWait: false,
    dryRun: false,
    concurrency: 2,
    queue: '',
    stateDir: resolveStateDir(env),
    ledger: '',
    root: process.cwd(),
    id: '',
    findings: '',
    by: '',
    reason: '',
    commit: '',
    control: '',
    adaptedTests: '',
    decision: '',
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    const val = (): string => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--list-open') o.mode = 'list'
    else if (a === '--fail-on-open') o.mode = 'fail'
    else if (a === '--dispatch-open') o.mode = 'dispatch'
    else if (a === '--replay-errors') o.mode = 'replay'
    else if (a === '--snapshot-pending-wait') o.snapshotPendingWait = true
    else if (a === '--dry-run') o.dryRun = true
    else if (a === '--queue') o.queue = resolve(val())
    else if (a === '--concurrency') {
      o.concurrency = Number(val())
      if (!Number.isInteger(o.concurrency) || o.concurrency < 1)
        throw new Error('--concurrency expects a positive integer')
    } else if (a === '--close') [o.mode, o.id] = ['close', val()]
    else if (a === '--file') [o.mode, o.id] = ['file', val()]
    else if (a === '--findings') o.findings = resolve(val())
    else if (a === '--prove-absent') [o.mode, o.id] = ['prove', val()]
    else if (a === '--except') [o.mode, o.id] = ['except', val().trim()]
    else if (a === '--decision') o.decision = val().trim()
    else if (a === '--control') o.control = val()
    else if (a === '--adapted-tests') o.adaptedTests = resolve(val())
    else if (a === '--by') o.by = val().trim()
    else if (a === '--reason') o.reason = val().trim()
    else if (a === '--commit') o.commit = val()
    else if (a === '--json') o.json = true
    else if (a === '--state-dir') o.stateDir = resolve(val())
    else if (a === '--ledger') o.ledger = resolve(val())
    else if (a === '--root') o.root = resolve(val())
    else if (a === '-h' || a === '--help') o.mode = 'help'
    else throw new Error(`unknown argument: ${a}`)
  }
  if (o.snapshotPendingWait && o.mode !== 'fail')
    throw new Error('--snapshot-pending-wait requires --fail-on-open')
  const proving = o.mode === 'prove'
  const excepting = o.mode === 'except'
  if (o.commit && o.mode !== 'fail' && !proving && !excepting)
    throw new Error('--commit requires --fail-on-open, --prove-absent or --except')
  if (o.dryRun && o.mode !== 'replay' && o.mode !== 'file' && !proving && !excepting)
    throw new Error('--dry-run requires --replay-errors, --file, --prove-absent or --except')
  if ((o.mode === 'file') !== (o.findings !== ''))
    throw new Error('--file <backlog row id> and --findings <json file> go together')
  if (proving && (!o.commit || !o.control))
    throw new Error('--prove-absent requires --commit <release> and --control <test name>')
  if (!proving && (o.control || o.adaptedTests))
    throw new Error('--control and --adapted-tests require --prove-absent')
  if (o.mode === 'close' && !o.by) throw new Error('--close requires --by <fix-forward sha>')
  if (excepting && !(o.id && o.commit.trim() && o.decision && o.by && o.reason))
    throw new Error(
      '--except <finding id> requires --commit <full sha>, --decision <tag>, --by <name> and --reason <text>',
    )
  if (!excepting && o.decision) throw new Error('--decision requires --except')
  if (!excepting && argv.includes('--reason') && (o.mode !== 'close' || !o.reason))
    throw new Error('--reason requires --close or --except and a text')
  if ((o.mode === 'dispatch' || o.mode === 'replay') && o.ledger)
    throw new Error(
      `${o.mode === 'dispatch' ? '--dispatch-open' : '--replay-errors'} uses --state-dir, not --ledger`,
    )
  o.ledger ||= ledgerPath(o.stateDir)
  return o
}
