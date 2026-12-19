#!/usr/bin/env node
// @coord-callable: Enqueue and optionally wait on a pre-merge warm-farm sniper check for an agents/* branch
/**
 * warm-farm-sniper (PROOF-GT-10X-RESET lever b): append one `WarmFarmSniperRequestV1` to the shared warm-farm queue
 * (`$KOVO_WARM_FARM_QUEUE` ?? `~/.config/kovo/warm-farm-queue.jsonl`) and, with `--wait`, poll the verdict file the
 * Foundry warm-farm poller writes (`~/.config/kovo/warm-farm-verdicts/<id>.json`).
 *
 *   node scripts/warm-farm-sniper.mts --branch agents/x --sha <40-hex> --app <app> --case-ids a,b \
 *     [--priority high|normal] [--with-decoys] [--wait [--timeout-sec 600] [--poll-ms 2000]] [--json]
 *
 * Exit 0: enqueued (no --wait) or a matching `pass` verdict with fpCount 0 that confirms every case. Exit 1: fail /
 * FP / unconfirmed / off-contract verdict / SNIPER_VERIFY_TIMEOUT (no poller answered). Exit 2: usage.
 */
import { parseArgs } from 'node:util'
import {
  SNIPER_POLL_INTERVAL_MS,
  normalizeSniperVerify,
} from './lib/kovo-dispatch-sniper-verify.mts'
import {
  SHA_RE,
  WARM_FARM_SNIPER_PRIORITIES,
  enqueueWarmFarmSniperRequest,
  runWarmFarmSniperCheck,
  warmFarmQueuePath,
  warmFarmVerdictDir,
} from './lib/warm-farm-queue.mts'

class UsageError extends Error {}

const USAGE =
  'usage: warm-farm-sniper.mts --branch <agents/x> --sha <40-hex> --app <app> --case-ids <a,b> ' +
  '[--priority high|normal] [--with-decoys] [--wait [--timeout-sec N] [--poll-ms N]] [--json]\n'

/** A positive integer option (range checks live in the shared normalizers / wait primitive). */
function positiveInt(name: string, v: string): number {
  if (!/^[1-9]\d{0,6}$/.test(v))
    throw new UsageError(`--${name} must be a positive integer (got ${JSON.stringify(v)})`)
  return Number(v)
}

async function main(argv: readonly string[]): Promise<number> {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      branch: { type: 'string' },
      sha: { type: 'string' },
      app: { type: 'string' },
      'case-ids': { type: 'string' },
      priority: { type: 'string' },
      'with-decoys': { type: 'boolean' },
      wait: { type: 'boolean' },
      'timeout-sec': { type: 'string' },
      'poll-ms': { type: 'string' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
    strict: true,
    allowPositionals: false,
  })
  if (values.help) {
    process.stdout.write(USAGE)
    return 0
  }
  const branch = values.branch ?? ''
  if (!branch.startsWith('agents/') || branch.length <= 'agents/'.length)
    throw new UsageError('--branch must be agents/<stream>')
  const sha = values.sha ?? ''
  if (!SHA_RE.test(sha)) throw new UsageError('--sha must be a 40-hex commit')
  const spec = normalizeSniperVerify(
    {
      app: values.app,
      caseIds: (values['case-ids'] ?? '').split(','),
      ...(values['timeout-sec'] === undefined
        ? {}
        : { timeoutSec: positiveInt('timeout-sec', values['timeout-sec']) }),
    },
    'warm-farm-sniper',
    UsageError,
  )
  const priority = WARM_FARM_SNIPER_PRIORITIES.find(p => p === (values.priority ?? 'normal'))
  if (!priority) throw new UsageError('--priority must be high|normal')
  const pollIntervalMs =
    values['poll-ms'] === undefined
      ? SNIPER_POLL_INTERVAL_MS
      : positiveInt('poll-ms', values['poll-ms'])
  const input = {
    branch,
    sha,
    app: spec.app,
    caseIds: spec.caseIds,
    withDecoys: values['with-decoys'] === true,
    priority,
    requestedBy: 'warm-farm-sniper',
  }
  const at = {
    queuePath: warmFarmQueuePath(process.env),
    verdictDir: warmFarmVerdictDir(process.env),
    now: () => new Date(),
  }
  const emit = (obj: Record<string, unknown>, line: string): void => {
    if (values.json) process.stdout.write(`${JSON.stringify(obj)}\n`)
    else process.stdout.write(`${line}\n`)
  }
  if (!values.wait) {
    const request = enqueueWarmFarmSniperRequest(input, at)
    emit(
      { status: 'enqueued', queuePath: at.queuePath, request },
      `SNIPER_ENQUEUED id=${request.id} result=${request.resultPath}`,
    )
    return 0
  }
  const out = await runWarmFarmSniperCheck(input, at, {
    timeoutMs: spec.timeoutSec * 1000,
    pollIntervalMs,
  })
  if (out.ok) {
    emit(
      { status: 'pass', request: out.request, verdict: out.verdict },
      `SNIPER_VERIFY_PASS id=${out.request.id} wall_ms=${out.verdict.wallMs}`,
    )
    return 0
  }
  emit(
    {
      status: 'fail',
      code: out.code,
      reason: out.reason,
      request: out.request,
      verdict: out.verdict,
    },
    `${out.code} id=${out.request.id} reason=${out.reason}`,
  )
  return 1
}

main(process.argv.slice(2)).then(
  code => process.exit(code),
  (err: unknown) => {
    const usage =
      err instanceof UsageError ||
      (err instanceof Error && 'code' in err && String(err.code).startsWith('ERR_PARSE_ARGS'))
    process.stderr.write(`warm-farm-sniper: ${err instanceof Error ? err.message : String(err)}\n`)
    if (usage) process.stderr.write(USAGE)
    process.exit(usage ? 2 : 1)
  },
)
