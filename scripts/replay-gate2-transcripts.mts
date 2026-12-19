import { parseArgs } from 'node:util'
import { redact } from '../src/server/redact.ts'
import { replayGate2Transcripts } from './lib/replay-gate2-transcripts.mts'

const USAGE =
  'Usage: node scripts/replay-gate2-transcripts.mts --run-dir <dir> [--apps a,b] [--json] [--fail-on-regression]'

function render(report: ReturnType<typeof replayGate2Transcripts>): string {
  const { apps, totals, cohorts, cohortsWithoutCleanTwin, missingApps, incomplete } = report
  const lines = [
    'Saved kernel-input snapshots',
    'App\tDBs\tTwin DBs\tReplayed\tBefore confirmed\tAfter confirmed\tFlips\tRegressions\tClean twin FPs',
  ]
  const row = (label: string, c: typeof totals) =>
    [
      label,
      c.databases,
      c.cleanTwinDatabases,
      c.replayed,
      c.beforeConfirmed,
      c.afterConfirmed,
      c.flips,
      c.regressions,
      c.cleanTwinFPs,
    ].join('\t')
  for (const app of apps) lines.push(row(JSON.stringify(app.app), app))
  lines.push(row('Total', totals))
  // Exact per-cohort clean-twin FPs over each cohort's own evaluated twins, beside the aggregate.
  const perCohort = cohorts.map(
    c => `${JSON.stringify(c.cohort)} ${c.cleanTwinFPs}/${c.cleanTwinSnapshotsEvaluated}`,
  )
  lines.push(
    `Clean-twin FPs per cohort: ${perCohort.join(', ') || 'none'} ` +
      `(aggregate ${totals.cleanTwinFPs}/${totals.cleanTwinSnapshotsEvaluated})`,
  )
  if (incomplete) {
    lines.push(
      `Incomplete replay (${totals.unreplayableSettlements} final settlements without replayable round state, ` +
        `${totals.databasesWithoutSnapshots} DBs without snapshots, ${totals.ambiguousPairDatabases} ambiguous pair roles, ` +
        `${totals.invalidSnapshots} invalid snapshots, ${totals.unsupportedSnapshots} unsupported snapshots, ` +
        `${totals.cleanTwinSnapshotsEvaluated} clean-twin snapshots evaluated).`,
    )
    if (missingApps.length > 0)
      lines.push(`Apps missing from run directory ${JSON.stringify(missingApps)}`)
    if (cohortsWithoutCleanTwin.length > 0)
      lines.push(
        `Cohorts without an evaluated clean twin ${JSON.stringify(cohortsWithoutCleanTwin)}`,
      )
  }
  return lines.join('\n')
}

function main(): number {
  const { values } = parseArgs({
    options: {
      'run-dir': { type: 'string' },
      apps: { type: 'string' },
      json: { type: 'boolean' },
      'fail-on-regression': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(
      `${USAGE}\nReplays saved kernel-input snapshots offline.\n` +
        'Exit code 1 indicates a veto. Exit code 2 indicates incomplete replay or an error.\n',
    )
    return 0
  }
  if (!values['run-dir']) throw new Error('--run-dir is required')
  const apps = values.apps === undefined ? [] : values.apps.split(',').map(app => app.trim())
  if (apps.includes('')) throw new Error('--apps must be a comma-separated list of app names')
  const report = replayGate2Transcripts(values['run-dir'], apps, 'parallel')
  process.stdout.write(`${values.json ? JSON.stringify(report) : render(report)}\n`)
  if (
    report.totals.cleanTwinFPs > 0 ||
    (values['fail-on-regression'] && report.totals.regressions > 0)
  )
    return 1
  return report.incomplete ? 2 : 0
}

try {
  process.exitCode = main()
} catch (error) {
  process.stderr.write(
    `replay-gate2-transcripts: ${redact(error instanceof Error ? error.message : String(error))}\n${USAGE}\n`,
  )
  process.exitCode = 2
}
