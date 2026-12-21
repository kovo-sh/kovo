#!/usr/bin/env node
/**
 * KOVO-NEXT-P7A `$0` contrastive trajectory miner CLI (zero network, read-only SQLite).
 *
 *   node scripts/mine-contrastive-trajectories.mts --runs <dir1,dir2,...> [--json] [--out <report.md>] [--help]
 *
 * Each `--runs` entry is a run directory (holding `kovo.sqlite`, or `data/` / `kovo-data/kovo.sqlite`) or a
 * `kovo.sqlite` path. Default stdout is the Markdown report; `--json` prints the JSON report; `--out` also writes the
 * Markdown report to a file (mode 600). Library: `scripts/lib/contrastive-trajectory-miner.mts`.
 *
 * Exit codes: 0 report emitted; 1 usage error; 2 fail closed (a missing, empty or corrupt database: a typed
 * diagnostic on stderr, plus a `{ "ok": false, "diagnostics": [...] }` document on stdout under `--json`).
 */
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  MineFailedError,
  mineContrastiveTrajectories,
  renderReportJson,
  renderReportMarkdown,
} from './lib/contrastive-trajectory-miner.mts'

const USAGE = `Usage: node scripts/mine-contrastive-trajectories.mts --runs <dir1,dir2,...> [--json] [--out <report.md>] [--help]`

function main(argv: readonly string[]): number {
  let values: { runs?: string; json?: boolean; out?: string; help?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        runs: { type: 'string' },
        json: { type: 'boolean' },
        out: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
      strict: true,
    }).values
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n${USAGE}\n`)
    return 1
  }
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const inputs = (values.runs ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(s => s.length > 0)
  if (inputs.length === 0) {
    process.stderr.write(`--runs is required\n${USAGE}\n`)
    return 1
  }
  try {
    const report = mineContrastiveTrajectories(inputs)
    const md = renderReportMarkdown(report)
    if (values.out) writeFileSync(resolve(values.out), md, { mode: 0o600 })
    process.stdout.write(values.json ? renderReportJson(report) : md)
    return 0
  } catch (err) {
    if (!(err instanceof MineFailedError)) throw err
    process.stderr.write(`${err.message}\n`)
    if (values.json)
      process.stdout.write(
        `${JSON.stringify({ ok: false, diagnostics: err.diagnostics }, null, 2)}\n`,
      )
    return 2
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href)
  process.exitCode = main(process.argv.slice(2))
