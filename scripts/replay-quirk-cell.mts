#!/usr/bin/env node
/**
 * replay-quirk-cell — deterministically replay ONE zero-LLM quirk-matrix cell from its id + seed, optionally shrinking
 * the counterexample under a locked failure signature and emitting a corpus entry.
 *
 *   node scripts/replay-quirk-cell.mts --registry <cells-module> --cell <id> --seed <hex>
 *        [--shrink] [--max-runs <n>] [--trace] [--emit-corpus <path>] [--json]
 *
 * The registry module exports `quirkCells: Record<string, QuirkCellDefinition>` (see
 * `tests/helpers/quirk-kit/ratchet-and-shrink.ts`). Exit codes: 0 = outcome matches the cell polarity (vuln confirmed /
 * clean rejected), 1 = counterexample reproduced, 2 = usage / registry error, 3 = the cell itself crashed.
 */
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  shrinkQuirkCounterexample,
  signatureOf,
} from '../tests/helpers/quirk-kit/ratchet-and-shrink.ts'
import type {
  QuirkCellDefinition,
  QuirkCellOutcome,
  ShrinkResult,
} from '../tests/helpers/quirk-kit/ratchet-and-shrink.ts'

const TAG = 'replay-quirk-cell'
const DEFAULT_MAX_RUNS = 500

export interface ReplayArgs {
  readonly registry: string
  readonly cell: string
  readonly seed: number
  readonly shrink: boolean
  readonly maxRuns: number
  readonly trace: boolean
  readonly emitCorpus: string | null
  readonly json: boolean
}

export interface ReplayReport {
  readonly cell: string
  readonly seedHex: string
  readonly outcome: QuirkCellOutcome
  readonly reproduced: boolean
  readonly shrink: ShrinkResult | null
}

class UsageError extends Error {}

export function parseSeedHex(raw: string): number {
  if (!/^(0x)?[0-9a-f]{1,8}$/i.test(raw))
    throw new UsageError(`--seed must be 1-8 hex digits (optionally 0x-prefixed), got ${raw}`)
  return Number.parseInt(raw.replace(/^0x/i, ''), 16) >>> 0
}

function parseFlags(argv: readonly string[]) {
  return parseArgs({
    args: [...argv],
    strict: true,
    options: {
      registry: { type: 'string' },
      cell: { type: 'string' },
      seed: { type: 'string' },
      shrink: { type: 'boolean', default: false },
      'max-runs': { type: 'string' },
      trace: { type: 'boolean', default: false },
      'emit-corpus': { type: 'string' },
      json: { type: 'boolean', default: false },
    },
  })
}

export function parseReplayArgs(argv: readonly string[]): ReplayArgs {
  let flags: ReturnType<typeof parseFlags>
  try {
    flags = parseFlags(argv)
  } catch (err) {
    throw new UsageError(err instanceof Error ? err.message : String(err))
  }
  const { values } = flags
  for (const req of ['registry', 'cell', 'seed'] as const)
    if (!values[req]) throw new UsageError(`--${req} is required`)
  const maxRuns = values['max-runs'] === undefined ? DEFAULT_MAX_RUNS : Number(values['max-runs'])
  if (!Number.isInteger(maxRuns) || maxRuns < 1)
    throw new UsageError('--max-runs must be a positive integer')
  return {
    registry: values.registry!,
    cell: values.cell!,
    seed: parseSeedHex(values.seed!),
    shrink: values.shrink,
    maxRuns,
    trace: values.trace,
    emitCorpus: values['emit-corpus'] ?? null,
    json: values.json,
  }
}

export async function loadQuirkCell(
  registryPath: string,
  cellId: string,
): Promise<QuirkCellDefinition> {
  const mod = (await import(pathToFileURL(resolve(registryPath)).href)) as { quirkCells?: unknown }
  const cells = mod.quirkCells
  if (typeof cells !== 'object' || cells === null)
    throw new UsageError(`${registryPath} does not export quirkCells`)
  const cell = (cells as Record<string, QuirkCellDefinition | undefined>)[cellId]
  if (!cell)
    throw new UsageError(`unknown cell ${cellId}; known: ${Object.keys(cells).sort().join(', ')}`)
  return cell
}

export async function replayQuirkCell(
  args: ReplayArgs,
  cell: QuirkCellDefinition,
  trace: (line: string) => void,
): Promise<ReplayReport> {
  const exec = (quirks: readonly string[], knobs: Readonly<Record<string, number>>) =>
    cell.run({ quirks, knobs, seed: args.seed, trace: args.trace ? trace : () => {} })
  const outcome = await exec(cell.quirks, cell.knobs)
  const reproduced = cell.polarity === 'vuln' ? !outcome.confirmed : outcome.confirmed
  const shrink =
    args.shrink && reproduced
      ? await shrinkQuirkCounterexample(
          { quirks: cell.quirks, knobs: cell.knobs },
          {
            run: async cx => signatureOf(await exec(cx.quirks, cx.knobs)),
            knobFloors: cell.knobFloors,
            maxRuns: args.maxRuns,
          },
        )
      : null
  return { cell: args.cell, seedHex: `0x${args.seed.toString(16)}`, outcome, reproduced, shrink }
}

function corpusEntry(r: ReplayReport): object {
  const cx = r.shrink?.minimal ?? null
  return {
    cell: r.cell,
    seed: r.seedHex,
    signature: signatureOf(r.outcome),
    reproduced: r.reproduced,
    minimal: cx,
  }
}

function human(r: ReplayReport): string {
  const o = r.outcome
  const lines = [
    `${TAG}: cell=${r.cell} seed=${r.seedHex} polarity=${o.polarity}`,
    `  outcome: confirmed=${o.confirmed} round1=${o.round1Confirmed} stage=${o.failedStage ?? '-'} reason=${o.reasonCode} by=${o.adjudicator}`,
    `  ${r.reproduced ? 'COUNTEREXAMPLE REPRODUCED' : 'outcome matches polarity'}`,
  ]
  if (r.shrink) {
    const s = r.shrink
    lines.push(
      `  shrink: ${s.original.quirks.length} -> ${s.minimal.quirks.length} quirks in ${s.runs} runs${s.exhausted ? ' (budget exhausted)' : ''}`,
    )
    lines.push(
      `  minimal quirks: [${s.minimal.quirks.join(', ')}] knobs: ${JSON.stringify(s.minimal.knobs)}`,
    )
  }
  return lines.join('\n')
}

export async function main(argv: readonly string[]): Promise<number> {
  try {
    const args = parseReplayArgs(argv)
    const cell = await loadQuirkCell(args.registry, args.cell)
    const report = await replayQuirkCell(args, cell, line =>
      process.stderr.write(`[trace] ${line}\n`),
    )
    if (args.emitCorpus)
      writeFileSync(args.emitCorpus, `${JSON.stringify(corpusEntry(report), null, 2)}\n`)
    process.stdout.write(`${args.json ? JSON.stringify(report) : human(report)}\n`)
    return report.reproduced ? 1 : 0
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`${TAG}: ${err.message}\n`)
      return 2
    }
    // A crashing cell is a harness failure, never a reproduced counterexample: give it its own exit code.
    process.stderr.write(
      `${TAG}: cell crashed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`,
    )
    return 3
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv.slice(2))
}
