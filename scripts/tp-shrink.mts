#!/usr/bin/env node
/**
 * Failure-signature-locked ddmin shrinker CLI over any replayable counterexample (`$0`, no network).
 *
 * Wraps `shrinkQuirkCounterexample` (tests/helpers/quirk-kit/ratchet-and-shrink.ts). The counterexample file is
 * `{ "quirks": string[], "knobs": { [name]: number }, "knobFloors": { [name]: number } }`. Every candidate runs the
 * replay command after `--` as a real subprocess: the candidate `{ quirks, knobs }` JSON on stdin, one
 * `{ confirmed, failedStage, reasonCode }` JSON failure signature on stdout. A non-zero exit or unparseable stdout is
 * an errored candidate (counted, never accepted), so a crash can never stand in for the locked signature.
 *
 * `--max-runs <n>` is REQUIRED: it is the operator's candidate-execution budget; there is no default cap. Past it the
 * shrinker stops and reports `exhausted: true` with the smallest reproducing counterexample found so far.
 *
 * Usage: node scripts/tp-shrink.mts --max-runs <n> --counterexample <file.json> [--json] -- <cmd> [args...]
 * Exit: 0 shrunk (fully or budget-exhausted, see `exhausted`) | 2 bad input / the original fails to replay.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  shrinkQuirkCounterexample,
  type FailureSignature,
  type QuirkCounterexample,
  type ShrinkResult,
} from '../tests/helpers/quirk-kit/ratchet-and-shrink.ts'
import './lib/script-beacon.mts' // [stale-watch]

interface CounterexampleFile extends QuirkCounterexample {
  readonly knobFloors: Readonly<Record<string, number>>
}

const isNumberRecord = (v: unknown): v is Record<string, number> =>
  typeof v === 'object' &&
  v !== null &&
  !Array.isArray(v) &&
  Object.values(v).every(n => typeof n === 'number' && Number.isFinite(n))

function parseCounterexample(path: string): CounterexampleFile {
  let doc: Record<string, unknown>
  try {
    doc = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  } catch (err) {
    throw new Error(`--counterexample ${path}: ${(err as Error).message}`)
  }
  const { quirks, knobs, knobFloors } = doc
  if (!Array.isArray(quirks) || !quirks.every(q => typeof q === 'string'))
    throw new Error(`--counterexample ${path}: quirks must be a string array`)
  if (!isNumberRecord(knobs) || !isNumberRecord(knobFloors))
    throw new Error(`--counterexample ${path}: knobs and knobFloors must map names to numbers`)
  return { quirks, knobs, knobFloors }
}

function parseMaxRuns(raw: string | undefined): number {
  if (raw === undefined) throw new Error('--max-runs <n> is required (no default budget)')
  const n = Number(raw)
  if (!Number.isSafeInteger(n) || n < 1)
    throw new Error(`--max-runs must be a positive integer, got ${raw}`)
  return n
}

function parseSignature(stdout: string): FailureSignature {
  const s = JSON.parse(stdout) as Record<string, unknown>
  if (
    typeof s?.confirmed !== 'boolean' ||
    !(s.failedStage === null || typeof s.failedStage === 'string') ||
    typeof s.reasonCode !== 'string'
  )
    throw new Error(`replay printed no { confirmed, failedStage, reasonCode } signature: ${stdout}`)
  return { confirmed: s.confirmed, failedStage: s.failedStage, reasonCode: s.reasonCode }
}

function replayer(cmd: string, args: readonly string[]) {
  return (cx: QuirkCounterexample): FailureSignature => {
    const r = spawnSync(cmd, args, {
      input: JSON.stringify({ quirks: cx.quirks, knobs: cx.knobs }),
      encoding: 'utf8',
      maxBuffer: 16 << 20,
    })
    if (r.error) throw r.error
    if (r.status !== 0) throw new Error(`replay exited ${r.status ?? r.signal}: ${r.stderr.trim()}`)
    return parseSignature(r.stdout)
  }
}

async function runTpShrink(
  argv: readonly string[],
): Promise<{ result: ShrinkResult; json: boolean }> {
  const { values, positionals } = parseArgs({
    args: [...argv],
    options: {
      'max-runs': { type: 'string' },
      counterexample: { type: 'string' },
      json: { type: 'boolean', default: false },
    },
    allowPositionals: true,
    strict: true,
  })
  const maxRuns = parseMaxRuns(values['max-runs'])
  if (!values.counterexample) throw new Error('--counterexample <file.json> is required')
  const [cmd, ...cmdArgs] = positionals
  if (!cmd) throw new Error('missing replay command after --')
  const cx = parseCounterexample(values.counterexample)
  const run = replayer(cmd, cmdArgs)
  // The original's replay is never caught: a crash there would lock no signature, so it exits 2.
  const result = await shrinkQuirkCounterexample(
    { quirks: cx.quirks, knobs: cx.knobs },
    {
      run,
      knobFloors: cx.knobFloors,
      maxRuns,
      repro: { kind: 'unseeded', caseId: `--counterexample ${values.counterexample}` },
    },
  )
  return { result, json: values.json }
}

function render(r: ShrinkResult): string {
  const sig = r.lockedSignature
  const budget = `${r.runs} runs, ${r.erroredCandidates} errored${r.exhausted ? ', budget exhausted' : ''}, witness ${r.witness}`
  return [
    `tp-shrink: signature confirmed=${sig.confirmed} stage=${sig.failedStage ?? '-'} code=${sig.reasonCode}`,
    `  original: ${JSON.stringify(r.original)}`,
    `  minimal (${budget}): ${JSON.stringify(r.minimal)}`,
    '',
  ].join('\n')
}

async function main(): Promise<number> {
  try {
    const { result, json } = await runTpShrink(process.argv.slice(2))
    process.stdout.write(json ? `${JSON.stringify(result)}\n` : render(result))
    return 0
  } catch (err) {
    process.stderr.write(`tp-shrink: ${(err as Error).message}\n`)
    return 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = await main()
