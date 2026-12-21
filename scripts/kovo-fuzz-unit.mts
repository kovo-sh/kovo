#!/usr/bin/env node
/**
 * `kovo-fuzz-unit`: seeded, air-gapped grammar fuzzing of one pure target function behind a stdio harness (`fuzzUnit`).
 *
 *   node scripts/kovo-fuzz-unit.mts --spec <file.json>
 *
 * Spec (JSON): { "image": "<local image>", "command": ["<argv inside the container>"],
 *   "mount"?: { "source": "<host dir>", "target": "<container dir>" },   (read-only bind of the harness source)
 *   "grammar": { "start": "<s>", "rules": { "<s>": ["...<x>..."], ... } }, "seed": <int>,
 *   "budget": { "inputs": <n>, "compactEvaluations": <n>, "maxDerivationDepth": <n> } }
 *
 * The harness speaks NDJSON on stdio: it prints {"ready":true}, then answers every {"id":n,"input":"..."} line in
 * order with {"id":n,"verdict":"holds"|"violated","detail"?:"..."}, evaluating the caller's invariant itself. Each
 * container runs `--network none --read-only` with 512 MiB / 1 CPU / 64 pids, non-root, `--cap-drop=ALL`,
 * `no-new-privileges`, `--pull never`, and a 5 s wall cap, launched through the lab engine path (SANDBOX-RULE
 * re-check, `docker` CLI on a local Unix socket, process group reaped on exit).
 * Prints the JSON result (ddmin-compacted counterexamples, telemetry). Exit 0 fuzzed to budget, 1 rejected spec or
 * halted (see `outcome.reason`), 2 usage / spec parse error.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import {
  fuzzUnit,
  engineUnitChannel,
  type CfgGrammar,
  type UnitHarnessMount,
} from '../src/server/verify/fuzzer/index.ts'

const USAGE = `Usage: node scripts/kovo-fuzz-unit.mts --spec <file.json>

Spec: { "image": "app-a-harness:local", "command": ["node", "/harness/run.mjs"],
        "mount": { "source": "./harness", "target": "/harness" },
        "grammar": { "start": "<s>", "rules": { "<s>": ["a<s>", "/<s>", ""] } }, "seed": 1,
        "budget": { "inputs": 10000, "compactEvaluations": 500, "maxDerivationDepth": 12 } }

Harness protocol (NDJSON on stdio): print {"ready":true}; answer each {"id":n,"input":"..."} in order with
{"id":n,"verdict":"holds"|"violated","detail":"..."}.`

interface Spec {
  readonly image: string
  readonly command: readonly string[]
  readonly mount?: { readonly source: string; readonly target: string }
  readonly grammar: CfgGrammar
  readonly seed: number
  readonly budget: {
    readonly inputs: number
    readonly compactEvaluations: number
    readonly maxDerivationDepth: number
  }
}

function parseSpec(text: string): Spec | string {
  const raw: unknown = JSON.parse(text)
  if (typeof raw !== 'object' || raw === null) return 'spec must be a JSON object'
  const s = raw as Partial<Spec>
  if (typeof s.image !== 'string') return 'spec.image must be a string'
  if (
    !Array.isArray(s.command) ||
    s.command.length === 0 ||
    !s.command.every(a => typeof a === 'string')
  )
    return 'spec.command must be a non-empty array of strings'
  if (
    s.mount !== undefined &&
    (typeof s.mount.source !== 'string' || typeof s.mount.target !== 'string')
  )
    return 'spec.mount must be { source, target }'
  if (
    typeof s.grammar?.start !== 'string' ||
    typeof s.grammar.rules !== 'object' ||
    s.grammar.rules === null
  )
    return 'spec.grammar must be { start, rules }'
  for (const n of [
    s.seed,
    s.budget?.inputs,
    s.budget?.compactEvaluations,
    s.budget?.maxDerivationDepth,
  ]) {
    if (typeof n !== 'number' || !Number.isFinite(n))
      return 'spec.seed and every spec.budget field must be finite numbers'
  }
  return s as Spec
}

async function main(argv: readonly string[]): Promise<number> {
  let values: { spec?: string; help?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        spec: { type: 'string' },
        help: { type: 'boolean', default: false },
      },
      strict: true,
    }).values
  } catch (err) {
    process.stderr.write(
      `kovo-fuzz-unit: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    return 2
  }
  if (values.help === true) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  if (values.spec === undefined) {
    process.stderr.write(`kovo-fuzz-unit: --spec is required\n${USAGE}\n`)
    return 2
  }
  let spec: Spec | string
  try {
    spec = parseSpec(readFileSync(values.spec, 'utf8'))
  } catch (err) {
    spec = err instanceof Error ? err.message : String(err)
  }
  if (typeof spec === 'string') {
    process.stderr.write(`kovo-fuzz-unit: invalid spec: ${spec}\n`)
    return 2
  }
  const mount: UnitHarnessMount =
    spec.mount === undefined
      ? { kind: 'none' }
      : { kind: 'bind_readonly', source: resolve(spec.mount.source), target: spec.mount.target }
  await using teardown = new AsyncDisposableStack()
  const controller = new AbortController()
  process.once('SIGINT', () => controller.abort())
  process.once('SIGTERM', () => controller.abort())
  const result = await fuzzUnit(
    {
      target: { image: spec.image, command: spec.command, mount },
      grammar: spec.grammar,
      seed: spec.seed,
      budget: spec.budget,
      signal: controller.signal,
    },
    {
      open: engineUnitChannel(teardown, process.env),
      sleep: (ms, signal) =>
        delay(ms, undefined, { signal }).catch((err: unknown) => {
          if (signal.aborted) return
          throw err
        }),
      now: () => performance.now(),
    },
  )
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  return result.kind === 'fuzzed' && result.outcome.kind === 'budget_spent' ? 0 : 1
}

process.exitCode = await main(process.argv.slice(2))
