#!/usr/bin/env node
/**
 * `kovo-explore-grammar`: seeded grammar-driven differential exploration of one wire slot (`exploreGrammar`).
 *
 *   node scripts/kovo-explore-grammar.mts --spec <file.json> --base-url <url>
 *
 * Spec (JSON): { "request": { "method", "path", "headers"?, "body"? }, "slot": "<slot path>",
 *   "grammar": { "start": "<s>", "rules": { "<s>": ["...<x>..."], ... } }, "seed": <int>, "rps": <req/s>,
 *   "budget": { "exploreSends": <n>, "compactSends": <n>, "maxDerivationDepth": <n> } }
 *
 * Requests go to `<base-url><request.path>` via `fetch` under the target-load policy (429 / 5xx pacing, circuit
 * breaker, per-origin RPS ceiling). Prints the JSON result (baseline fingerprint, ddmin-compacted frontier, telemetry).
 * Exit 0 explored, 1 rejected spec or halted before the baseline answered, 2 usage / spec parse error.
 */
import { readFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import {
  exploreGrammar,
  type CfgGrammar,
  type FuzzPorts,
} from '../src/server/verify/fuzzer/index.ts'

const USAGE = `Usage: node scripts/kovo-explore-grammar.mts --spec <file.json> --base-url <url>

Spec: { "request": { "method", "path", "headers"?, "body"? }, "slot": "<slot path>",
        "grammar": { "start": "<s>", "rules": { "<s>": ["a<s>", "b"] } }, "seed": 1, "rps": 5,
        "budget": { "exploreSends": 200, "compactSends": 200, "maxDerivationDepth": 8 } }`

interface Spec {
  readonly request: {
    readonly method: string
    readonly path: string
    readonly headers?: Record<string, string>
    readonly body?: string
  }
  readonly slot: string
  readonly grammar: CfgGrammar
  readonly seed: number
  readonly rps: number
  readonly budget: {
    readonly exploreSends: number
    readonly compactSends: number
    readonly maxDerivationDepth: number
  }
}

function parseSpec(text: string): Spec | string {
  const raw: unknown = JSON.parse(text)
  if (typeof raw !== 'object' || raw === null) return 'spec must be a JSON object'
  const s = raw as Partial<Spec>
  if (typeof s.request?.method !== 'string' || typeof s.request.path !== 'string')
    return 'spec.request.method/path must be strings'
  if (typeof s.slot !== 'string') return 'spec.slot must be a string'
  if (
    typeof s.grammar?.start !== 'string' ||
    typeof s.grammar.rules !== 'object' ||
    s.grammar.rules === null
  ) {
    return 'spec.grammar must be { start, rules }'
  }
  for (const n of [
    s.seed,
    s.rps,
    s.budget?.exploreSends,
    s.budget?.compactSends,
    s.budget?.maxDerivationDepth,
  ]) {
    if (typeof n !== 'number' || !Number.isFinite(n))
      return 'spec.seed, spec.rps and every spec.budget field must be finite numbers'
  }
  return s as Spec
}

async function main(argv: readonly string[]): Promise<number> {
  let values: { spec?: string; 'base-url'?: string; help?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        spec: { type: 'string' },
        'base-url': { type: 'string' },
        help: { type: 'boolean', default: false },
      },
      strict: true,
    }).values
  } catch (err) {
    process.stderr.write(
      `kovo-explore-grammar: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    return 2
  }
  if (values.help === true) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  if (values.spec === undefined || values['base-url'] === undefined) {
    process.stderr.write(`kovo-explore-grammar: --spec and --base-url are required\n${USAGE}\n`)
    return 2
  }
  let spec: Spec | string
  try {
    spec = parseSpec(readFileSync(values.spec, 'utf8'))
  } catch (err) {
    spec = err instanceof Error ? err.message : String(err)
  }
  if (typeof spec === 'string') {
    process.stderr.write(`kovo-explore-grammar: invalid spec: ${spec}\n`)
    return 2
  }
  const baseUrl = new URL(values['base-url'])
  const ports: FuzzPorts = {
    send: async (req, signal) => {
      const res = await fetch(new URL(req.path, baseUrl), {
        method: req.method,
        headers: req.headers,
        ...(req.body === undefined ? {} : { body: req.body }),
        signal,
      })
      return {
        status: res.status,
        headers: res.headers,
        body: await res.text(),
        serverLog: { kind: 'unobserved' },
      }
    },
    now: () => Date.now(),
    sleep: (ms, signal) =>
      delay(ms, undefined, { signal }).catch((err: unknown) => {
        if (signal.aborted) return
        throw err
      }),
  }
  const controller = new AbortController()
  process.once('SIGINT', () => controller.abort())
  process.once('SIGTERM', () => controller.abort())
  const result = await exploreGrammar(
    {
      envelope: {
        method: spec.request.method,
        path: spec.request.path,
        headers: spec.request.headers ?? {},
        ...(spec.request.body === undefined ? {} : { body: spec.request.body }),
      },
      slot: spec.slot,
      grammar: spec.grammar,
      seed: spec.seed,
      origin: baseUrl.origin,
      requestedRps: spec.rps,
      budget: spec.budget,
      signal: controller.signal,
    },
    ports,
  )
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  return result.kind === 'explored' ? 0 : 1
}

process.exitCode = await main(process.argv.slice(2))
