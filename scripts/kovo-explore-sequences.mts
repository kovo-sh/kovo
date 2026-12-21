#!/usr/bin/env node
/**
 * `kovo-explore-sequences`: budgeted stateful ordering & concurrency exploration of a multi-step workflow
 * (`exploreSequences`).
 *
 *   node scripts/kovo-explore-sequences.mts --spec <file.json> --base-url <url>
 *
 * Spec (JSON): { "steps": [ <step>, ... ], "seed": <int>, "rps": <req/s>,
 *   "budget": { "sends": <n>, "compactSends": <n>, "maxSequenceLength": <n>, "raceWidth": <n> } }
 * where <step> is one of
 *   { "id", "role": "setup"|"act"|"mutate", "request": { "method", "path", "headers"?, "body"? }, "bind"?: [...] }
 *   { "id", "role": "revoke", "request": {...}, "bind"?: [...], "affects": ["<step id>", ...] }
 *   { "id", "role": "replay", "of": "<step id>" }
 * and a binding is { "slot": "<slot path>", "from": { "step": "<earlier step id>", "pointer": "<RFC 6901 pointer>" } }.
 *
 * Requests go to `<base-url><request.path>` via `fetch` under the target-load policy (429 / 5xx pacing, circuit
 * breaker, per-origin RPS and in-flight ceilings). Prints the JSON result (ddmin-compacted anomaly witnesses,
 * telemetry). Exit 0 explored, 1 rejected spec or halted, 2 usage / spec parse error.
 */
import { readFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import {
  exploreSequences,
  type FuzzPorts,
  type SequenceStep,
  type StepBinding,
} from '../src/server/verify/fuzzer/index.ts'

const USAGE = `Usage: node scripts/kovo-explore-sequences.mts --spec <file.json> --base-url <url>

Spec: { "steps": [
          { "id": "login", "role": "setup", "request": { "method": "POST", "path": "/login", "body": "{}",
            "headers": { "content-type": "application/json" } } },
          { "id": "read", "role": "act", "request": { "method": "GET", "path": "/me?token=x" },
            "bind": [{ "slot": "query.token", "from": { "step": "login", "pointer": "/token" } }] },
          { "id": "logout", "role": "revoke", "affects": ["read"], "request": { "method": "POST", "path": "/logout" } },
          { "id": "again", "role": "replay", "of": "read" } ],
        "seed": 1, "rps": 10, "budget": { "sends": 300, "compactSends": 100, "maxSequenceLength": 3, "raceWidth": 2 } }`

interface RawRequest {
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}

interface Spec {
  readonly steps: readonly SequenceStep[]
  readonly seed: number
  readonly rps: number
  readonly budget: {
    readonly sends: number
    readonly compactSends: number
    readonly maxSequenceLength: number
    readonly raceWidth: number
  }
}

function parseBindings(raw: unknown, id: string): StepBinding[] | string {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return `step "${id}": bind must be an array`
  for (const b of raw as Partial<StepBinding>[]) {
    if (
      typeof b?.slot !== 'string' ||
      typeof b.from?.step !== 'string' ||
      typeof b.from.pointer !== 'string'
    )
      return `step "${id}": every binding must be { slot, from: { step, pointer } }`
  }
  return raw as StepBinding[]
}

const isOriginRelative = (path: string): boolean => path.startsWith('/') && !path.startsWith('//')

function parseRequest(raw: unknown, id: string): RawRequest | string {
  const r = raw as Partial<RawRequest> | undefined
  if (typeof r?.method !== 'string' || typeof r.path !== 'string')
    return `step "${id}": request.method/path must be strings`
  if (!isOriginRelative(r.path))
    return `step "${id}": request.path must start with a single '/' (it is appended to --base-url)`
  return r as RawRequest
}

function parseStep(raw: unknown): SequenceStep | string {
  if (typeof raw !== 'object' || raw === null) return 'every step must be an object'
  const s = raw as {
    id?: unknown
    role?: unknown
    request?: unknown
    bind?: unknown
    affects?: unknown
    of?: unknown
  }
  if (typeof s.id !== 'string') return 'every step needs a string id'
  const id = s.id
  switch (s.role) {
    case 'replay':
      return typeof s.of === 'string'
        ? { role: 'replay', id, of: s.of }
        : `step "${id}": replay needs "of"`
    case 'setup':
    case 'act':
    case 'mutate':
    case 'revoke': {
      const request = parseRequest(s.request, id)
      if (typeof request === 'string') return request
      const bind = parseBindings(s.bind, id)
      if (typeof bind === 'string') return bind
      const envelope = {
        method: request.method,
        path: request.path,
        headers: request.headers ?? {},
        ...(request.body === undefined ? {} : { body: request.body }),
      }
      if (s.role !== 'revoke') return { role: s.role, id, request: envelope, bind }
      if (!Array.isArray(s.affects) || !s.affects.every(a => typeof a === 'string'))
        return `step "${id}": revoke needs "affects": [step ids]`
      return { role: 'revoke', id, request: envelope, bind, affects: s.affects as string[] }
    }
    default:
      return `step "${id}": role must be setup, act, mutate, revoke or replay`
  }
}

function parseSpec(text: string): Spec | string {
  const raw: unknown = JSON.parse(text)
  if (typeof raw !== 'object' || raw === null) return 'spec must be a JSON object'
  const s = raw as {
    steps?: unknown
    seed?: unknown
    rps?: unknown
    budget?: Partial<Spec['budget']>
  }
  if (!Array.isArray(s.steps)) return 'spec.steps must be an array'
  const steps: SequenceStep[] = []
  for (const rawStep of s.steps) {
    const step = parseStep(rawStep)
    if (typeof step === 'string') return step
    steps.push(step)
  }
  const b = s.budget
  for (const n of [s.seed, s.rps, b?.sends, b?.compactSends, b?.maxSequenceLength, b?.raceWidth]) {
    if (typeof n !== 'number' || !Number.isFinite(n))
      return 'spec.seed, spec.rps and every spec.budget field must be finite numbers'
  }
  return { steps, seed: s.seed as number, rps: s.rps as number, budget: b as Spec['budget'] }
}

/**
 * `<base-url><path>` (string concatenation, so a base path prefix survives); fails closed on a path that is not
 * origin-relative or that resolves off the base origin, whose RPS / in-flight ceilings would no longer apply.
 */
function targetUrl(baseUrl: URL, path: string): URL {
  if (!isOriginRelative(path))
    throw new Error(`request path must start with a single '/': ${JSON.stringify(path)}`)
  const prefix = baseUrl.pathname.endsWith('/') ? baseUrl.pathname.slice(0, -1) : baseUrl.pathname
  const url = new URL(`${baseUrl.origin}${prefix}${path}`)
  if (url.origin !== baseUrl.origin)
    throw new Error(`request path ${JSON.stringify(path)} leaves the base origin ${baseUrl.origin}`)
  return url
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
      `kovo-explore-sequences: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    return 2
  }
  if (values.help === true) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  if (values.spec === undefined || values['base-url'] === undefined) {
    process.stderr.write(`kovo-explore-sequences: --spec and --base-url are required\n${USAGE}\n`)
    return 2
  }
  let spec: Spec | string
  try {
    spec = parseSpec(readFileSync(values.spec, 'utf8'))
  } catch (err) {
    spec = err instanceof Error ? err.message : String(err)
  }
  if (typeof spec === 'string') {
    process.stderr.write(`kovo-explore-sequences: invalid spec: ${spec}\n`)
    return 2
  }
  const baseUrl = new URL(values['base-url'])
  const ports: FuzzPorts = {
    send: async (req, signal) => {
      const res = await fetch(targetUrl(baseUrl, req.path), {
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
  const result = await exploreSequences(
    {
      steps: spec.steps,
      seed: spec.seed,
      origin: baseUrl.origin,
      requestedRps: spec.rps,
      budget: spec.budget,
      signal: controller.signal,
    },
    ports,
  )
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  return result.kind === 'explored' && result.outcome.kind !== 'halted' ? 0 : 1
}

process.exitCode = await main(process.argv.slice(2))
