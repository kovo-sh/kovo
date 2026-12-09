#!/usr/bin/env node
/**
 * Live multi-tool all-provider preflight canary (`VELOCITY: a` principle 1): run it (<60s) before fanning out any
 * N-app × M-engine matrix so wire / provider / adapter bugs die in a minute instead of 15.
 *
 * Loads every enabled, non-breaker-`open` model profile from `$KOVO_DATA_DIR/kovo.sqlite` through the production
 * resolver (`resolveEnabledProfilesFromDataDir`, priority DESC) and sends each one — in parallel — one tiny synthetic
 * multi-tool turn through the production LLM port (`createOpenRouterLlmPort` → `buildResponsesPayload` /
 * `buildChatCompletionsPayload`, egress allowlist, retry ladder, sanitized `type/code` upstream errors). The turn
 * replays two completed tool calls, so the Responses wire must carry them interleaved `[fc1, out1, fc2, out2]`;
 * it also exercises `reasoning.effort`, auth/billing, and tool-schema acceptance.
 *
 * Usage: node scripts/preflight-provider-canary.mjs [--data-dir <dir>] [--json] [--require-all]
 *   --data-dir     Kovo data dir (default `$KOVO_DATA_DIR`, else `~/guardian-data`).
 *   --json         Print the structured report instead of the table.
 *   --require-all  Every profile must pass (default: only the top-priority profile must pass).
 *
 * Exit codes: 0 = PASS, 1 = canary failure (sanitized provider + status + error code printed), 2 = usage error.
 * Never prints keys, headers, request/response bodies, or free-text provider error messages.
 */
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  createOpenRouterLlmPort,
  resolveEnabledProfilesFromDataDir,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  buildChatCompletionsPayload,
  buildResponsesPayload,
} from '../src/server/app/kovo-scan-runtime-llm-wire.ts'
import { egressFetch } from '../src/server/boundary/egress/gateway.ts'
import { isLocalModelEnvEnabled } from '../src/domain.ts'
import { formatPreflightResult, LEGACY_PREFLIGHT_SCHEMA } from './lib/script-schemas.mjs'

/**
 * `--json` now emits the typed `kovo.preflight-canary/v1` envelope (`formatPreflightResult`); this legacy id is
 * still recognized by `parsePreflightResult` and `recall-canary-collect.mjs`.
 */
export const REPORT_SCHEMA = LEGACY_PREFLIGHT_SCHEMA
/** Wall-clock deadline per profile call (the canary as a whole must answer in under a minute). */
export const CANARY_DEADLINE_MS = 55_000
export const USAGE = `Usage: node scripts/preflight-provider-canary.mjs [--data-dir <dir>] [--json] [--require-all]`

const CALL_IDS = Object.freeze(['call_canary_1', 'call_canary_2'])

/** The synthetic two-tool-call turn: both calls already answered, so the model only has to reply. */
export function buildCanaryRequest() {
  const tool = (name, description, properties) => ({
    type: 'function',
    function: {
      name,
      description,
      parameters: { type: 'object', properties, required: Object.keys(properties) },
    },
  })
  return {
    messages: [
      { role: 'system', content: 'You are a connectivity canary. Reply with one short word.' },
      { role: 'user', content: 'Call canary_echo and canary_sum, then reply "ok".' },
      {
        role: 'assistant',
        content: null,
        tool_calls: [
          {
            id: CALL_IDS[0],
            type: 'function',
            function: { name: 'canary_echo', arguments: '{"text":"ping"}' },
          },
          {
            id: CALL_IDS[1],
            type: 'function',
            function: { name: 'canary_sum', arguments: '{"a":2,"b":3}' },
          },
        ],
      },
      { role: 'tool', tool_call_id: CALL_IDS[0], content: 'ping' },
      { role: 'tool', tool_call_id: CALL_IDS[1], content: '5' },
    ],
    tools: [
      tool('canary_echo', 'Echo the given text back.', { text: { type: 'string' } }),
      tool('canary_sum', 'Add two integers.', { a: { type: 'integer' }, b: { type: 'integer' } }),
    ],
    toolChoice: 'auto',
    reasoningEffort: 'low',
  }
}

/**
 * Serialize `request` with the production wire builder for `profile.protocol` and check the multi-tool shape:
 * Responses → `[fc1, out1, fc2, out2]`; Chat Completions → one assistant turn with both calls followed by both tool
 * results in order. Also checks `reasoning.effort` and both tool schemas survive serialization. `serialize` defaults
 * to the production builders (injectable only so tests can prove a regressed serializer is caught).
 */
export function serializeProductionPayload(profile, request) {
  return profile.protocol === 'responses'
    ? buildResponsesPayload(profile, request)
    : buildChatCompletionsPayload(profile, request)
}

export function checkMultiToolWire(profile, request, serialize = serializeProductionPayload) {
  const responses = profile.protocol === 'responses'
  const payload = serialize(profile, request)
  let order
  if (responses) {
    order = payload.input
      .filter(it => it.type === 'function_call' || it.type === 'function_call_output')
      .map(it => `${it.type === 'function_call' ? 'fc' : 'out'}:${it.call_id}`)
  } else {
    order = []
    for (const m of payload.messages) {
      if (m.role === 'assistant') for (const tc of m.tool_calls ?? []) order.push(`fc:${tc.id}`)
      if (m.role === 'tool') order.push(`out:${m.tool_call_id}`)
    }
  }
  const expected = responses
    ? CALL_IDS.flatMap(id => [`fc:${id}`, `out:${id}`])
    : [...CALL_IDS.map(id => `fc:${id}`), ...CALL_IDS.map(id => `out:${id}`)]
  const toolCount = (payload.tools ?? []).length
  const ok =
    order.join(',') === expected.join(',') &&
    payload.reasoning?.effort === request.reasoningEffort &&
    toolCount === request.tools.length
  return { ok, order }
}

const TOKEN_RE = /^[A-Za-z0-9_./-]+$/

/** Profile host only (no scheme, path, query, or userinfo); `custom` when the endpoint does not parse. */
export function providerOf(profile) {
  try {
    return new URL(profile.endpoint).hostname || 'custom'
  } catch {
    return 'custom'
  }
}

/**
 * Sanitized `{ status, errorCode }` for a failed call. Only the HTTP status and the production port's already
 * sanitized `(type/code)` suffix survive; free-text messages never do, and any token overlapping the key is masked.
 */
export function sanitizeCanaryError(err, profile) {
  const status = typeof err?.status === 'number' ? err.status : null
  const message = typeof err?.message === 'string' ? err.message : ''
  let errorCode = null
  const coded = /HTTP \d+ \(([^()\s]+)\)$/.exec(message)
  if (coded) errorCode = coded[1]
  else if (err?.name === 'CanaryDeadlineError') errorCode = 'deadline_exceeded'
  else if (status === 0) errorCode = 'transport_failure'
  else if (status !== null) errorCode = `http_${status}`
  else if (err?.name === 'LlmBudgetExceededError') errorCode = 'budget_exceeded'
  else
    errorCode = typeof err?.name === 'string' && TOKEN_RE.test(err.name) ? err.name : 'invoke_error'
  const key = profile?.apiKey ?? ''
  if (key && (errorCode.includes(key) || (errorCode.length >= 8 && key.includes(errorCode))))
    errorCode = '<redacted>'
  return { status, errorCode }
}

class CanaryDeadlineError extends Error {
  constructor() {
    super('canary deadline exceeded')
    this.name = 'CanaryDeadlineError'
  }
}

function withDeadline(promise, deadlineMs) {
  let timer
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new CanaryDeadlineError()), deadlineMs)
  })
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer))
}

const LOOPBACK_HOSTS = Object.freeze(['127.0.0.1', 'localhost'])

/**
 * `KOVO_ALLOW_LOCAL_MODEL=1` / `KOVO_OFFLINE=1` parity with `runtime/llm/provider.ts`: a profile whose endpoint is
 * literally loopback is dialed through the same egress gateway pinned to its origin plus loopback-only hosts
 * (RFC1918 / metadata stay blocked). Without the opt-in, or for any non-loopback endpoint, returns undefined so the
 * port keeps its default origin-pinned egress.
 */
function localModelFetch(profile, localModelAllowed = isLocalModelEnvEnabled()) {
  let url
  try {
    url = new URL(profile.endpoint)
  } catch {
    return undefined
  }
  if (!localModelAllowed || !LOOPBACK_HOSTS.includes(url.hostname)) return undefined
  return (input, init) =>
    egressFetch(input instanceof Request ? input.url : input, init, {
      allowedOrigins: [url.origin],
      allowedLoopbackOnlyHosts: [...LOOPBACK_HOSTS],
      followRedirects: false,
      timeoutMs: CANARY_DEADLINE_MS,
    })
}

/**
 * Production invoke: one call through `createOpenRouterLlmPort` (the scan runtime's port). `portOpts` forwards
 * `fetchImpl` / `sleepMs` for hermetic tests; the live CLI passes none (egress-allowlisted fetch, real retry ladder,
 * loopback endpoints only under the `KOVO_ALLOW_LOCAL_MODEL=1` opt-in via `localModelFetch`).
 */
export function productionInvoke(portOpts = {}) {
  return (profile, request) => {
    const fetchImpl = portOpts.fetchImpl ?? localModelFetch(profile)
    return createOpenRouterLlmPort(
      profile,
      fetchImpl ? { ...portOpts, fetchImpl } : portOpts,
    ).complete(request)
  }
}

/**
 * Send the canary turn to every profile in parallel (`Promise.allSettled`). Rows keep the input (priority) order;
 * `rank` 1 is the top-priority profile. A row passes when the call returns (HTTP 2xx); `multiToolOk` additionally
 * requires the production wire to have serialized the multi-tool turn correctly.
 */
export async function runProviderCanary({
  profiles,
  invoke,
  request = buildCanaryRequest(),
  deadlineMs = CANARY_DEADLINE_MS,
  now = () => performance.now(),
}) {
  const settled = await Promise.allSettled(
    profiles.map(async profile => {
      const wire = checkMultiToolWire(profile, request)
      const started = now()
      try {
        await withDeadline(
          Promise.resolve().then(() => invoke(profile, request)),
          deadlineMs,
        )
        return { wire, latencyMs: Math.round(now() - started), error: null }
      } catch (err) {
        return { wire, latencyMs: Math.round(now() - started), error: err }
      }
    }),
  )
  return settled.map((s, i) => {
    const profile = profiles[i]
    const outcome =
      s.status === 'fulfilled' ? s.value : { wire: null, latencyMs: null, error: s.reason }
    const failed = outcome.error !== null
    const { status, errorCode } = failed
      ? sanitizeCanaryError(outcome.error, profile)
      : { status: 200, errorCode: null }
    return {
      profile: profile.name ?? profile.model,
      model: profile.model,
      protocol: profile.protocol,
      provider: providerOf(profile),
      rank: i + 1,
      ok: !failed,
      status,
      latencyMs: outcome.latencyMs,
      multiToolOk: !failed && outcome.wire?.ok === true,
      wireOrder: outcome.wire?.order ?? [],
      errorCode,
    }
  })
}

/** PASS when the top-priority profile (or, with `requireAll`, every profile) answered with a correct multi-tool wire. */
export function canaryVerdict(rows, { requireAll = false } = {}) {
  const required = requireAll ? rows : rows.slice(0, 1)
  const failing = required.filter(r => !r.ok || !r.multiToolOk)
  const pass = rows.length > 0 && failing.length === 0
  return {
    pass,
    failing,
    reason: rows.length === 0 ? 'no_enabled_profiles' : pass ? null : 'required_profile_failed',
  }
}

export function formatCanaryTable(rows) {
  const header = ['PROFILE', 'PRIO', 'STATUS', 'LATENCY_MS', 'MULTI_TOOL_OK', 'ERROR_CODE']
  const body = rows.map(r => [
    r.profile,
    String(r.rank),
    r.status === null ? '-' : String(r.status),
    r.latencyMs === null ? '-' : String(r.latencyMs),
    r.multiToolOk ? 'yes' : 'no',
    r.errorCode ?? '-',
  ])
  const widths = header.map((h, c) => Math.max(h.length, ...body.map(row => row[c].length)))
  return [header, ...body]
    .map(row =>
      row
        .map((v, c) => v.padEnd(widths[c]))
        .join('  ')
        .trimEnd(),
    )
    .join('\n')
}

/** One sanitized line per failing required profile: `FAIL <profile> provider=<host> status=<n> error.code=<code>`. */
export function formatFailures(failing) {
  return failing.map(
    r =>
      `FAIL ${r.profile} provider=${r.provider} status=${r.status ?? '-'} error.code=${r.errorCode ?? (r.multiToolOk ? '-' : 'multi_tool_wire_mismatch')}`,
  )
}

export function parseCanaryArgs(argv, env = process.env) {
  const opts = {
    dataDir: env.KOVO_DATA_DIR || join(homedir(), 'guardian-data'),
    json: false,
    requireAll: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--json') opts.json = true
    else if (a === '--require-all') opts.requireAll = true
    else if (a === '--help' || a === '-h') opts.help = true
    else if (a === '--data-dir') {
      const v = argv[++i]
      if (!v) throw new Error('--data-dir requires a value')
      opts.dataDir = v
    } else throw new Error(`unknown argument: ${a}`)
  }
  opts.dataDir = resolve(opts.dataDir)
  return opts
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  let opts
  try {
    opts = parseCanaryArgs(argv)
  } catch (err) {
    console.error(`${err.message}\n${USAGE}`)
    return 2
  }
  if (opts.help) {
    console.log(USAGE)
    return 0
  }
  const profiles = (deps.resolveProfiles ?? resolveEnabledProfilesFromDataDir)(opts.dataDir)
  const rows = await runProviderCanary({ profiles, invoke: deps.invoke ?? productionInvoke() })
  const verdict = canaryVerdict(rows, { requireAll: opts.requireAll })
  if (opts.json) {
    console.log(formatPreflightResult({ requireAll: opts.requireAll, ...verdict, rows }))
  } else {
    console.log(
      rows.length > 0
        ? formatCanaryTable(rows)
        : 'no enabled, non-open-circuit model profiles found',
    )
    console.log(verdict.pass ? 'PASS' : `FAIL (${verdict.reason})`)
  }
  for (const line of formatFailures(verdict.failing)) console.error(line)
  return verdict.pass ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then(
    code => process.exit(code),
    err => {
      // Pre-call failures (data dir / credential pin): no provider has been contacted, nothing secret in scope.
      console.error(
        `preflight-provider-canary: ${err?.name ?? 'Error'}: ${err?.message ?? String(err)}`,
      )
      process.exit(1)
    },
  )
}
