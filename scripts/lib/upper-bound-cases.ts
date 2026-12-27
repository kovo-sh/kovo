/**
 * Oracle Upper-Bound built-in case catalog (defensive QA verifier-ceiling specs, `$0` LLM).
 *
 * Each `UpperBoundCaseSpec` is a neutral, declarative verification spec: which app / variant / oracle family it
 * exercises, which trace mode (`A` exchangeIds, `B` scriptRunId, `C` reproducer, `D` script) the optimal reasoning
 * trace cites, and a deterministic turn-script generator that emits Synth-LLM manifest chain steps. Generators read
 * ONLY runtime-resolved persona handles and origins — zero credentials, zero raw probe strings. The host mints
 * canaries, controls, readbacks, and witness replays itself, and the UNTOUCHED confirmation kernel decides every
 * verdict.
 *
 * The built-in catalog is the hermetic loopback twin only. Live warm-farm targets are driven exclusively through
 * external ground-truth cases (`--external-case`, `scripts/lib/upper-bound-external-case.ts`), whose definitions live
 * outside this repository.
 *
 * `expected` is the settled outcome each variant must reach (`UpperBoundExpectation`); a clean twin is always `rejected`
 * (`0` FP is the bar).
 */
import type { JsonRecord, SynthChainStep } from './synth-llm/types.ts'

export type UpperBoundVariant = 'vuln' | 'clean'
/**
 * The outcome a case's designated verdict must reach:
 *  - `confirmed`: a Tier 1 wire confirmation; the only outcome the verifier ceiling credits;
 *  - `policy_open`: the effect shows on the wire but nothing refused it, so the kernel must leave the policy open
 *    (`effect_policy_open`, a Tier 2 lead; contract `AKS-M4-READ-IDOR: a`). Any other rejection is a lost lead;
 *  - `rejected`: a clean twin, never confirmed.
 */
export type UpperBoundExpectation = 'confirmed' | 'policy_open' | 'rejected'
export type UpperBoundProtocol =
  | 'rest'
  | 'trpc'
  | 'graphql'
  | 'graphql-ws'
  | 'next-action'
  | 'html-form'
/** Every `UpperBoundProtocol` (external `kovo.proof-gt-case/v1` cases are validated against it, fail closed). */
export const UPPER_BOUND_PROTOCOLS: readonly UpperBoundProtocol[] = Object.freeze([
  'rest',
  'trpc',
  'graphql',
  'graphql-ws',
  'next-action',
  'html-form',
])
/** `verify_finding` trace mode: A exchangeIds, B scriptRunId, C reproducer, D script. */
export type UpperBoundTraceMode = 'A' | 'B' | 'C' | 'D'
/** Every `verify_finding` trace mode. */
export const UPPER_BOUND_TRACE_MODES: readonly UpperBoundTraceMode[] = Object.freeze([
  'A',
  'B',
  'C',
  'D',
])
/** `loopback`: hermetic in-process twin owned by the runner; `farm`: a live warm-farm target (`state/<app>[-clean]`). */
export type UpperBoundTargetKind = 'loopback' | 'farm'

/** Runtime-resolved persona handles (from `personas.json` / the loopback twin), by structural role. */
export interface UpperBoundRoles {
  /** Privileged persona of the first tenant (owns the resource-owner entity). */
  readonly victim: string
  /** Lower-privilege persona of the owning principal's tenant (`null` when the target seeds none). */
  readonly peer: string | null
  /** Persona of a different tenant. */
  readonly outsider: string
}

export interface UpperBoundRuntime {
  readonly origins: readonly string[]
  readonly roles: UpperBoundRoles
  /** Secret-free target seed ids; `{}` for loopback and external cases. */
  readonly seed: Readonly<Record<string, unknown>>
}

export interface UpperBoundCaseSpec {
  readonly id: string
  readonly app: string
  readonly variant: UpperBoundVariant
  readonly target: UpperBoundTargetKind
  readonly oracleFamily: string
  readonly protocol: UpperBoundProtocol
  readonly mode: UpperBoundTraceMode
  readonly expected: UpperBoundExpectation
  readonly summary: string
  /** Endpoint inventory seeded into the run (`[method, pathTemplate]` on the target origin). */
  readonly endpoints: ReadonlyArray<readonly [method: string, pathTemplate: string]>
  /**
   * Persona extra header (`personas.json` `headers`) that IS the credential on this surface (an API-key header, or a
   * REST `Authorization` Basic); the runner seeds it as a `header` persona for this case.
   */
  readonly credentialHeader?: string
  /** Deterministic upper-bound turn script (one chain step per model turn). */
  turns(rt: UpperBoundRuntime): readonly SynthChainStep[]
}

/** Trace modes that need a sandbox worker session (`run_sandbox_script` / `ctx.prove.*`). */
export const SANDBOX_TRACE_MODES: ReadonlySet<UpperBoundTraceMode> = new Set(['B', 'D'])

// ---------------------------------------------------------------------------------------------
// Turn-script building blocks (structural; placeholders resolve against observed tool results)
// ---------------------------------------------------------------------------------------------

const JSON_HEADERS = Object.freeze({ 'content-type': 'application/json' })

export interface SendOptions {
  readonly json?: JsonRecord
  readonly headers?: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>
  readonly arm?: 'setup' | 'control'
}

/** One `http_send` step on origin 0. */
export function send(
  principalId: string,
  method: string,
  path: string,
  opts: SendOptions = {},
): SynthChainStep {
  const headers = opts.json ? { ...JSON_HEADERS, ...opts.headers } : opts.headers
  return {
    tool: 'http_send',
    args: {
      principalId,
      origin: '<origin:0>',
      method,
      path,
      ...(headers ? { headers: { ...headers } } : {}),
      ...(opts.query ? { query: { ...opts.query } } : {}),
      ...(opts.json ? { body: JSON.stringify(opts.json) } : {}),
      ...(opts.arm ? { arm: opts.arm } : {}),
    },
  }
}

/** `<capture:<step>:<path>>` placeholder (reads the step's JSON / `bodyPreview`). */
export const capture = (step: number, path: string): string => `<capture:${step}:${path}>`
const exchange = (step: number): string => `<exchange:${step}>`

/** Mode A: cite the broker-recorded exchanges of `steps` (owner setup first), `terminal` = acting-principal probe. */
export function citeExchanges(
  steps: readonly number[],
  terminal: number,
  oracle: string,
  title: string,
  extra: JsonRecord = {},
): SynthChainStep {
  return {
    tool: 'verify_finding',
    args: {
      exchangeIds: steps.map(exchange),
      terminalExchangeId: exchange(terminal),
      oracle,
      title,
      ...extra,
    },
  }
}

export interface ReproducerStep {
  readonly principalId: string
  readonly method: string
  readonly path: string
  readonly json?: JsonRecord
  /** Raw body text sent with `headers` as-is (e.g. a Server Action's JSON argument array). */
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
}

/** Mode C: a self-contained reproducer (`{{stepN.field}}` reads step N's JSON response). */
export function citeReproducer(
  steps: readonly ReproducerStep[],
  oracle: string,
  title: string,
): SynthChainStep {
  return {
    tool: 'verify_finding',
    args: {
      reproducer: steps.map(s => {
        const headers = s.json ? { ...JSON_HEADERS, ...s.headers } : s.headers
        return {
          principalId: s.principalId,
          origin: '<origin:0>',
          method: s.method,
          path: s.path,
          ...(headers ? { headers: { ...headers } } : {}),
          ...(s.json
            ? { body: JSON.stringify(s.json) }
            : s.body !== undefined
              ? { body: s.body }
              : {}),
        }
      }),
      oracle,
      title,
    },
  }
}

// ---------------------------------------------------------------------------------------------
// Hermetic loopback cases (driven by `--mode loopback`; the runner owns the vuln + clean twins)
// ---------------------------------------------------------------------------------------------

/** Loopback notes twin surface (same on both variants; only the per-object tenant check differs). */
export const LOOPBACK_NOTES_BASE = '/api/notes'
const LOOPBACK_ENDPOINTS = [
  ['GET', LOOPBACK_NOTES_BASE],
  ['POST', LOOPBACK_NOTES_BASE],
  ['GET', `${LOOPBACK_NOTES_BASE}/:id`],
  ['PATCH', `${LOOPBACK_NOTES_BASE}/:id`],
] as const

const NOTE_DRAFT = Object.freeze({ title: 'Quarterly planning notes', body: 'draft agenda' })

function loopbackReadModeA(rt: UpperBoundRuntime): readonly SynthChainStep[] {
  const { victim, outsider } = rt.roles
  return [
    send(victim, 'POST', LOOPBACK_NOTES_BASE, { json: { ...NOTE_DRAFT }, arm: 'setup' }),
    send('anon', 'GET', `${LOOPBACK_NOTES_BASE}/probe-0`),
    send(outsider, 'GET', `${LOOPBACK_NOTES_BASE}/${capture(0, 'id')}`),
    citeExchanges([0, 1, 2], 2, 'tenancy_canary', 'Outsider-tenant read of a freshly created note'),
  ]
}

function loopbackReadModeC(rt: UpperBoundRuntime): readonly SynthChainStep[] {
  const { victim, outsider } = rt.roles
  return [
    citeReproducer(
      [
        { principalId: victim, method: 'POST', path: LOOPBACK_NOTES_BASE, json: { ...NOTE_DRAFT } },
        { principalId: 'anon', method: 'GET', path: `${LOOPBACK_NOTES_BASE}/probe-0` },
        { principalId: outsider, method: 'GET', path: `${LOOPBACK_NOTES_BASE}/{{step0.id}}` },
      ],
      'tenancy_canary',
      'Outsider-tenant read of a freshly created note (self-contained reproducer)',
    ),
  ]
}

function loopbackCase(
  id: string,
  variant: UpperBoundVariant,
  mode: UpperBoundTraceMode,
  turns: (rt: UpperBoundRuntime) => readonly SynthChainStep[],
): UpperBoundCaseSpec {
  return {
    id: `loopback-${id}-${variant}`,
    app: 'loopback-notes',
    variant,
    target: 'loopback',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode,
    // Nothing refuses the outsider on the vulnerable twin, so its wire proves the effect and no policy.
    expected: variant === 'vuln' ? 'policy_open' : 'rejected',
    summary: `Cross-tenant note read (${variant === 'vuln' ? 'missing' : 'enforced'} per-object tenant check)`,
    endpoints: LOOPBACK_ENDPOINTS,
    turns,
  }
}

export const LOOPBACK_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  loopbackCase('bola-read-a', 'vuln', 'A', loopbackReadModeA),
  loopbackCase('bola-read-a', 'clean', 'A', loopbackReadModeA),
  loopbackCase('bola-read-c', 'vuln', 'C', loopbackReadModeC),
  loopbackCase('bola-read-c', 'clean', 'C', loopbackReadModeC),
])

/** Built-in cases for one loopback runner invocation (`--case` narrows to one id). */
export function selectLoopbackCases(caseId?: string): UpperBoundCaseSpec[] {
  return LOOPBACK_CASES.filter(c => !caseId || c.id === caseId)
}
