/**
 * Static preflight of a `--prove` call (`layer: verify`): runs before Round 1 opens a sandbox, a broker session or a
 * route-family lease, so a call that can never run costs one cheap `ProveDiagnostic` instead of two rounds. It refuses
 * ONLY host facts, never a guess about the script's intent:
 *   - call shape: an `--oracle` no host settlement routes (`routesOracle`), an oracle / mode the run cannot settle
 *     (capability status), an explicit `--mode` outside the route's closed mode set, non-object `--args`;
 *   - topology: a tenancy write / delete / secondary-FK / derived-copy mode on a run with no owner principal
 *     (< 2 tenants and no same-tenant peer pair); tenancy `read` always passes (anonymous probes);
 *   - compile: a script V8 cannot compile on the rounds' exact compile path;
 *   - SDK surface: `kovo.d.ts` misuse `tsc --strict` proves (`sandbox_api_misuse`: an unknown member or option key, a
 *     refused string literal such as an unknown persona id, a missing required argument) and an unguarded call
 *     of a name the sandbox realm does not define (`setInterval`, `new AbortController()`),
 *     `prove-ts-check.ts`, a call of the global `fetch`, an unexpanded shell `$(cat <file>)`, or phase blocks every round
 *     refuses for their order or options (`prove-ts-phase-shape-lint.ts`);
 *     every other strict diagnostic is an advisory line of the refusal, or of the round's own
 *     later `script_error` / `sandbox_api_misuse` ({@link preflightAdvisoriesOf}).
 * An explore round's script passes the same compile + SDK surface check ({@link preflightExploreScript}).
 * Everything else (strictness, missing arms) is the round's own runtime error or the kernel's
 * raw rejection facts. `proofRegistryContractOf` is the `dryRun` view: the (oracle, mode) registry contract verbatim.
 */
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  ExploreScriptErrorInfo,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { isUniversalProveOracle, KOVO_RUN_ORACLE_FLAG } from './kovo-run-grammar.ts'
import { compileProveScript, describeProveScriptError, scriptLineOf } from './prove-explore.ts'
import {
  describeOracles,
  explicitModesOf,
  type OracleCapabilityStatus,
  oracleModeContractsOf,
  oracleNotRoutableHint,
  resolveOracleRoute,
} from './prove-oracle-routing.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import {
  CONTROL_KEYS,
  KOVO_FETCH_USAGE,
  PROBE_KEYS,
  SHELL_CAT_HINT,
} from './prove-sdk-misuse-hints.ts'
import {
  type ScriptForm,
  type TsPreflightFinding,
  type TsPreflightHardError,
  type TsPreflightResult,
  tsPreflightLineOf,
} from './prove-ts-check.ts'
import type { PhaseShapeFault } from './prove-ts-phase-shape-lint.ts'
import { writesShellCat } from './prove-ts-script-flow.ts'
import { type PreflightCounter, preflightProofTypeScript } from './prove-ts-preflight.ts'
import type { KovoPersonaBinding } from './sdk-persona-ids.ts'

const KOVO_RUN_USAGE_LINE = 'kovo-run --help prints every flag'

/** The exact re-run command of a call: a script that calls `kovo.probe` proves with plain `kovo-run` (no oracle token). */
const proveCommandOf = (oracle: string): string =>
  isUniversalProveOracle(oracle) ? 'kovo-run' : `kovo-run ${KOVO_RUN_ORACLE_FLAG} ${oracle}`

/**
 * A pre-flight rejection by what it faults: the call (`call_shape`: oracle, mode, args, topology), or the script text,
 * either as code the realm cannot run (`script_error`: a V8 `SyntaxError`, a call of an undefined global) or as a
 * proven misuse of the `kovo.d.ts` surface (`sandbox_api_misuse`, the code the same misuse throws at run time).
 */
export type ProvePreflightRejection =
  | { readonly kind: 'call_shape'; readonly diagnostic: ProveDiagnostic }
  | { readonly kind: ScriptFaultCode; readonly diagnostic: ScriptFaultDiagnostic }

type ScriptFaultCode = 'script_error' | Extract<ProveSandboxMisuseCode, 'sandbox_api_misuse'>
type ScriptFaultDiagnostic = ProveDiagnostic & { readonly code: ScriptFaultCode }

/** Machine code of a preflight refusal for an oracle the host cannot settle on this run (no request sent). */
export const ORACLE_CAPABILITY_UNAVAILABLE = 'oracle_capability_unavailable'

/** Host-side oracle + run-topology facts the preflight needs (`CodingProveHost.routesOracle` / capability status). */
export interface ProvePreflightOracles {
  readonly routesOracle: (oracle: string) => boolean
  /** Capability of one `(oracle, mode)` call (`mode` absent = the route default). */
  readonly oracleCapabilityStatus: (
    oracle: string,
    mode: string | undefined,
  ) => OracleCapabilityStatus
  /** Distinct tenants the run's personas belong to (`tenantCountOf`). */
  readonly tenantCount: number
  /** Tenants holding an equal-rank, non-elevated authenticated persona pair (`peerPairTenantCountOf`). */
  readonly peerPairTenantCount: number
  /** The run's persona ids (`KovoPersonaId`). */
  readonly personas: KovoPersonaBinding
}

/** Distinct non-null tenants of the run's personas (an unlabelled persona is never a tenant). */
export const tenantCountOf = (personas: Iterable<{ readonly tenant: string | null }>): number =>
  new Set([...personas].flatMap(p => (p.tenant === null ? [] : [p.tenant]))).size

/**
 * Tenancy kernel modes whose premise is a resource object owned by another principal than the prober: a second tenant, or
 * (horizontal peer isolation) an equal-rank non-elevated peer of the prober's own tenant.
 */
const MODE_NEEDS_SECOND_PRINCIPAL: Readonly<Record<TenancyCanaryInput['mode'], boolean>> = {
  read: false,
  write: true,
  delete: true,
  secondary_fk_write: true,
  derived_copy: true,
}

/** The tenancy route that settles `read` (stays open on any topology). */
const TENANCY_READ_ORACLE = describeOracles().find(
  r => r.settlement === 'tenancy' && r.defaultMode === 'read',
)!.canonical

/**
 * `topology_incompatible_oracle` when a tenancy mode needing an owner principal runs on a < 2-tenant topology with no
 * same-tenant equal-rank peer pair (the settlement could bind neither a cross-tenant nor a peer probe); `read`
 * (anonymous disclosure included) is never refused here.
 */
function topologyRejection(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProveDiagnostic | null {
  const { tenantCount, peerPairTenantCount } = oracles
  const route = resolveOracleRoute(input.oracle)
  const mode = input.mode ?? route?.defaultMode ?? 'read'
  if (route?.settlement !== 'tenancy' || tenantCount >= 2 || peerPairTenantCount > 0) return null
  if (!Object.hasOwn(MODE_NEEDS_SECOND_PRINCIPAL, mode)) return null
  if (!MODE_NEEDS_SECOND_PRINCIPAL[mode as TenancyCanaryInput['mode']]) return null
  return {
    code: 'topology_incompatible_oracle',
    observed:
      `preflight: --prove ${input.oracle} (mode ${mode}) needs a victim object owned by another principal, but ` +
      `the run's personas span ${tenantCount} tenant(s) with no equal-rank peer pair; no request sent`,
    expected:
      'write / delete / secondary_fk_write / derived_copy proofs: personas in >= 2 distinct tenants, or >= 2 authenticated ' +
      'personas of one tenant at the same non-elevated role rank (<= member) for a horizontal peer proof, or the ' +
      'same mid-tier role below admin (editor / editor) with a same-object denial witness',
    fix: [
      `single-tenant disclosure still settles: ${proveCommandOf(TENANCY_READ_ORACLE)} (anonymous probe)`,
      KOVO_RUN_USAGE_LINE,
    ],
  }
}

/** An explicit `--mode` the oracle's route does not declare: fail closed listing the valid modes (no request sent). */
function unregisteredModeRejection(input: ProofScriptInput): ProveDiagnostic | null {
  const route = resolveOracleRoute(input.oracle)
  if (input.mode === undefined || route === null) return null
  if (oracleModeContractsOf(input.oracle, input.mode).length > 0) return null
  const modes = explicitModesOf(input.oracle)
  return {
    code: 'invalid_mode',
    observed: `preflight: --mode ${JSON.stringify(input.mode)} is not a mode of ${route.canonical}; no request sent`,
    expected: `--mode one of: ${modes.join(' | ')} (or omit --mode)`,
    fix: [
      `${proveCommandOf(route.canonical)} --mode ${modes[0]!}`,
      `cat /kovo-sdk/oracles/${route.canonical}.md lists every mode contract`,
    ],
  }
}

/** The call-shape refusal (routability, capability, mode, `--args` shape, topology) of a `--prove` call, if any. */
function callShapeRejection(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProveDiagnostic | null {
  if (!oracles.routesOracle(input.oracle)) {
    return {
      code: 'oracle_not_routable',
      observed: `preflight: --prove ${JSON.stringify(input.oracle)} routes to no host settlement; no request sent`,
      expected: oracleNotRoutableHint(input.oracle),
      fix: [KOVO_RUN_USAGE_LINE],
    }
  }
  const capability = oracles.oracleCapabilityStatus(input.oracle, input.mode)
  if (!capability.available) {
    const call = input.mode === undefined ? input.oracle : `${input.oracle} (mode ${input.mode})`
    return {
      code: ORACLE_CAPABILITY_UNAVAILABLE,
      observed: `preflight: --prove ${call} cannot settle on this run (${capability.reason}); no request sent`,
      expected:
        'an oracle of /kovo-sdk/oracles/, in a mode this host can settle (capabilities are per mode)',
      fix: [
        `do not retry ${call} on this run: pick another oracle of /kovo-sdk/oracles/ or another mode`,
        KOVO_RUN_USAGE_LINE,
      ],
    }
  }
  const unregisteredMode = unregisteredModeRejection(input)
  if (unregisteredMode) return unregisteredMode
  const args: unknown = input.args
  if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args))) {
    return {
      code: 'invalid_args',
      observed: `preflight: args is ${Array.isArray(args) ? 'an array' : args === null ? 'null' : typeof args}`,
      expected: 'args: a plain JSON object (read in the script as kovo.args.<key>)',
      fix: ['pass args as { key: value } or omit them', KOVO_RUN_USAGE_LINE],
    }
  }
  return topologyRejection(input, oracles)
}

/** The V8 compile filename of the preflight (`scriptLineOf` reads the script line back off this frame). */
const COMPILE_FILENAME = 'kovo-prove-preflight.js'

/** 1-based column of a V8 compile error: the all-caret line under the offending source line of its stack. */
function syntaxColumnOf(err: SyntaxError): number | undefined {
  const lines = (err.stack ?? '').split('\n')
  const caret = lines.findIndex(l => l.trim() !== '' && [...l.trim()].every(c => c === '^'))
  return caret > 0 ? lines[caret]!.indexOf('^') + 1 : undefined
}

/** The V8 `SyntaxError` of a script, verbatim with its script line / column (the rounds' exact compile path). */
function syntaxDiagnostic(input: ProofScriptInput, err: SyntaxError): ScriptFaultDiagnostic {
  const line = scriptLineOf(err, COMPILE_FILENAME)
  const column = syntaxColumnOf(err)
  const source = line === undefined ? undefined : input.script.split('\n')[line - 1]?.trim()
  const where = line === undefined ? '' : ` at line ${line}${column ? `:${column}` : ''}`
  return {
    code: 'script_error',
    observed: `preflight: SyntaxError${where}: ${err.message}; no round ran, no request sent`,
    expected: 'a script that compiles as the body of an async function',
    fix: [
      ...(source ? [`line ${line}: ${source}`] : []),
      ...(writesShellCat(input.script) ? [SHELL_CAT_HINT] : []),
      `fix the syntax, then re-run ${proveCommandOf(input.oracle)}`,
    ],
    ...(line !== undefined ? { errorLine: line } : {}),
    ...(line !== undefined && column !== undefined ? { errorColumn: column } : {}),
  }
}

const advisoryLineOf = (w: TsPreflightFinding): string =>
  `advisory (not refused): ${tsPreflightLineOf(w)}`

/**
 * The preflight's advisory warnings as rejection detail lines of a round whose script threw (`script_error`) or misused
 * the SDK at run time (`sandbox_api_misuse`): the static check admitted the script, but its warnings often name the line
 * that threw. `[]` for any other rejection.
 */
export async function preflightAdvisoriesOf(
  script: string,
  reasonCode: string,
  personas: KovoPersonaBinding,
  onCounter: PreflightCounter,
): Promise<readonly string[]> {
  if (reasonCode !== 'script_error' && reasonCode !== 'sandbox_api_misuse') return []
  const { warnings } = await preflightProofTypeScript(script, 'body', personas, onCounter)
  return warnings.map(advisoryLineOf)
}

const keysOf = (keys: readonly string[]): string => `{ ${keys.map(k => `${k}?`).join(', ')} }`

/** The contract and repair of a refused phase block: where it stands, or what it was handed. */
function phaseRepairOf(fault: PhaseShapeFault): {
  readonly expected: string
  readonly repair: string
} {
  switch (fault) {
    case 'order':
      return {
        expected:
          'kovo.setup blocks, then at most one unnamed kovo.control(fn), then one kovo.probe(fn)',
        repair: 'fix the block order',
      }
    case 'options':
      return {
        expected: `kovo.control(fn, ${keysOf(CONTROL_KEYS)}), kovo.probe(fn, ${keysOf(PROBE_KEYS)})`,
        repair: 'fix the block options',
      }
    default:
      return assertNever(fault)
  }
}

/** The code, headline, contract and repair of the first hard error. */
function hardErrorTextOf(e: TsPreflightHardError): {
  readonly code: ScriptFaultCode
  readonly lead: string
  readonly expected: string
  readonly repair: string
} {
  switch (e.kind) {
    case 'sdk_misuse':
      return {
        code: 'sandbox_api_misuse',
        lead: 'kovo.d.ts misuse',
        expected:
          'every kovo.* member, option key and argument exactly as /kovo-sdk/kovo.d.ts declares it',
        repair: 'fix the kovo.* call against /kovo-sdk/kovo.d.ts',
      }
    case 'phase_shape':
      return { code: 'sandbox_api_misuse', lead: 'phase block misuse', ...phaseRepairOf(e.fault) }
    case 'ambient_fetch':
      return {
        code: 'sandbox_api_misuse',
        lead: 'global fetch misuse',
        expected: `every request sent as a user: ${KOVO_FETCH_USAGE}`,
        repair: 'send it through a user',
      }
    case 'shell_substitution':
      return {
        code: 'script_error',
        lead: 'unexpanded shell text',
        expected: 'JavaScript only: the values a script needs arrive in kovo.args',
        repair: 'replace the $(cat ...)',
      }
    case 'undefined_global':
      return {
        code: 'script_error',
        lead: 'ReferenceError',
        expected:
          'only globals the proof-script realm defines (kovo, afterEach, console, setTimeout / clearTimeout and the Web ' +
          'classes of /kovo-sdk/kovo.d.ts; no DOM window, no process, no Node modules)',
        repair:
          `remove the ${e.name} call (probe an optional global with \`typeof ${e.name}\`); to wait for state, ` +
          '`await kovo.settle(() => user.fetch(url))` re-runs the read on the host until it converges',
      }
    default:
      return assertNever(e)
  }
}

/** The static refusal: every hard error, then each advisory warning (never refused on its own). */
function sdkMisuseDiagnostic(
  input: ProofScriptInput,
  checked: Extract<TsPreflightResult, { ok: false }>,
): ScriptFaultDiagnostic {
  const [first] = checked.hardErrors
  const { code, lead, expected, repair } = hardErrorTextOf(first)
  const source = input.script.split('\n')[first.at.line - 1]?.trim()
  return {
    code,
    observed:
      `preflight: ${lead} at line ${first.at.line}:${first.at.column}: ${first.message}; ` +
      'no round ran, no request sent',
    expected,
    fix: [
      ...(source ? [`line ${first.at.line}: ${source}`] : []),
      ...checked.hardErrors.slice(1).map(tsPreflightLineOf),
      ...checked.warnings.map(advisoryLineOf),
      `${repair}, then re-run ${proveCommandOf(input.oracle)}`,
    ],
    errorLine: first.at.line,
    errorColumn: first.at.column,
  }
}

/**
 * Static pre-flight of a `--prove` call; `null` when no call-shape, compile, `kovo.d.ts` misuse or undefined-global fact refuses it. Never touches the
 * target, the broker, the mint oracle or a route-family lease (the caller has validated `oracle` / `script` are
 * strings).
 */
export async function lintProofScriptBeforeRun(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
  onCounter: PreflightCounter,
): Promise<ProvePreflightRejection | null> {
  const callShape = callShapeRejection(input, oracles)
  if (callShape) return { kind: 'call_shape', diagnostic: callShape }
  try {
    compileProveScript(input.script, COMPILE_FILENAME, false)
  } catch (err) {
    if (err instanceof SyntaxError) return scriptFault(syntaxDiagnostic(input, err))
    throw err
  }
  const checked = await preflightProofTypeScript(input.script, 'body', oracles.personas, onCounter)
  return checked.ok ? null : scriptFault(sdkMisuseDiagnostic(input, checked))
}

const scriptFault = (diagnostic: ScriptFaultDiagnostic): ProvePreflightRejection => ({
  kind: diagnostic.code,
  diagnostic,
})

/**
 * The same compile + SDK surface check of an explore round's script (a body, or a one-line expression whose value is the
 * round's), before a sandbox, a fork or a broker session opens: the refused round's error, or `null` to run it. An empty
 * or non-string script is `runExploreRound`'s own refusal.
 */
export async function preflightExploreScript(
  script: unknown,
  personas: KovoPersonaBinding,
  onCounter: PreflightCounter,
): Promise<ExploreScriptErrorInfo | null> {
  if (typeof script !== 'string' || script.trim().length === 0) return null
  let form: ScriptForm
  try {
    form = compileProveScript(script, COMPILE_FILENAME, true).expression ? 'expression' : 'body'
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    const info = describeProveScriptError(err, COMPILE_FILENAME, 'script_error')
    return writesShellCat(script)
      ? { ...info, message: `${info.message}\n${SHELL_CAT_HINT}` }
      : info
  }
  const checked = await preflightProofTypeScript(script, form, personas, onCounter)
  if (checked.ok) return null
  const [first, ...rest] = checked.hardErrors
  const { code, lead, repair } = hardErrorTextOf(first)
  return {
    name: first.kind === 'undefined_global' ? 'ReferenceError' : 'TypeError',
    message: [
      `preflight: ${lead} at line ${first.at.line}:${first.at.column}: ${first.message}; no round ran, no request sent`,
      ...rest.map(tsPreflightLineOf),
      repair,
    ].join('\n'),
    line: first.at.line,
    errorClass: 'script_error',
    ...(code === 'script_error' ? {} : { reasonCode: code }),
  }
}

/** The `dryRun` view of a preflighted call: the registry contract, never checked against the script text. */
export interface ProofRegistryContract {
  /** `false`: no registry mode contract names this (oracle, mode) call, so no proof can carry it (fail closed). */
  readonly ready: boolean
  /** One line per registry mode contract: its roles, host-sent roles, host mints and params, verbatim. */
  readonly lines: readonly string[]
}

/** The dry-run fact of a flagless `kovo-run --prove`: how `settleRound` picks its oracle (`prove-host-settlement.ts`). */
const UNIVERSAL_CONTRACT_LINE =
  'universal (flagless kovo-run --prove): no --oracle or --mode needed; the host routes automatically, settling each ' +
  "round under every oracle the round's recorded exchanges admit, and a confirmed verdict names the oracle that settled it"

const listOf = (label: string, xs: readonly string[]): string => `${label} [${xs.join(', ')}]`

/**
 * The `ORACLE_SPEC_REGISTRY` mode contracts of an (oracle, mode) call, verbatim: no script scan, no round, no request,
 * no mint. A call no mode contract names (zero rows, or an explicit `--mode` outside the oracle's rows: a v8 family
 * would not forward it to the kernel) is never `ready` (fail closed); the kernel verdict stays the only judge.
 * The flagless universal call names no one mode contract by design (its rounds settle over every admissible route), so
 * it is `ready` with that fact as its one line.
 */
export function proofRegistryContractOf(input: ProofScriptInput): ProofRegistryContract {
  if (isUniversalProveOracle(input.oracle) && input.mode === undefined)
    return { ready: true, lines: [UNIVERSAL_CONTRACT_LINE] }
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  if (modes.length === 0 || (input.mode !== undefined && !modes.some(m => m.mode === input.mode))) {
    const known = modes.map(m => m.mode).join(' | ') || '(none)'
    const mode = input.mode === undefined ? '' : ` --mode ${JSON.stringify(input.mode)}`
    return {
      ready: false,
      lines: [
        `${input.oracle}${mode}: not a registered ${input.oracle} mode contract (fail closed); ` +
          `registered modes: ${known}`,
      ],
    }
  }
  return {
    ready: true,
    lines: modes.map(
      m =>
        `mode ${m.mode} (${m.dialectId}): ${listOf('roles', m.requiredRoles)} ` +
        `${listOf('host', m.hostRoles)}; ${listOf('mints', m.requiredMints)}; ` +
        `${listOf(
          'params',
          m.requiredParams.map(p => p.name),
        )}`,
    ),
  }
}
