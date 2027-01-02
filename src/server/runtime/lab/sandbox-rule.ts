/**
 * SANDBOX-RULE argv monitor: a per-verb, default-deny allowlist grammar for every container-engine argv the lab
 * spawns. Anything the grammar does not name is rejected (unknown verbs, sub-verbs, global options and flags), so a
 * new engine capability is denied until it is reviewed into the grammar here.
 *
 * Parsing mirrors the engine CLI (pflag): `--flag value` and `--flag=value` normalise to the same check, grouped
 * short flags (`-it`, `-u0`) expand exactly as the CLI expands them, and `run` / `create` / `exec` stop parsing at
 * the first positional (the image / container) while every other verb keeps parsing flags after positionals.
 *
 * Every `run` / `create` must drop all capabilities, set `no-new-privileges`, run as a non-root numeric `uid:gid` (one
 * exception: {@link VOLUME_READER}), and name its network and its `--log-driver` (`sandbox-rule-log-driver.ts`)
 * explicitly; a `relay` disables logging. Bind mounts may never expose a container-engine control socket
 * (or a directory that contains one).
 *
 * Worker portability forms (c58 M4) are admitted only in their exact safe shapes: `--group-add <gid>` with a positive
 * numeric GID, `--add-host <alias>:127.0.0.1` (`sandbox-rule-add-host.ts`), `--userns keep-id:uid=<n>,gid=<n>`
 * with positive numeric ids, and `relabel=private` (SELinux `:Z`) on an already-validated bind `--mount`.
 *
 * c58 launch forms: `logs [--timestamps] --tail <n>` for bounded log reads. `--env-file`, `image load` and custom
 * `seccomp=` profiles stay refused: no production launcher emits them, so the admission boundary never widens for
 * them (re-admit one only together with its live producer). `--mount` key aliases
 * (`src`/`source`, `dst`/`destination`/`target`, `ro`/`readonly`) canonicalise to one field each; naming one field
 * twice through different aliases is refused, so the engine can never pick a different alias than the check read.
 */
import { checkHostName, checkLabAddHost, checkNetworkAlias } from './sandbox-rule-add-host.ts'
import { checkLabBridgeIp, checkLabDnsServer } from './sandbox-rule-dns.ts'
import { checkLogDriver } from './sandbox-rule-log-driver.ts'
import { checkMount, checkReadOnlyVolumeMount, checkVolume } from './sandbox-rule-mounts.ts'
import { checkContainerNetwork, checkNetworkConnectTarget } from './sandbox-rule-network.ts'
import { s0FreezeProblem, type S0FreezeVerb } from './sandbox-rule-s0-freeze.ts'

/** Engine verbs with a reviewed grammar; `volume` / `network` / `image` / `container` dispatch on a sub-verb. */
export type SandboxRuleVerb =
  | 'run'
  | 'create'
  | 'start'
  | 'stop'
  | 'exec'
  | 'cp'
  | 'build'
  | 'volume'
  | 'network'
  | 'rm'
  | 'inspect'
  | 'logs'
  | 'ps'
  | 'pull'
  | 'image'
  | 'container'
  | 'version'
  | 'info'
  | 'stats'
  | S0FreezeVerb

/**
 * `lab`: any lab-run container. `relay`: a lab container that forwards traffic and must never log it. `worker`: a
 * sandbox worker-backend container (same grammar as `lab`; the runner resolves the validated worker endpoint).
 */
export type SandboxRuleRole = 'lab' | 'relay' | 'worker'

type ViolationCode =
  | 'unknown_verb'
  | 'flag_not_allowlisted'
  | 'forbidden_value'
  | 'missing_required'
  | 'malformed'

class SandboxRuleViolation extends Error {
  readonly code: ViolationCode

  constructor(code: ViolationCode, verb: string, detail: string) {
    super(`SANDBOX-RULE violation [${code}] ${verb}: ${detail}`)
    this.name = 'SandboxRuleViolation'
    this.code = code
  }
}

/** A value check returns null when allowed, else the reason the value is forbidden. */
type ValueCheck = (value: string, role: SandboxRuleRole) => string | null

type FlagSpec = { readonly kind: 'bool' } | { readonly kind: 'value'; readonly check: ValueCheck }

interface ParsedArgv {
  /** Canonical long flag -> every value seen, in order (`'true'` / `'false'` for booleans). */
  readonly values: Map<string, string[]>
  readonly positionals: string[]
}

type Fail = (code: ViolationCode, detail: string) => never

interface Grammar {
  /** Canonical long spelling (`--user`) -> spec. */
  readonly flags: ReadonlyMap<string, FlagSpec>
  /** Single-letter short spelling (`u`) -> canonical long spelling. */
  readonly short: ReadonlyMap<string, string>
  /** False for verbs whose CLI stops parsing flags at the first positional (`run`, `create`, `exec`). */
  readonly interspersed: boolean
  readonly finish: (parsed: ParsedArgv, role: SandboxRuleRole, fail: Fail) => void
}

type VerbGrammar =
  | { readonly kind: 'leaf'; readonly grammar: Grammar }
  | { readonly kind: 'group'; readonly sub: ReadonlyMap<string, Grammar> }

// ---------------------------------------------------------------------------
// Value checks
// ---------------------------------------------------------------------------

const BOOL: FlagSpec = { kind: 'bool' }
const ANY: FlagSpec = { kind: 'value', check: () => null }

function oneOf(...allowed: string[]): FlagSpec {
  return {
    kind: 'value',
    check: value => (allowed.includes(value) ? null : `value "${value}" is not allowlisted`),
  }
}

function valueFlag(check: ValueCheck): FlagSpec {
  return { kind: 'value', check }
}

/** Numeric, non-root `uid[:gid]`; names are refused because the image may map them to uid 0. */
function nonRootUser(requireGroup: boolean): FlagSpec {
  return valueFlag(value => {
    const match = /^(\d+)(?::(\d+))?$/.exec(value)
    if (!match || (requireGroup && match[2] === undefined)) {
      return `user "${value}" must be a numeric ${requireGroup ? 'uid:gid' : 'uid[:gid]'}`
    }
    const ids = [match[1], match[2]].filter((id): id is string => id !== undefined).map(Number)
    if (ids.some(id => !Number.isSafeInteger(id) || id === 0)) {
      return `user "${value}" resolves to uid/gid 0`
    }
    return null
  })
}

const CONTAINER_NETWORK = valueFlag(checkContainerNetwork)

const CAP_DROP_ALL = valueFlag(value =>
  /^all$/i.test(value) ? null : `--cap-drop "${value}" (only ALL is allowlisted)`,
)

const NO_NEW_PRIVILEGES_VALUES: readonly string[] = [
  'no-new-privileges',
  'no-new-privileges:true',
  'no-new-privileges=true',
]

/** `no-new-privileges` only: seccomp / apparmor / label overrides are never admitted. */
const SECURITY_OPT = valueFlag(value =>
  NO_NEW_PRIVILEGES_VALUES.includes(value) ? null : `--security-opt "${value}" is not allowlisted`,
)

/** `KEY=VALUE` only (keys may hold `.` / `-`): a bare `-e KEY` copies the host process value into the container. */
const ENV_ASSIGNMENT = valueFlag(value =>
  /^[A-Za-z_][A-Za-z0-9_.-]*=/.test(value) ? null : `env "${value}" must be an explicit KEY=VALUE`,
)

const POSITIVE_INT = valueFlag(value =>
  /^[1-9]\d*$/.test(value) ? null : `"${value}" must be a positive integer`,
)

/** Supplementary group: a positive numeric GID only (never `0`, a group name, or podman `keep-groups`). */
const GROUP_ADD = valueFlag(value =>
  /^[1-9]\d*$/.test(value) && Number.isSafeInteger(Number(value))
    ? null
    : `--group-add "${value}" must be a positive numeric gid`,
)

/** Rootless Podman `keep-id` remap onto a positive numeric `uid` / `gid` (never `host` or a uid/gid 0 mapping). */
const USERNS_KEEP_ID = valueFlag(value => {
  const match = /^keep-id:uid=([1-9]\d*),gid=([1-9]\d*)$/.exec(value)
  return match && Number.isSafeInteger(Number(match[1])) && Number.isSafeInteger(Number(match[2]))
    ? null
    : `--userns "${value}" must be keep-id:uid=<n>,gid=<n> with positive numeric ids`
})

const NON_NEGATIVE_INT = valueFlag(value =>
  /^\d+$/.test(value) ? null : `"${value}" must be a non-negative integer`,
)

const LOG_DRIVER = valueFlag(checkLogDriver)

const MOUNT = valueFlag(checkMount)
const VOLUME = valueFlag(checkVolume)

// ---------------------------------------------------------------------------
// Grammars
// ---------------------------------------------------------------------------

type FlagRow = readonly [long: string, spec: FlagSpec, short?: string]

function grammar(
  rows: readonly FlagRow[],
  interspersed: boolean,
  finish: Grammar['finish'],
): Grammar {
  const flags = new Map<string, FlagSpec>()
  const short = new Map<string, string>()
  for (const [long, spec, letter] of rows) {
    flags.set(long, spec)
    if (letter !== undefined) short.set(letter, long)
  }
  return { flags, short, interspersed, finish }
}

function last(parsed: ParsedArgv, flag: string): string | undefined {
  return parsed.values.get(flag)?.at(-1)
}

function requirePositionals(
  parsed: ParsedArgv,
  fail: Fail,
  min: number,
  max: number,
  what: string,
): void {
  const count = parsed.positionals.length
  if (count < min) fail('missing_required', `expected ${what}`)
  if (count > max) fail('malformed', `unexpected positional "${parsed.positionals[max]}"`)
  for (const positional of parsed.positionals.slice(0, Math.min(count, max))) {
    if (positional.startsWith('-'))
      fail('malformed', `positional "${positional}" looks like a flag`)
  }
}

function positionals(min: number, max: number, what: string): Grammar['finish'] {
  return (parsed, _role, fail) => requirePositionals(parsed, fail, min, max, what)
}

const CONTAINER_SPEC_ROWS: readonly FlagRow[] = [
  ['--name', ANY],
  ['--network', CONTAINER_NETWORK],
  ['--network-alias', ANY],
  ['--hostname', valueFlag(checkHostName)],
  ['--domainname', valueFlag(checkHostName)],
  ['--add-host', valueFlag(checkLabAddHost)],
  // The run's `kovo-net-sinkhole` (its resolver / pinned address) on the `--internal` lab bridge pool only.
  ['--dns', valueFlag(checkLabDnsServer)],
  ['--ip', valueFlag(checkLabBridgeIp)],
  ['--user', nonRootUser(true), 'u'],
  ['--group-add', GROUP_ADD],
  ['--userns', USERNS_KEEP_ID],
  ['--cap-drop', CAP_DROP_ALL],
  ['--security-opt', SECURITY_OPT],
  ['--read-only', BOOL],
  // The engine's own init as PID 1 (signals reach a Node child); `--init-path` stays refused.
  ['--init', BOOL],
  ['--tmpfs', ANY],
  ['--memory', ANY, 'm'],
  ['--memory-swap', ANY],
  ['--cpus', ANY],
  ['--pids-limit', POSITIVE_INT],
  ['--label', ANY, 'l'],
  ['--entrypoint', ANY],
  ['--env', ENV_ASSIGNMENT, 'e'],
  ['--mount', MOUNT],
  ['--volume', VOLUME, 'v'],
  ['--pull', oneOf('never', 'missing')],
  ['--log-driver', LOG_DRIVER],
  ['--workdir', ANY, 'w'],
  ['--rm', BOOL],
  ['--interactive', BOOL, 'i'],
]

/** A container that names no driver is logged wherever the engine's default says (`sandbox-rule-log-driver.ts`). */
function requireLogDriver(parsed: ParsedArgv, fail: Fail): void {
  if (!parsed.values.has('--log-driver'))
    fail('missing_required', 'lab containers require an explicit --log-driver')
}

const finishContainerSpec: Grammar['finish'] = (parsed, role, fail) => {
  if (!parsed.values.has('--cap-drop'))
    fail('missing_required', 'lab containers require --cap-drop=ALL')
  if (
    !(parsed.values.get('--security-opt') ?? []).some(v => NO_NEW_PRIVILEGES_VALUES.includes(v))
  ) {
    fail('missing_required', 'lab containers require --security-opt=no-new-privileges')
  }
  if (!parsed.values.has('--user'))
    fail('missing_required', 'lab containers require a non-root --user uid:gid')
  if (!parsed.values.has('--network'))
    fail('missing_required', 'lab containers require an explicit --network')
  if (role === 'relay' && last(parsed, '--log-driver') !== 'none') {
    fail('missing_required', 'relay containers require --log-driver none')
  }
  const image = parsed.positionals[0] ?? fail('missing_required', 'expected an image')
  if (image === '' || image.startsWith('-'))
    fail('malformed', `image "${image}" is not an image reference`)
  requireLogDriver(parsed, fail)
}

/** A plain container name / id, optionally `:ro` / `:rw` (never a path, a `container:` mode or another option). */
const VOLUMES_FROM = valueFlag(value =>
  // @syntactic-regex: wire-grammar OCI container-reference grammar + `:ro` / `:rw` suffix — argv syntax.
  /^[A-Za-z0-9][A-Za-z0-9_.-]*(?::(?:ro|rw))?$/.test(value)
    ? null
    : `--volumes-from "${value}" must name one container (optionally :ro / :rw)`,
)

/**
 * `--volumes-from` re-mounts another lab container's volumes (never more than that container already holds): admitted
 * only for a `lab` `run` that is also `--rm`, `--network none` (every value), and not `--detach`ed, on top of the
 * cap-drop / no-new-privileges / non-root user every container spec requires.
 */
const finishRun: Grammar['finish'] = (parsed, role, fail) => {
  finishContainerSpec(parsed, role, fail)
  if (!parsed.values.has('--volumes-from')) return
  if (role !== 'lab') fail('forbidden_value', `--volumes-from is not admitted for role ${role}`)
  if (!(parsed.values.get('--network') ?? []).every(v => v === 'none'))
    fail('missing_required', '--volumes-from requires --network none')
  if (last(parsed, '--rm') !== 'true') fail('missing_required', '--volumes-from requires --rm')
  if ((parsed.values.get('--detach') ?? []).includes('true'))
    fail('forbidden_value', '--volumes-from is never admitted on a detached run')
}

const RUN = grammar(
  [...CONTAINER_SPEC_ROWS, ['--detach', BOOL, 'd'], ['--volumes-from', VOLUMES_FROM]],
  false,
  finishRun,
)
const CREATE = grammar(CONTAINER_SPEC_ROWS, false, finishContainerSpec)

/**
 * The one container that may run as uid 0: a `lab` `run` that only reads named volumes. A non-root process gains nothing
 * from `--cap-add` (`capabilities(7)`: no ambient set), so container root keeps `DAC_READ_SEARCH` alone to read what
 * another uid left at `0600`. It holds no network, no writable mount and no other flag than those here.
 */
const VOLUME_READER = grammar(
  [
    ['--name', ANY],
    ['--label', ANY, 'l'],
    ['--pull', oneOf('never')],
    ['--rm', BOOL],
    ['--read-only', BOOL],
    ['--network', oneOf('none')],
    ['--user', oneOf('0:0'), 'u'],
    ['--cap-drop', CAP_DROP_ALL],
    ['--cap-add', oneOf('DAC_READ_SEARCH')],
    ['--security-opt', SECURITY_OPT],
    ['--mount', valueFlag(checkReadOnlyVolumeMount)],
    ['--log-driver', oneOf('none')],
    ['--entrypoint', ANY],
  ],
  false,
  (parsed, role, fail) => {
    finishContainerSpec(parsed, role, fail)
    if (role !== 'lab') fail('forbidden_value', `no volume reader has role ${role}`)
    for (const flag of ['--rm', '--read-only'])
      if (last(parsed, flag) !== 'true')
        fail('missing_required', `a volume reader requires ${flag}`)
    for (const flag of ['--cap-add', '--mount'])
      if (!parsed.values.has(flag)) fail('missing_required', `a volume reader requires ${flag}`)
  },
)

const START = grammar(
  [
    ['--attach', BOOL, 'a'],
    ['--interactive', BOOL, 'i'],
  ],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'a container'),
)

const STOP = grammar(
  [['--time', NON_NEGATIVE_INT, 't']],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'a container'),
)

const EXEC = grammar(
  [
    ['--interactive', BOOL, 'i'],
    ['--detach', BOOL, 'd'],
    ['--user', nonRootUser(false), 'u'],
    ['--env', ENV_ASSIGNMENT, 'e'],
    ['--workdir', ANY, 'w'],
  ],
  false,
  (parsed, _role, fail) => {
    const [container, command] = parsed.positionals
    if (container === undefined || command === undefined)
      return fail('missing_required', 'expected a container and a command')
    if (container.startsWith('-')) fail('malformed', 'container name looks like a flag')
  },
)

/** Out of a container only: one absolute path of it, as an archive on stdout. Never into one, never to a path of the host. */
const COPY_OUT = grammar([['--follow-link', BOOL, 'L']], true, ({ positionals }, role, fail) => {
  const [from = '', to, ...rest] = positionals
  // @syntactic-regex: wire-grammar OCI container reference, `:` and an absolute path — argv syntax
  const isOut = /^[A-Za-z0-9][A-Za-z0-9_.-]*:\//.test(from) && to === '-' && rest.length === 0
  if (role !== 'lab') fail('forbidden_value', `cp is not admitted for role ${role}`)
  if (!isOut) fail('forbidden_value', 'cp takes one <container>:<absolute path> and "-"')
})

const RM = grammar(
  [
    ['--force', BOOL, 'f'],
    ['--volumes', BOOL, 'v'],
  ],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'a container'),
)

const INSPECT = grammar(
  [
    ['--format', ANY, 'f'],
    ['--type', oneOf('container', 'image', 'volume', 'network')],
    ['--size', BOOL, 's'],
  ],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'an object'),
)

/**
 * Bounded, read-only log tail of one lab container (boot-failure diagnostics, the sanitized target log reader):
 * `--tail <n>` is required so an unbounded log never streams into the host, `--timestamps` only prefixes each line
 * (host-side time filtering), `--follow` / `--since` stay refused, and a relay's forwarded traffic is never read.
 */
const LOGS = grammar(
  [
    ['--tail', POSITIVE_INT, 'n'],
    ['--timestamps', BOOL, 't'],
  ],
  true,
  (parsed, role, fail) => {
    if (role === 'relay') fail('forbidden_value', 'relay container logs are never read')
    if (!parsed.values.has('--tail')) fail('missing_required', 'logs require a bounded --tail')
    requirePositionals(parsed, fail, 1, 1, 'one container')
  },
)

const PULL = grammar([['--quiet', BOOL, 'q']], true, positionals(1, 1, 'an image'))

/** Builds are air-gapped (`--network none`) and read a single local context directory. */
const BUILD = grammar(
  [
    ['--pull', BOOL],
    ['--network', oneOf('none')],
    ['--file', ANY, 'f'],
    ['--tag', ANY, 't'],
    ['--label', ANY],
    ['--no-cache', BOOL],
    ['--quiet', BOOL, 'q'],
    ['--target', ANY],
  ],
  true,
  (parsed, _role, fail) => {
    if (last(parsed, '--network') !== 'none')
      fail('missing_required', 'builds require --network none')
    requirePositionals(parsed, fail, 1, 1, 'one build context')
    const context = parsed.positionals[0] ?? fail('missing_required', 'expected one build context')
    if (!context.startsWith('/')) {
      fail('forbidden_value', `build context "${context}" must be a local absolute path`)
    }
  },
)

const FORMAT_ONLY_INSPECT = grammar(
  [['--format', ANY, 'f']],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'an object'),
)

const FORCE_RM = grammar(
  [['--force', BOOL, 'f']],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'an object'),
)

const LISTING = grammar(
  [
    ['--quiet', BOOL, 'q'],
    ['--filter', ANY, 'f'],
    ['--format', ANY],
  ],
  true,
  positionals(0, 0, 'no positionals'),
)

const CONTAINER_LIST = grammar(
  [
    ['--all', BOOL, 'a'],
    ['--quiet', BOOL, 'q'],
    ['--no-trunc', BOOL],
    ['--filter', ANY, 'f'],
    ['--format', ANY],
  ],
  true,
  positionals(0, 0, 'no positionals'),
)

/** Volumes are plain local volumes: no `--driver` / `--opt` (which can bind arbitrary host devices). */
const VOLUME_CREATE = grammar(
  [
    ['--label', ANY, 'l'],
    ['--name', ANY],
  ],
  true,
  positionals(0, 1, 'at most one volume name'),
)

/** `network connect <network> <container>`: one Kovo lab network and one Kovo-managed container (name or engine id). */
const finishNetworkConnect: Grammar['finish'] = (parsed, _role, fail) => {
  requirePositionals(parsed, fail, 2, 2, 'a network and a container')
  const [network = '', container = ''] = parsed.positionals
  const reason = checkNetworkConnectTarget(network, container)
  if (reason !== null) fail('forbidden_value', `network connect: ${reason}`)
}

/** Lab bridges are `--internal` (no egress) plain bridges, never IPv6-enabled. */
const NETWORK_CREATE = grammar(
  [
    ['--driver', oneOf('bridge'), 'd'],
    ['--internal', BOOL],
    ['--ipv6', oneOf('false')],
    ['--opt', oneOf('com.docker.network.bridge.inhibit_ipv4=true'), 'o'],
    ['--subnet', ANY],
    ['--label', ANY],
  ],
  true,
  (parsed, _role, fail) => {
    if (last(parsed, '--internal') !== 'true')
      fail('missing_required', 'lab networks require --internal')
    requirePositionals(parsed, fail, 1, 1, 'one network name')
  },
)

const IMAGE_RM = grammar(
  [
    ['--force', BOOL, 'f'],
    ['--no-prune', BOOL],
  ],
  true,
  positionals(1, Number.POSITIVE_INFINITY, 'an image'),
)

/** Read-only engine diagnostics (`version` / `info`): an output template only, no positionals. */
/** One non-streaming memory/CPU read of named lab containers (`lab-fork-memory.ts`): `--no-stream` is required. */
const STATS = grammar(
  [
    ['--no-stream', BOOL],
    ['--no-trunc', BOOL],
    ['--format', ANY],
  ],
  true,
  (parsed, _role, fail) => {
    if (last(parsed, '--no-stream') !== 'true')
      fail('missing_required', 'stats require --no-stream')
    requirePositionals(parsed, fail, 1, Number.POSITIVE_INFINITY, 'a container')
  },
)

const DIAGNOSTIC = grammar([['--format', ANY, 'f']], true, positionals(0, 0, 'no positionals'))

/** Freezing a live sibling's `S_0` (`sandbox-rule-s0-freeze.ts` says what each verb may name). */
const s0Freeze = (verb: S0FreezeVerb, rows: readonly FlagRow[] = []): VerbGrammar => ({
  kind: 'leaf',
  grammar: grammar(rows, true, ({ positionals, values }, role, fail) => {
    const pauseFlags = values.get('--pause') ?? []
    const problem = s0FreezeProblem(verb, { positionals, pauseFlags }, role)
    if (problem !== null) fail('forbidden_value', problem)
  }),
})

const VERB_GRAMMARS: Readonly<Record<SandboxRuleVerb, VerbGrammar>> = {
  run: { kind: 'leaf', grammar: RUN },
  create: { kind: 'leaf', grammar: CREATE },
  start: { kind: 'leaf', grammar: START },
  stop: { kind: 'leaf', grammar: STOP },
  exec: { kind: 'leaf', grammar: EXEC },
  cp: { kind: 'leaf', grammar: COPY_OUT },
  build: { kind: 'leaf', grammar: BUILD },
  rm: { kind: 'leaf', grammar: RM },
  inspect: { kind: 'leaf', grammar: INSPECT },
  logs: { kind: 'leaf', grammar: LOGS },
  ps: { kind: 'leaf', grammar: CONTAINER_LIST },
  pull: { kind: 'leaf', grammar: PULL },
  version: { kind: 'leaf', grammar: DIAGNOSTIC },
  info: { kind: 'leaf', grammar: DIAGNOSTIC },
  stats: { kind: 'leaf', grammar: STATS },
  pause: s0Freeze('pause'),
  unpause: s0Freeze('unpause'),
  diff: s0Freeze('diff'),
  commit: s0Freeze('commit', [['--pause', BOOL]]),
  volume: {
    kind: 'group',
    sub: new Map([
      ['create', VOLUME_CREATE],
      ['rm', FORCE_RM],
      ['inspect', FORMAT_ONLY_INSPECT],
      ['ls', LISTING],
    ]),
  },
  network: {
    kind: 'group',
    sub: new Map([
      ['create', NETWORK_CREATE],
      [
        'disconnect',
        grammar([['--force', BOOL, 'f']], true, positionals(2, 2, 'a network and a container')),
      ],
      // Joins a lab container to a lab bridge (a fork bridge's peer or its run's proxy), under plain host aliases only.
      ['connect', grammar([['--alias', valueFlag(checkNetworkAlias)]], true, finishNetworkConnect)],
      ['rm', FORCE_RM],
      ['inspect', FORMAT_ONLY_INSPECT],
      ['ls', LISTING],
    ]),
  },
  image: {
    kind: 'group',
    sub: new Map([
      ['inspect', FORMAT_ONLY_INSPECT],
      ['rm', IMAGE_RM],
      ['ls', LISTING],
      ['pull', PULL],
    ]),
  },
  container: {
    kind: 'group',
    sub: new Map([
      ['run', RUN],
      ['create', CREATE],
      ['start', START],
      ['stop', STOP],
      ['exec', EXEC],
      ['rm', RM],
      ['inspect', INSPECT],
      ['ls', CONTAINER_LIST],
    ]),
  },
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

function recordFlag(
  g: Grammar,
  parsed: ParsedArgv,
  long: string,
  value: string,
  role: SandboxRuleRole,
  fail: Fail,
): void {
  const spec = g.flags.get(long)
  if (spec === undefined) return fail('flag_not_allowlisted', long)
  if (spec.kind === 'bool') {
    if (value !== 'true' && value !== 'false')
      fail('malformed', `${long} takes no value (got "${value}")`)
  } else {
    const reason = spec.check(value, role)
    if (reason !== null) fail('forbidden_value', `${long}: ${reason}`)
  }
  const seen = parsed.values.get(long)
  if (seen) seen.push(value)
  else parsed.values.set(long, [value])
}

function parseArgs(
  g: Grammar,
  args: readonly string[],
  role: SandboxRuleRole,
  fail: Fail,
): ParsedArgv {
  const parsed: ParsedArgv = { values: new Map(), positionals: [] }
  const takeValue = (i: number, flag: string): string =>
    args[i] ?? fail('malformed', `${flag} requires a value`)
  let i = 0
  while (i < args.length) {
    const token = args[i++] ?? fail('malformed', 'expected an argument')
    if (token === '--') {
      parsed.positionals.push(...args.slice(i))
      break
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=')
      const long = eq < 0 ? token : token.slice(0, eq)
      const spec = g.flags.get(long)
      if (spec === undefined) return fail('flag_not_allowlisted', long)
      if (eq >= 0) recordFlag(g, parsed, long, token.slice(eq + 1), role, fail)
      else if (spec.kind === 'bool') recordFlag(g, parsed, long, 'true', role, fail)
      else recordFlag(g, parsed, long, takeValue(i++, long), role, fail)
      continue
    }
    if (token.startsWith('-') && token.length > 1) {
      // pflag short cluster: booleans chain (`-it`); a value flag consumes the rest of the token or the next arg.
      for (let c = 1; c < token.length; c += 1) {
        const short = token.charAt(c)
        const long = g.short.get(short)
        if (long === undefined) return fail('flag_not_allowlisted', `-${short} (in "${token}")`)
        const spec = g.flags.get(long)
        if (spec?.kind === 'value') {
          const rest = token.slice(c + 1).replace(/^=/, '')
          recordFlag(g, parsed, long, rest !== '' ? rest : takeValue(i++, long), role, fail)
          break
        }
        recordFlag(g, parsed, long, 'true', role, fail)
      }
      continue
    }
    parsed.positionals.push(token)
    if (!g.interspersed) {
      parsed.positionals.push(...args.slice(i))
      break
    }
  }
  return parsed
}

function admitArgv(
  argv: readonly string[],
  role: SandboxRuleRole,
): { readonly verb: SandboxRuleVerb; readonly parsed: ParsedArgv } {
  let label = 'engine'
  const fail: Fail = (code, detail) => {
    throw new SandboxRuleViolation(code, label, detail)
  }
  let i = 0
  let token = argv[i]
  while (token?.startsWith('-')) {
    const eq = token.indexOf('=')
    const option = eq < 0 ? token : token.slice(0, eq)
    // Engine global options accepted before the verb: only an alternate CLI config dir (never `--host` / `--context`).
    if (option !== '--config') fail('flag_not_allowlisted', `global option ${option}`)
    if (eq < 0 && argv[i + 1] === undefined) {
      fail('malformed', `global option ${option} requires a value`)
    }
    i += eq < 0 ? 2 : 1
    token = argv[i]
  }
  const verb = token
  if (!isSandboxRuleVerb(verb)) throw new SandboxRuleViolation('unknown_verb', label, 'no grammar')
  label = verb
  const verbGrammar: VerbGrammar = VERB_GRAMMARS[verb]
  i += 1
  let g: Grammar
  switch (verbGrammar.kind) {
    case 'leaf':
      g = verbGrammar.grammar
      break
    case 'group': {
      const sub = argv[i] ?? ''
      label = `${verb} ${sub}`
      const subGrammar = verbGrammar.sub.get(sub)
      if (subGrammar === undefined)
        throw new SandboxRuleViolation('unknown_verb', label, 'sub-verb not allowlisted')
      g = subGrammar
      i += 1
      break
    }
    default:
      return assertNever(verbGrammar)
  }
  const admitted = (by: Grammar): ParsedArgv => {
    const parsed = parseArgs(by, argv.slice(i), role, fail)
    by.finish(parsed, role, fail)
    return parsed
  }
  try {
    return { verb, parsed: admitted(g) }
  } catch (violation) {
    if (g !== RUN) throw violation
    try {
      return { verb, parsed: admitted(VOLUME_READER) }
    } catch {
      throw violation // what the ordinary grammar refused, not how it falls short of a reader
    }
  }
}

/**
 * Throws a `SandboxRuleViolation` unless `argv` (the full engine argv: optional `--config <dir>`, then `verb`, then
 * its arguments) is admitted by its default-deny grammar. Returns the admitted verb for diagnostics.
 */
export function assertSandboxRuleArgv(
  argv: readonly string[],
  role: SandboxRuleRole,
): SandboxRuleVerb {
  return admitArgv(argv, role).verb
}

/** Where an admitted `run` argv names its image: the first word that is neither a flag nor a flag's value. */
export function sandboxRuleRunImageIndex(argv: readonly string[], role: SandboxRuleRole): number {
  const { verb, parsed } = admitArgv(argv, role)
  if (verb !== 'run') throw new Error(`"${verb}" runs no image`)
  return argv.length - parsed.positionals.length
}

function isSandboxRuleVerb(verb: string | undefined): verb is SandboxRuleVerb {
  return verb !== undefined && Object.hasOwn(VERB_GRAMMARS, verb)
}

function assertNever(value: never): never {
  throw new Error(`Unhandled sandbox-rule grammar ${JSON.stringify(value)}`)
}
