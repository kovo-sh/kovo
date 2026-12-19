/**
 * remote-gate-memo: carry gate check memo PASSes (gate-memo.mts) across hosts with every typechecking remote gate
 * (scripts/pool-scheduler.mjs runRemoteGate), so a merge gate on node B hits the PASSes a pre-enqueue run recorded on
 * node A (or on the coordinator), and the coordinator learns every remote PASS.
 *
 *   ship:  the coordinator's fresh entries (and their `toolchains/` sidecars) for the gated tree ride INSIDE the gate
 *          script (ssh stdin, no extra scp):
 *          `remoteGateMemoSeedLines` writes each into the node's memo dir (tmp + rename) before the gate runs, then
 *          stamps `$REMOTE_TMP/gate-memo.since`.
 *   pull:  after a green gate, `remoteGateMemoPullLines` prints every entry for the gated tree written after that
 *          stamp as one `__KOVO_GATE_MEMO__=<json>` stderr line; `takeRemoteGateMemoLine` installs it locally under
 *          its own content address (gate-memo.mts installMemoEntry).
 *
 * An entry only ever answers the exact key it carries (tree, [base], toolchain, check), and keys carry no host path,
 * so a shipped entry is the same PASS on every host. Best-effort for the gate: a lost / malformed entry is a fresh
 * check run, never a failed gate.
 *
 * Gate unit cache (Slice 2, `gate-unit-cache-store.mts`), for a remote gate dispatched with a role:
 *   ship:  `remoteGateUnitSeedLines` exports `KOVO_GATE_UNIT_CACHE=<mode>` (`dispatchedGateUnitMode`: `enforce` by
 *          default, `shadow` when the coordinator runs with `shadow` / `off`) + the run's producer, sets the run's
 *          per-dispatch nonce as an UNEXPORTED shell variable (the gate's units never see it: their stdin is
 *          /dev/null and their env holds exported vars only), writes the coordinator's signed records into the node's
 *          replica (`<store>/<index>/<digest>.json`, tmp + rename) and stamps `$REMOTE_TMP/gate-unit.since`.
 *   pull:  only after the gate exited 0 (`remoteGateRunLines` exits first otherwise), `remoteGateUnitPullLines` prints
 *          every node PASS this run recorded since the stamp as one `__KOVO_GATE_UNIT__=<nonce>:<base64 json>` stderr
 *          line. The coordinator buffers lines carrying its nonce (any other marker line on the shared stderr is a
 *          unit's spoof: `GATE_UNIT_REJECT reason=spoofed`) and admits them only once the ssh run exited 0
 *          (`RemoteGateUnit.settle`); the store verifies each against the gated tree, signs and installs it.
 *   latch:  a latched coordinator (`gate-unit-cache-latch.mts`) ships no records and exports the latch instead.
 *
 * Every record and memo entry rides base64 (`printf '%s' '<b64>' | base64 -d`): any valid JSON ships verbatim.
 */
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { installMemoEntry, memoEntriesForTree, memoLinePath } from './gate-memo.mts'
import { GATE_UNIT_CACHE_ENV, gateUnitCacheMode } from './gate-unit-cache.mts'
import { GATE_UNIT_CONSULT_ENV, readConsultLatch } from './gate-unit-cache-latch.mts'
import {
  GATE_UNIT_PRODUCER_ENV,
  openCoordinatorStore,
  producerEnvValue,
  shadowFaultLine,
  type CoordinatorStore,
  type GateUnitRole,
  type SeedRecord,
} from './gate-unit-cache-store.mts'

type Env = NodeJS.ProcessEnv
/** stderr marker of one pulled-back memo entry line. */
export const REMOTE_GATE_MEMO_MARKER = '__KOVO_GATE_MEMO__='
const SINCE = '"$REMOTE_TMP/gate-memo.since"'

/** POSIX single-quote of a value holding no `'` (base64, hex, validated ids). */
const quote = (s: string): string => `'${s}'`
const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64')
/** sh: write `text` (any bytes) to `dest` via tmp + rename. */
const writeLine = (text: string, tmp: string, dest: string): string =>
  `printf '%s' ${quote(b64(`${text}\n`))} | base64 -d > ${tmp} && mv -f ${tmp} ${dest} 2>/dev/null || rm -f ${tmp}`

/** The coordinator's fresh memo entry lines for `sha`'s tree in `repoDir` (none when the tree is unresolvable). */
export function remoteGateMemoEntries(repoDir: string, sha: string, env: Env): string[] {
  const r = spawnSync('git', ['-C', repoDir, 'rev-parse', '--verify', '--quiet', `${sha}^{tree}`], {
    encoding: 'utf8',
  })
  const tree = r.status === 0 ? String(r.stdout).trim() : ''
  return tree ? memoEntriesForTree(tree, env).filter(l => memoLinePath(l) !== null) : []
}

/** POSIX sh lines (gate script, before the gate runs): install `entries` into the node's memo dir, stamp the start. */
export function remoteGateMemoSeedLines(entries: readonly string[]): string[] {
  const lines = [
    'GATE_MEMO_DIR="${KOVO_GATE_MEMO_DIR:-$HOME/.cache/kovo-gate-memo}"',
    'mkdir -p "$GATE_MEMO_DIR/toolchains" 2>/dev/null || true',
  ]
  for (const entry of entries) {
    // `<hex>.json` or `toolchains/<hex>.json`: a content address, never a path taken from the line.
    const path = memoLinePath(entry)
    if (path === null) continue
    const tmp = `"$GATE_MEMO_DIR/${path.replace(/[^/]+$/, n => `.${n}`)}.$$"`
    lines.push(writeLine(entry, tmp, `"$GATE_MEMO_DIR/${path}"`))
  }
  lines.push(`: > ${SINCE}`)
  return lines
}

/**
 * POSIX sh lines (after a green gate): print each entry and `toolchains/` sidecar for the gated tree written since the
 * stamp, one per line.
 */
export function remoteGateMemoPullLines(): string[] {
  return [
    'GATE_MEMO_TREE="$(git -C "$WT" rev-parse --verify --quiet "HEAD^{tree}" 2>/dev/null || true)"',
    `if [ -n "$GATE_MEMO_TREE" ] && [ -f ${SINCE} ]; then`,
    `  find "$GATE_MEMO_DIR" "$GATE_MEMO_DIR/toolchains" -maxdepth 1 -type f -name '*.json' -newer ${SINCE} 2>/dev/null |`,
    '  while read -r f; do',
    '    if grep -q -F "\\"tree\\":\\"$GATE_MEMO_TREE\\"" "$f" 2>/dev/null; then',
    `      printf '%s%s\\n' '${REMOTE_GATE_MEMO_MARKER}' "$(cat "$f")" >&2`,
    '    fi',
    '  done',
    'fi',
  ]
}

/**
 * runRemoteGate's stderr line hook: install a pulled-back entry line (returns 'installed' / the rejection reason), or
 * null for any other line.
 */
export function takeRemoteGateMemoLine(line: string, env: Env): string | null {
  if (!line.startsWith(REMOTE_GATE_MEMO_MARKER)) return null
  return installMemoEntry(line.slice(REMOTE_GATE_MEMO_MARKER.length), env) ?? 'installed'
}

/** stderr marker of one pulled-back gate unit PASS line (`<marker><nonce>:<base64 entry json>`). */
export const REMOTE_GATE_UNIT_MARKER = '__KOVO_GATE_UNIT__='
const UNIT_SINCE = '"$REMOTE_TMP/gate-unit.since"'
const HEX64_RE = /^[0-9a-f]{64}$/
const NONCE_RE = /^[0-9a-f]{32}$/

/** A role-dispatched gate's unit cache mode. */
type DispatchedGateUnitMode = 'shadow' | 'enforce'

/**
 * The mode a coordinator ships into every role-dispatched gate: the default `enforce` (`HIGH-LEVERAGE-REST: d`),
 * including when the coordinator's own `KOVO_GATE_UNIT_CACHE` is unset; an explicit `shadow` or `off` keeps every
 * dispatched gate measure-only `shadow` (an opt-out never enforces). A malformed value throws.
 */
function dispatchedGateUnitMode(env: Env): DispatchedGateUnitMode {
  const raw = env[GATE_UNIT_CACHE_ENV]
  if (raw === undefined || raw === '') return 'enforce'
  return gateUnitCacheMode(env) === 'enforce' ? 'enforce' : 'shadow'
}

/**
 * POSIX sh lines (before the gate): the unit cache `mode` for this dispatched run, the unexported pull nonce, the latch (when
 * latched), install the seeded `records`, stamp the start.
 */
export function remoteGateUnitSeedLines(
  runId: string,
  role: GateUnitRole,
  nonce: string,
  records: readonly SeedRecord[],
  latched: boolean,
  mode: DispatchedGateUnitMode,
): string[] {
  if (!NONCE_RE.test(nonce))
    throw new Error('remote-gate-memo: the pull nonce must be 32 hex chars')
  const lines = [
    `export KOVO_GATE_UNIT_CACHE=${mode}`,
    `export ${GATE_UNIT_PRODUCER_ENV}=${quote(producerEnvValue(runId, role))}`,
    ...(latched ? [`export ${GATE_UNIT_CONSULT_ENV}=latched`] : []),
    // Never exported: only this script's own pull lines can sign a line with it.
    `GATE_UNIT_NONCE=${quote(nonce)}`,
    'GATE_UNIT_DIR="${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/gate-unit-cache"',
    'mkdir -p "$GATE_UNIT_DIR" 2>/dev/null || true',
  ]
  for (const r of shippable(records)) {
    const dir = `"$GATE_UNIT_DIR/${r.index}"`
    const tmp = `"$GATE_UNIT_DIR/${r.index}/.${r.digest}.$$"`
    lines.push(
      `mkdir -p ${dir} && ${writeLine(r.text, tmp, `"$GATE_UNIT_DIR/${r.index}/${r.digest}.json"`)}`,
    )
  }
  lines.push(`: > ${UNIT_SINCE}`)
  return lines
}

/** Records whose names are store hex digests (their text rides base64, so any valid JSON ships). */
function shippable(records: readonly SeedRecord[]): SeedRecord[] {
  return records.filter(r => HEX64_RE.test(r.index) && HEX64_RE.test(r.digest))
}

/**
 * POSIX sh lines (after a green gate: `remoteGateRunLines` already exited on a red one): print each PASS `runId`
 * recorded since the stamp, one nonce-signed base64 marker line each.
 */
export function remoteGateUnitPullLines(runId: string, role: GateUnitRole): string[] {
  producerEnvValue(runId, role) // validates runId: it rides a single-quoted grep pattern
  const ownRun = quote(`"runId":"${runId}","role":"${role}"`)
  return [
    `if [ -f ${UNIT_SINCE} ]; then`,
    `  find "$GATE_UNIT_DIR" -maxdepth 1 -name '*.json' -newer ${UNIT_SINCE} 2>/dev/null | while read -r f; do`,
    `    if grep -q -F ${ownRun} "$f" 2>/dev/null; then`,
    `      printf '%s%s:%s\\n' '${REMOTE_GATE_UNIT_MARKER}' "$GATE_UNIT_NONCE" "$(base64 < "$f" | tr -d '\\n')" >&2`,
    '    fi',
    '  done',
    'fi',
  ]
}

/** One stderr line read against the run's nonce: not a unit line, a spoof (wrong / no nonce), or an entry. */
export type UnitLine =
  | { readonly kind: 'other' }
  | { readonly kind: 'spoofed' }
  | { readonly kind: 'entry'; readonly json: string }

export function takeRemoteGateUnitLine(line: string, nonce: string): UnitLine {
  if (!line.startsWith(REMOTE_GATE_UNIT_MARKER)) return { kind: 'other' }
  const rest = line.slice(REMOTE_GATE_UNIT_MARKER.length)
  const colon = rest.indexOf(':')
  if (colon < 0 || !NONCE_RE.test(nonce) || rest.slice(0, colon) !== nonce)
    return { kind: 'spoofed' }
  return { kind: 'entry', json: Buffer.from(rest.slice(colon + 1), 'base64').toString('utf8') }
}

/** One role-dispatched remote gate's unit cache transport (scripts/pool-scheduler.mjs runRemoteGate). */
export interface RemoteGateUnit {
  readonly seedLines: readonly string[]
  readonly pullLines: readonly string[]
  /**
   * stderr line hook: true when `line` was a pulled-back unit line (buffered, or rejected as a spoof); any other
   * line stays a printed line (false).
   */
  take(line: string): boolean
  /**
   * After the ssh run: admit the buffered lines only when the gate exited 0 (`code`; null = no exit / ceiling-killed),
   * else drop them; sweep orphan tmp files. Never throws; returns `summary()`.
   */
  settle(code: number | null): string
  summary(): string
}

/**
 * Enter `runId` in the coordinator's dispatch ledger as `role` and build its seed / pull transport for the gate on
 * `targetSha`; null (after one `GATE_UNIT_STORE_UNAVAILABLE` line) when the coordinator store faults: the gate then
 * runs without the unit cache.
 */
export function openRemoteGateUnit(o: {
  readonly role: GateUnitRole
  readonly runId: string
  readonly repoDir: string
  readonly targetSha: string
  readonly env: Env
  readonly log: (line: string) => void
}): RemoteGateUnit | null {
  let store: CoordinatorStore
  let records: SeedRecord[]
  let mode: DispatchedGateUnitMode
  const latch = readConsultLatch(o.env)
  try {
    mode = dispatchedGateUnitMode(o.env)
    store = openCoordinatorStore({ env: o.env, repoDir: o.repoDir, log: o.log })
    store.recordDispatch(o.runId, o.role)
    records = latch.kind === 'latched' ? [] : shippable(store.seedRecords())
  } catch (err) {
    o.log(
      `GATE_UNIT_STORE_UNAVAILABLE role=${o.role} run=${o.runId} error=${(err as Error).message}`,
    )
    return null
  }
  if (latch.kind === 'latched')
    o.log(
      `GATE_UNIT_CACHE_UNSOUND consult=latched reason=${latch.reason} latch=${latch.where} shipped=0`,
    )
  const nonce = randomBytes(16).toString('hex')
  const buffered: string[] = []
  const pulled = { installed: 0, rejected: [] as string[], dropped: 0, spoofed: 0 }
  let settled = false
  const summary = (): string => {
    const why = [...pulled.rejected, ...Array<string>(pulled.spoofed).fill('spoofed')]
    const rej = why.length ? ` rejected=[${why}]` : ''
    const drop = pulled.dropped ? ` dropped=${pulled.dropped}` : ''
    return (
      `GATE_UNIT_TRANSPORT role=${o.role} run=${o.runId} mode=${mode} shipped=${records.length} ` +
      `pulled=${pulled.installed}${drop}${rej}`
    )
  }
  return {
    seedLines: remoteGateUnitSeedLines(
      o.runId,
      o.role,
      nonce,
      records,
      latch.kind === 'latched',
      mode,
    ),
    pullLines: remoteGateUnitPullLines(o.runId, o.role),
    take(line) {
      const r = takeRemoteGateUnitLine(line, nonce)
      switch (r.kind) {
        case 'other':
          return false
        case 'spoofed':
          pulled.spoofed++
          o.log(`GATE_UNIT_REJECT reason=spoofed entry=pull run=${o.runId} (no / wrong pull nonce)`)
          return true
        case 'entry':
          if (settled) pulled.spoofed++
          else buffered.push(r.json)
          return true
        default:
          return r satisfies never
      }
    },
    settle(code) {
      if (settled) return summary()
      settled = true
      try {
        if (code !== 0) {
          pulled.dropped = buffered.length
          if (buffered.length > 0)
            o.log(
              `GATE_UNIT_PULL_DROPPED run=${o.runId} gate_exit=${code ?? 'none'} lines=${buffered.length}`,
            )
        } else
          for (const json of buffered) {
            const r = store.admit(json, o.targetSha)
            if (r === 'installed') pulled.installed++
            else pulled.rejected.push(r)
          }
        store.maintain()
      } catch (err) {
        o.log(shadowFaultLine('settle', err))
      }
      return summary()
    },
    summary,
  }
}
