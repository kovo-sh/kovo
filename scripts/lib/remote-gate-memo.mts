/**
 * remote-gate-memo: carry gate check memo PASSes (gate-memo.mts) across hosts with every typechecking remote gate
 * (scripts/pool-scheduler.mjs runRemoteGate), so a merge gate on node B hits the PASSes a pre-enqueue run recorded on
 * node A (or on the coordinator), and the coordinator learns every remote PASS.
 *
 *   ship:  the coordinator's fresh entries for the gated tree ride INSIDE the gate script (ssh stdin, no extra scp):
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
 *   ship:  `remoteGateUnitSeedLines` exports `KOVO_GATE_UNIT_CACHE=shadow` + the run's producer, writes the
 *          coordinator's signed records into the node's replica (`<store>/<index>/<digest>.json`, tmp + rename) and
 *          stamps `$REMOTE_TMP/gate-unit.since`.
 *   pull:  after a green gate, `remoteGateUnitPullLines` prints every node PASS this run recorded since the stamp as one
 *          `__KOVO_GATE_UNIT__=<json>` stderr line; `takeRemoteGateUnitLine` hands it to the coordinator store, which
 *          admits (dispatch ledger), signs and installs it, or logs `GATE_UNIT_REJECT`.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { installMemoEntry, memoEntriesForTree } from './gate-memo.mts'
import {
  GATE_UNIT_PRODUCER_ENV,
  openCoordinatorStore,
  producerEnvValue,
  type CoordinatorStore,
  type GateUnitRole,
  type SeedRecord,
} from './gate-unit-cache-store.mts'

type Env = NodeJS.ProcessEnv
/** stderr marker of one pulled-back memo entry line. */
export const REMOTE_GATE_MEMO_MARKER = '__KOVO_GATE_MEMO__='
const SINCE = '"$REMOTE_TMP/gate-memo.since"'
const SAFE_JSON_RE = /^\{[^'\n]*\}$/

/** POSIX single-quote; a line that already passed SAFE_JSON_RE holds no `'`. */
const quote = (s: string): string => `'${s}'`

/** The coordinator's fresh memo entry lines for `sha`'s tree in `repoDir` (none when the tree is unresolvable). */
export function remoteGateMemoEntries(repoDir: string, sha: string, env: Env): string[] {
  const r = spawnSync('git', ['-C', repoDir, 'rev-parse', '--verify', '--quiet', `${sha}^{tree}`], {
    encoding: 'utf8',
  })
  const tree = r.status === 0 ? String(r.stdout).trim() : ''
  return tree ? memoEntriesForTree(tree, env).filter(l => SAFE_JSON_RE.test(l)) : []
}

/** POSIX sh lines (gate script, before the gate runs): install `entries` into the node's memo dir, stamp the start. */
export function remoteGateMemoSeedLines(entries: readonly string[]): string[] {
  const lines = [
    'GATE_MEMO_DIR="${KOVO_GATE_MEMO_DIR:-$HOME/.cache/kovo-gate-memo}"',
    'mkdir -p "$GATE_MEMO_DIR" 2>/dev/null || true',
  ]
  for (const entry of entries) {
    if (!SAFE_JSON_RE.test(entry)) continue
    const name = `${createHash('sha256')
      .update(JSON.stringify((JSON.parse(entry) as { key: unknown }).key))
      .digest('hex')}.json`
    const tmp = `"$GATE_MEMO_DIR/.${name}.$$"`
    lines.push(
      `printf '%s\\n' ${quote(entry)} > ${tmp} && mv -f ${tmp} "$GATE_MEMO_DIR/${name}" 2>/dev/null || rm -f ${tmp}`,
    )
  }
  lines.push(`: > ${SINCE}`)
  return lines
}

/** POSIX sh lines (after a green gate): print each entry for the gated tree written since the stamp, one per line. */
export function remoteGateMemoPullLines(): string[] {
  return [
    'GATE_MEMO_TREE="$(git -C "$WT" rev-parse --verify --quiet "HEAD^{tree}" 2>/dev/null || true)"',
    `if [ -n "$GATE_MEMO_TREE" ] && [ -f ${SINCE} ]; then`,
    `  find "$GATE_MEMO_DIR" -maxdepth 1 -name '*.json' -newer ${SINCE} 2>/dev/null | while read -r f; do`,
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

/** stderr marker of one pulled-back gate unit PASS line. */
export const REMOTE_GATE_UNIT_MARKER = '__KOVO_GATE_UNIT__='
const UNIT_SINCE = '"$REMOTE_TMP/gate-unit.since"'
const HEX64_RE = /^[0-9a-f]{64}$/

/** POSIX sh lines (before the gate): shadow on for this dispatched run, install the seeded `records`, stamp the start. */
export function remoteGateUnitSeedLines(
  runId: string,
  role: GateUnitRole,
  records: readonly SeedRecord[],
): string[] {
  const lines = [
    'export KOVO_GATE_UNIT_CACHE=shadow',
    `export ${GATE_UNIT_PRODUCER_ENV}=${quote(producerEnvValue(runId, role))}`,
    'GATE_UNIT_DIR="${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/gate-unit-cache"',
    'mkdir -p "$GATE_UNIT_DIR" 2>/dev/null || true',
  ]
  for (const r of shippable(records)) {
    const dir = `"$GATE_UNIT_DIR/${r.index}"`
    const tmp = `"$GATE_UNIT_DIR/${r.index}/.${r.digest}.$$"`
    lines.push(
      `mkdir -p ${dir} && printf '%s\\n' ${quote(r.text)} > ${tmp} && ` +
        `mv -f ${tmp} "$GATE_UNIT_DIR/${r.index}/${r.digest}.json" 2>/dev/null || rm -f ${tmp}`,
    )
  }
  lines.push(`: > ${UNIT_SINCE}`)
  return lines
}

/** Records a POSIX single-quoted line can carry verbatim (hex names, no `'` / newline in the JSON). */
function shippable(records: readonly SeedRecord[]): SeedRecord[] {
  return records.filter(
    r => HEX64_RE.test(r.index) && HEX64_RE.test(r.digest) && SAFE_JSON_RE.test(r.text),
  )
}

/** POSIX sh lines (after a green gate): print each PASS `runId` recorded since the stamp, one marker line each. */
export function remoteGateUnitPullLines(runId: string, role: GateUnitRole): string[] {
  producerEnvValue(runId, role) // validates runId: it rides a single-quoted grep pattern
  const ownRun = quote(`"runId":"${runId}","role":"${role}"`)
  return [
    `if [ -f ${UNIT_SINCE} ]; then`,
    `  find "$GATE_UNIT_DIR" -maxdepth 1 -name '*.json' -newer ${UNIT_SINCE} 2>/dev/null | while read -r f; do`,
    `    if grep -q -F ${ownRun} "$f" 2>/dev/null; then`,
    `      printf '%s%s\\n' '${REMOTE_GATE_UNIT_MARKER}' "$(cat "$f")" >&2`,
    '    fi',
    '  done',
    'fi',
  ]
}

/** runRemoteGate's stderr hook: admit a pulled-back unit PASS ('installed' / the reject reason), null for other lines. */
export function takeRemoteGateUnitLine(
  line: string,
  store: Pick<CoordinatorStore, 'admit'>,
): string | null {
  if (!line.startsWith(REMOTE_GATE_UNIT_MARKER)) return null
  return store.admit(line.slice(REMOTE_GATE_UNIT_MARKER.length))
}

/** One role-dispatched remote gate's unit cache transport (scripts/pool-scheduler.mjs runRemoteGate). */
export interface RemoteGateUnit {
  readonly seedLines: readonly string[]
  readonly pullLines: readonly string[]
  /** stderr line hook: true when `line` was a pulled-back unit PASS (admitted or rejected). */
  take(line: string): boolean
  summary(): string
}

/**
 * Enter `runId` in the coordinator's dispatch ledger as `role` and build its seed / pull transport; null (after one
 * `GATE_UNIT_STORE_UNAVAILABLE` line) when the coordinator store faults: the gate then runs without the unit cache.
 */
export function openRemoteGateUnit(o: {
  readonly role: GateUnitRole
  readonly runId: string
  readonly repoDir: string
  readonly env: Env
  readonly log: (line: string) => void
}): RemoteGateUnit | null {
  let store: CoordinatorStore
  let records: SeedRecord[]
  try {
    store = openCoordinatorStore({ env: o.env, repoDir: o.repoDir, log: o.log })
    store.recordDispatch(o.runId, o.role)
    records = shippable(store.seedRecords())
  } catch (err) {
    o.log(
      `GATE_UNIT_STORE_UNAVAILABLE role=${o.role} run=${o.runId} error=${(err as Error).message}`,
    )
    return null
  }
  const pulled = { installed: 0, rejected: [] as string[] }
  return {
    seedLines: remoteGateUnitSeedLines(o.runId, o.role, records),
    pullLines: remoteGateUnitPullLines(o.runId, o.role),
    take(line) {
      const r = takeRemoteGateUnitLine(line, store)
      if (r === null) return false
      if (r === 'installed') pulled.installed++
      else pulled.rejected.push(r)
      return true
    },
    summary() {
      const why = pulled.rejected.length ? ` rejected=[${pulled.rejected}]` : ''
      return `GATE_UNIT_TRANSPORT role=${o.role} run=${o.runId} shipped=${records.length} pulled=${pulled.installed}${why}`
    },
  }
}
