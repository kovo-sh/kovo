/**
 * docker-orphan-gc: detect (and, on request, stop) leaked long-running Docker containers on a pool node.
 *
 * A container is an ORPHAN only when every condition holds:
 *   - it carries NO labels at all (compose projects, lab witnesses and image-labelled services are never touched);
 *   - its name is not `warm-*` (warm-farm standing capacity) and not `kovo-dogfood-*` (dogfood VMs / stacks);
 *   - it is not labelled `dev.kovo.lab=1` (redundant with "no labels", kept as an explicit guard);
 *   - it has been up for more than ORPHAN_MIN_UPTIME_SEC (6h) by the node's own clock;
 *   - it is burning CPU right now (`docker stats --no-stream` CPU% > 0).
 * Anything unreadable (label count, start time, CPU sample) is spared. The node-level guard (no live Docker-kind
 * placement lease on the node) lives with the pool GC in scripts/lib/docker-node-gc.mjs, which runs these scripts
 * locally or over ssh. Stop mode issues `docker stop` on validated 12-hex ids only; nothing is ever removed.
 */

/** Warm-farm container names (`docker ps` `{{.Names}}` is comma-joined when a container has several names). */
export const WARM_CONTAINER_NAME_RE = /(^|,)warm-/
const DOGFOOD_NAME_RE = /^kovo-dogfood-/
const LAB_LABEL_KEY = 'dev.kovo.lab'
const CONTAINER_ID_RE = /^[0-9a-f]{12}$/

/** Minimum uptime before a busy unlabelled container counts as leaked. */
const ORPHAN_MIN_UPTIME_SEC = 6 * 3600
/** Wall-clock ceiling of one node's scan (inspect + one `docker stats` sample) or stop script. */
export const ORPHAN_SCRIPT_TIMEOUT_MS = 2 * 60_000
/** Grace `docker stop -t` gives each orphan before SIGKILL. */
const STOP_GRACE_SEC = 30

const ORPHAN_MARKER = '__KOVO_ORPHAN__='
const ROW_TAG = '__KOVO_ORPHAN_C__'
const STAT_TAG = '__KOVO_ORPHAN_S__'
const DOCKER_STEP_TIMEOUT_SEC = 45
/** `docker inspect` row: short id, label count, `dev.kovo.lab` value (`-` = absent), name, start time (as JSON: plain, Podman prints
 * a date with spaces in it). */
const INSPECT_FORMAT =
  `${ROW_TAG} {{printf "%.12s" .ID}} {{len .Config.Labels}} ` +
  `{{with index .Config.Labels "${LAB_LABEL_KEY}"}}{{.}}{{else}}-{{end}} {{.Name}} {{json .State.StartedAt}}`

/**
 * One POSIX sh scan. Both capture paths (local runner, pool-scheduler sshExec) keep ~4 KiB of stdout, so the node
 * prints only UNLABELLED container rows (awk on the label-count field) plus one CPU sample for each of them, then a
 * marker with the total running count; a clipped run loses the trailing marker and fails closed (`unparseable`).
 */
export const ORPHAN_SCAN_SCRIPT = [
  'PATH="$HOME/.local/bin:$PATH"; export PATH',
  `command -v docker >/dev/null 2>&1 || { echo "${ORPHAN_MARKER}no_docker"; exit 0; }`,
  `ids=$(timeout ${DOCKER_STEP_TIMEOUT_SEC} docker ps -q) || { echo "${ORPHAN_MARKER}ps_failed"; exit 0; }`,
  `total=$(printf '%s\\n' $ids | grep -c .)`,
  `[ -n "$ids" ] || { echo "${ORPHAN_MARKER}ok now=$(date +%s) total=0"; exit 0; }`,
  `rows=$(timeout ${DOCKER_STEP_TIMEOUT_SEC} docker inspect --format '${INSPECT_FORMAT}' $ids) || ` +
    `{ echo "${ORPHAN_MARKER}inspect_failed"; exit 0; }`,
  `rows=$(printf '%s\\n' "$rows" | awk '$1=="${ROW_TAG}" && $3=="0"')`,
  `[ -z "$rows" ] || printf '%s\\n' "$rows"`,
  `cand=$(printf '%s\\n' "$rows" | awk 'NF{print $2}')`,
  `[ -z "$cand" ] || timeout ${DOCKER_STEP_TIMEOUT_SEC} docker stats --no-stream --format ` +
    `'${STAT_TAG} {{.ID}} {{.CPUPerc}}' $cand`,
  `echo "${ORPHAN_MARKER}ok now=$(date +%s) total=$total"`,
].join('\n')

interface ContainerRow {
  /** 12-hex short id (`docker ps` default width). */
  readonly id: string
  readonly name: string
  readonly labelCount: number
  /** `dev.kovo.lab` label value; null when absent. */
  readonly labLabel: string | null
  readonly startedAtSec: number | null
  /** `docker stats` CPU% sample; null when absent. */
  readonly cpuPct: number | null
}

type OrphanScan =
  | {
      readonly ok: true
      readonly nowSec: number
      /** Running containers on the node (labelled ones are filtered on the node and never listed). */
      readonly total: number
      readonly containers: readonly ContainerRow[]
    }
  | { readonly ok: false; readonly reason: string }

type ContainerVerdict =
  | 'orphan'
  | 'warm_farm'
  | 'lab'
  | 'dogfood'
  | 'labelled'
  | 'young'
  | 'idle'
  | 'unreadable'

/** Parse ORPHAN_SCAN_SCRIPT stdout; a missing marker or failed listing is `{ ok: false }`. */
export function parseOrphanScan(stdout: string): OrphanScan {
  const lines = String(stdout ?? '').split('\n')
  const marker = lines.find(l => l.startsWith(ORPHAN_MARKER))
  if (!marker) return { ok: false, reason: 'unparseable' }
  const body = marker.slice(ORPHAN_MARKER.length).trim()
  const head = /^ok now=(\d+) total=(\d+)$/.exec(body)
  if (!head) return { ok: false, reason: body || 'unparseable' }
  const cpu = new Map<string, number>()
  for (const l of lines.filter(x => x.startsWith(`${STAT_TAG} `))) {
    const [, id = '', pct = ''] = l.split(' ')
    const n = Number.parseFloat(pct.replace(/%$/, ''))
    if (Number.isFinite(n)) cpu.set(id, n)
  }
  const containers = lines
    .filter(l => l.startsWith(`${ROW_TAG} `))
    .map(l => {
      const [, id = '', count = '', lab = '-', rawName = '', startedAt = ''] = l.split(' ')
      const started = Date.parse(startedAt.replaceAll('"', ''))
      return {
        id,
        name: rawName.replace(/^\//, ''),
        labelCount: /^\d+$/.test(count) ? Number(count) : Number.NaN,
        labLabel: lab === '-' ? null : lab,
        startedAtSec: Number.isFinite(started) && started > 0 ? Math.floor(started / 1000) : null,
        cpuPct: cpu.get(id) ?? null,
      }
    })
  return { ok: true, nowSec: Number(head[1]), total: Number(head[2]), containers }
}

/** Why one container is (or is not) an orphan; only `orphan` may ever be stopped. */
export function classifyContainer(row: ContainerRow, nowSec: number): ContainerVerdict {
  if (WARM_CONTAINER_NAME_RE.test(row.name)) return 'warm_farm'
  if (DOGFOOD_NAME_RE.test(row.name)) return 'dogfood'
  if (row.labLabel === '1') return 'lab'
  if (!Number.isInteger(row.labelCount) || !CONTAINER_ID_RE.test(row.id)) return 'unreadable'
  if (row.labelCount > 0 || row.labLabel !== null) return 'labelled'
  if (row.startedAtSec === null || nowSec - row.startedAtSec <= ORPHAN_MIN_UPTIME_SEC)
    return 'young'
  if (row.cpuPct === null || !(row.cpuPct > 0)) return 'idle'
  return 'orphan'
}

/** `docker stop` script for already-classified orphan ids (anything not a 12-hex short id is refused). */
export function buildOrphanStopScript(ids: readonly string[]): string {
  const bad = ids.find(id => !CONTAINER_ID_RE.test(id))
  if (bad !== undefined)
    throw new Error(`docker-orphan-gc: refusing non-id stop target ${JSON.stringify(bad)}`)
  return [
    'PATH="$HOME/.local/bin:$PATH"; export PATH',
    `rc=0; docker stop -t ${STOP_GRACE_SEC} ${ids.join(' ')} >/dev/null 2>&1 || rc=$?`,
    `echo "${ORPHAN_MARKER}stopped rc=$rc"`,
  ].join('\n')
}

/** Exit status of a stop script run, or null when its marker is missing. */
export function parseOrphanStopRc(stdout: string): number | null {
  const prefix = `${ORPHAN_MARKER}stopped rc=`
  const line = String(stdout ?? '')
    .split('\n')
    .find(l => l.startsWith(prefix))
  const rc = line?.slice(prefix.length).trim() ?? ''
  return /^\d+$/.test(rc) ? Number(rc) : null
}
