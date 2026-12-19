/**
 * Real-process pin (QA shift-left 42f26d271, n16): scripts/lib/merge-early-layer1.sh early_layer1_collect classifies a
 * failed Layer-1 run through rc_verdict (scripts/lib/merge-rc-verdict.sh -> merge-infra-verdict.mts gateVerdict). A
 * local kill / timeout / spawn failure / infra exit (137, 124, 127, 75) is GATE_UNAVAILABLE returning 75 (retried,
 * never blame); a real failing exit (1) stays GATE_FAILED relaying its rc. Each case sources the real library in a
 * fresh bash with no SCRIPT_DIR (as merge-batch-landing.mts LANDING_SH does) and collects a real child that exits rc.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(ROOT, 'scripts/lib/merge-early-layer1.sh')

type Collected = { readonly rc: number; readonly status: string; readonly reason: string }

/** Source the library, start a real child with `childCmd` as the Layer-1 run on `where`, and collect it. */
function collect(childCmd: string, where: 'local' | 'pool'): Collected {
  const dir = mkdtempSync(join(tmpdir(), 'early-l1-rc-'))
  try {
    const script = `set -u
unset SCRIPT_DIR
say() { :; }
source "$1"
EARLY_L1_DIR="$2"; EARLY_L1_WHERE="$3"
: >"$EARLY_L1_DIR/layer1.log"
bash -c "$4" &
EARLY_L1_PID=$!
rc=0; early_layer1_collect || rc=$?
printf '%s\\n%s\\n%s\\n' "$rc" "$EARLY_L1_STATUS" "$EARLY_L1_REASON"`
    const r = spawnSync('bash', ['-c', script, 'early-l1', LIB, dir, where, childCmd], {
      cwd: dir,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `harness failed: ${r.stderr}`)
    const [rc, status = '', reason = ''] = r.stdout.trimEnd().split('\n')
    return { rc: Number(rc), status, reason }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('early_layer1_collect: a local infra exit (137, 124, 127, 75) is GATE_UNAVAILABLE exit 75, never GATE_FAILED', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['kill -9 $$', 'crash'],
    ['exit 124', 'timeout'],
    ['exit 127', 'spawn'],
    ['exit 75', 'setup'],
  ]
  for (const [cmd, fault] of cases) {
    const got = collect(cmd, 'local')
    assert.equal(got.status, 'GATE_UNAVAILABLE', `${cmd}: ${got.reason}`)
    assert.equal(got.rc, 75, `${cmd}: an inconclusive run relays the retry exit`)
    assert.match(got.reason, new RegExp(`^GATE_UNAVAILABLE: .*named no verdict \\(${fault}: `), cmd)
  }
})

test('early_layer1_collect: a real failing exit stays GATE_FAILED with its rc; a pass is rc 0', () => {
  const failed = collect('exit 1', 'local')
  assert.deepEqual([failed.rc, failed.status], [1, 'GATE_FAILED'])
  assert.match(failed.reason, /exited 1; artifacts /)
  const poolFailed = collect('exit 1', 'pool')
  assert.deepEqual([poolFailed.rc, poolFailed.status], [1, 'GATE_FAILED'])
  const passed = collect('exit 0', 'local')
  assert.deepEqual([passed.rc, passed.status], [0, ''])
})

test('early_layer1_collect: a pool node killed mid-run is GATE_UNAVAILABLE; a pool exit 75 keeps its no-node reason', () => {
  const killed = collect('kill -9 $$', 'pool')
  assert.deepEqual([killed.rc, killed.status], [75, 'GATE_UNAVAILABLE'])
  const noNode = collect('echo "EARLY_L1_UNAVAILABLE no node leased" >>layer1.log; exit 75', 'pool')
  assert.deepEqual([noNode.rc, noNode.status], [75, 'GATE_UNAVAILABLE'])
  assert.match(noNode.reason, /no pool node ran it \(no node leased\)/)
})
