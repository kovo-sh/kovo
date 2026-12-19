/**
 * Static guard (QA shift-left 42f26d271, n15; restores the shell half of the deleted merge-infra-verdict-guard test):
 * merge/gate shell (scripts/merge-stream.sh, scripts/lib/merge-*.sh, scripts/worker-gate.sh, scripts/lib/gate-*.sh)
 * turns a child exit into a branch verdict only through the shared rc classifier: `rc_verdict`
 * (scripts/lib/merge-rc-verdict.sh) for merge tooling, `phase_status` / `merge-gate-phases.mts static-rc` for the
 * worker gate. A raw `rc != 0 -> GATE_FAILED / fail=1; exit $rc` elsewhere reads 75 / 124 / 137 as blame and fails
 * here with its exact line. REVIEWED: blame that reads no child exit, with a reason. A stale entry fails (prune).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type ShellSite,
  gateRoutedFunctions,
  gateShellFiles,
  mergeShellFiles,
  routedFunctions,
  scanGateSource,
  scanGateTree,
  scanShellSource,
  scanShellTree,
} from './helpers/merge-shell-verdict-scan.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const SHELL_REVIEWED: Readonly<Record<string, string>> = {}
const GATE_REVIEWED: Readonly<Record<string, string>> = {
  'scripts/worker-gate.sh::preflight_selection_failed':
    '--preflight only (never a merge gate): the affected-suite selector named its own `error` mode; no child exit read',
}

const fresh = (sites: readonly ShellSite[], reviewed: Readonly<Record<string, string>>) =>
  sites
    .filter(s => !(s.key in reviewed))
    .map(s => `${s.key.split('::')[0]}:${s.line} ${s.label} (in ${s.key.split('::')[1]})`)

const stale = (sites: readonly ShellSite[], reviewed: Readonly<Record<string, string>>) => {
  const keys = new Set(sites.map(s => s.key))
  return Object.keys(reviewed).filter(k => !keys.has(k))
}

test('merge shell tooling: every failure label is routed through rc_verdict (or reviewed), with its exact line', () => {
  const sites = scanShellTree(ROOT)
  assert.deepEqual(
    fresh(sites, SHELL_REVIEWED),
    [],
    'route the exit through rc_verdict (scripts/lib/merge-rc-verdict.sh): fail_check / train_check_failed / ' +
      'rc_verdict, or list a genuine pass/fail tool in SHELL_REVIEWED with a reason',
  )
  assert.deepEqual(stale(sites, SHELL_REVIEWED), [], 'stale SHELL_REVIEWED entries: prune them')
  const files = mergeShellFiles(ROOT)
  for (const f of ['scripts/merge-stream.sh', 'scripts/lib/merge-early-layer1.sh'])
    assert.ok(files.includes(f), `${f} must be scanned`)
})

test('worker-gate: every phase blame site is routed through the rc classifier (or reviewed), with its exact line', () => {
  const sites = scanGateTree(ROOT)
  assert.deepEqual(
    fresh(sites, GATE_REVIEWED),
    [],
    'classify the phase exit through phase_verdict / phase_status (scripts/worker-gate.sh -> merge-gate-phases.mts ' +
      'static-rc), or list a blame that reads no child exit in GATE_REVIEWED with a reason',
  )
  assert.deepEqual(stale(sites, GATE_REVIEWED), [], 'stale GATE_REVIEWED entries: prune them')
  assert.ok(gateShellFiles(ROOT).includes('scripts/worker-gate.sh'))
  const routed = gateRoutedFunctions(
    gateShellFiles(ROOT).map(f => readFileSync(join(ROOT, f), 'utf8')),
  )
  for (const fn of ['phase_verdict', 'static_checks_report', 'strict_scope_report'])
    assert.ok(routed.includes(fn), `${fn} must reach the rc classifier`)
})

test('detector (shell): a raw rc != 0 -> failure label is flagged at its line; the routed helpers are not', () => {
  const raw =
    'run_gate "$BASE_SHA" || gate_rc=$?\n' +
    'if (( gate_rc != 0 )); then\n' +
    '  emit_result "GATE_FAILED" "false" "merged-tree gate exited ${gate_rc}"\n' +
    '  exit "$gate_rc"\nfi\n' +
    'verify_tip() {\n  if ! run_kernel_review "$d" "$b"; then\n' +
    '    echo "TRAIN_GATE FAIL [${label}]" >&2\n    return 1\n  fi\n}\n'
  assert.deepEqual(scanShellSource(raw, 'f.sh'), [
    { key: 'f.sh::<top>', line: 3, label: 'GATE_FAILED' },
    { key: 'f.sh::verify_tip', line: 8, label: 'TRAIN_GATE FAIL' },
  ])
  const helper = readFileSync(join(ROOT, 'scripts/lib/merge-rc-verdict.sh'), 'utf8')
  const routed =
    'if (( gate_rc != 0 )); then\n  fail_check "$gate_rc" "GATE_FAILED" "merged-tree gate"\nfi\n' +
    'verify_tip() {\n  run_gate || rc=$?\n' +
    '  if (( rc != 0 )); then train_check_failed "$rc" "$l" "merged-tree gate"; return 1; fi\n}\n'
  assert.deepEqual(scanShellSource(routed, 'f.sh', routedFunctions(helper)), [])
  assert.deepEqual(routedFunctions(helper).sort(), ['fail_check', 'train_check_failed'])
})

test('detector (gate): a raw phase rc != 0 -> fail=1 is flagged at its line; a classified phase is not', () => {
  const raw =
    'step "typecheck"\nif (( tsc_rc != 0 )); then\n  fail=1\n  phase_record FAIL "typecheck" "$log"\nfi\n' +
    'report() {\n  (( $(rc_num "$rc") != 0 )) && fail=1\n}\n'
  assert.deepEqual(scanGateSource(raw, 'g.sh', []), [
    { key: 'g.sh::<top>@typecheck', line: 3, label: 'fail=1' },
    { key: 'g.sh::<top>@typecheck', line: 4, label: 'phase_record FAIL' },
    { key: 'g.sh::report', line: 7, label: 'fail=1' },
  ])
  const helper =
    'phase_status() { node scripts/lib/merge-gate-phases.mts static-rc "$1"; }\n' +
    'phase_verdict() {\n  [[ "$(phase_status "$5")" == PASS ]] || fail=1\n}\n' +
    'lane_report() {\n  phase_verdict "$@" || true\n  fail=1\n}\n'
  const routed =
    'step "typecheck"\nphase_verdict typecheck "$log" "$t" typecheck "${CHK_RC[tsc]:-ABORTED}" || echo ok\n'
  const fns = gateRoutedFunctions([helper, routed])
  assert.deepEqual(fns, ['lane_report', 'phase_status', 'phase_verdict'])
  assert.deepEqual(scanGateSource(helper + routed, 'g.sh', fns), [])
})

test('guard: a planted raw `exit $rc` verdict in a temp gate tree fails both tree scans at its line', () => {
  const root = mkdtempSync(join(tmpdir(), 'shell-verdict-guard-'))
  try {
    mkdirSync(join(root, 'scripts/lib'), { recursive: true })
    for (const f of [...mergeShellFiles(ROOT), ...gateShellFiles(ROOT)])
      copyFileSync(join(ROOT, f), join(root, f))
    assert.deepEqual(fresh(scanShellTree(root), SHELL_REVIEWED), [], 'the copied tree starts clean')
    assert.deepEqual(fresh(scanGateTree(root), GATE_REVIEWED), [], 'the copied tree starts clean')
    writeFileSync(
      join(root, 'scripts/lib/merge-planted.sh'),
      'planted_lane() {\n  local rc=0\n  run_lane || rc=$?\n' +
        '  if (( rc != 0 )); then\n    emit_result "GATE_FAILED" "false" "lane exited ${rc}"\n    exit $rc\n  fi\n}\n',
    )
    writeFileSync(
      join(root, 'scripts/lib/gate-planted.sh'),
      'step "planted lane"\nrc=0\nbash scripts/lane.sh || rc=$?\n' +
        'if (( rc != 0 )); then echo "FAILED: lane" >&2; fail=1; exit $rc; fi\n',
    )
    assert.deepEqual(fresh(scanShellTree(root), SHELL_REVIEWED), [
      'scripts/lib/merge-planted.sh:5 GATE_FAILED (in planted_lane)',
    ])
    assert.deepEqual(fresh(scanGateTree(root), GATE_REVIEWED), [
      'scripts/lib/gate-planted.sh:4 fail=1 (in <top>@planted lane)',
    ])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
