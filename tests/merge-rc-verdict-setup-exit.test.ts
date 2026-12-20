/**
 * Proof (QA shift-left 9bbe1d4c0): the shell exit classifier (scripts/lib/merge-rc-verdict.sh rc_verdict ->
 * merge-infra-verdict.mts rcVerdictLine) grades a check's exit against that check's OWN declared exits, never a
 * catch-all "everything but 75 / 124 / 126 / 127 / > 128 is conclusive". The merged-tree gate's setup exit 2
 * (worker-gate.sh: KOVO_TMPDIR mkdir, bad args, missing roles lib) is GATE_UNAVAILABLE exit 75 / TRAIN_GATE
 * UNAVAILABLE — the same no-verdict the TS side reads (gateVerdict(2, WORKER_GATE_EXITS)) — never GATE_FAILED /
 * TRAIN_GATE FAIL. Every rc_verdict caller in the merge shell names a declaration that resolves to an exported
 * VerdictExits. Real processes only (the shell helpers and the real worker-gate.sh), no network (< 5s).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const RC_LIB = join(ROOT, 'scripts/lib/merge-rc-verdict.sh')
const GATE_REF = 'scripts/lib/merge-infra-verdict.mts#WORKER_GATE_EXITS'

/** Source the real helper with merge-stream's globals stubbed; prints `emit <status>` and the shell's exit. */
function shell(body: string): { status: number | null; out: string } {
  const script =
    `source '${RC_LIB}'\n` +
    't0=$(date +%s); BASE_REF=main; BASE_SHA=0123456789abcdef; MERGED_SHA=fedcba9876543210\n' +
    'emit_result() { echo "emit $1 $3"; }\n' +
    body
  const r = spawnSync('bash', ['-c', script], { encoding: 'utf8' })
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

/** The real merged-tree gate faulting in setup: KOVO_TMPDIR under a regular file cannot be created. */
function workerGateSetupExit(): number {
  const dir = mkdtempSync(join(tmpdir(), 'rc-verdict-setup-'))
  try {
    writeFileSync(join(dir, 'file'), '')
    const r = spawnSync('bash', [join(ROOT, 'scripts/worker-gate.sh')], {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env, KOVO_TMPDIR: join(dir, 'file', 'tmp') },
    })
    assert.match(r.stderr, /cannot create KOVO_TMPDIR/, r.stderr)
    return r.status ?? -1
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('worker-gate setup exit 2 through fail_check is GATE_UNAVAILABLE exit 75, never GATE_FAILED', () => {
  const rc = workerGateSetupExit()
  assert.equal(rc, 2)
  const got = shell(`fail_check ${rc} '${GATE_REF}' GATE_FAILED 'merged-tree gate'`)
  assert.equal(got.status, 75, got.out)
  assert.match(got.out, /^emit GATE_UNAVAILABLE merged-tree gate named no verdict \(no_verdict: /m)
  assert.doesNotMatch(got.out, /GATE_FAILED/)
})

test('worker-gate setup exit 2 through train_check_failed is TRAIN_GATE UNAVAILABLE, never TRAIN_GATE FAIL', () => {
  const got = shell(
    `train_check_failed 2 '${GATE_REF}' b1 'merged-tree gate' ''; echo "abort=$TRAIN_ABORT_STATUS"`,
  )
  assert.match(got.out, /TRAIN_GATE UNAVAILABLE \[b1\]/)
  assert.match(got.out, /abort=GATE_UNAVAILABLE/)
  assert.doesNotMatch(got.out, /TRAIN_GATE FAIL/)
})

test('a declared verdict exit stays a branch verdict (exit 1 -> GATE_FAILED / TRAIN_GATE FAIL)', () => {
  const single = shell(`fail_check 1 '${GATE_REF}' GATE_FAILED 'merged-tree gate'`)
  assert.equal(single.status, 1, single.out)
  assert.match(single.out, /^emit GATE_FAILED merged-tree gate exited 1/m)
  const train = shell(`train_check_failed 1 '${GATE_REF}' b1 'merged-tree gate' ' (x)'`)
  assert.match(train.out, /TRAIN_GATE FAIL \[b1\] \(x\)/)
})

test('a declared fault exit is inconclusive; a missing or bogus declaration fails closed', () => {
  const flip = shell(
    "rc_verdict 3 'scripts/lib/merge-infra-verdict.mts#FLIP_GATES_EXITS' 'flip gate'",
  )
  assert.match(
    flip.out,
    /^inconclusive no_verdict: flip gate: exit 3 \(declared prerequisite fault/m,
  )
  for (const ref of ['', 'scripts/lib/merge-infra-verdict.mts#INFRA_FAULT_EXIT', '/etc/passwd#X'])
    assert.match(
      shell(`rc_verdict 1 '${ref}' 'gate'`).out,
      /^inconclusive no_verdict: gate: exit-status classifier did not run \(rc=1\)/m,
      ref,
    )
})

test('every rc_verdict / fail_check / train_check_failed caller passes a declaration that resolves', () => {
  for (const rel of ['scripts/merge-stream.sh', 'scripts/lib/merge-early-layer1.sh']) {
    const src = readFileSync(join(ROOT, rel), 'utf8')
    const refs = new Map<string, string>()
    for (const m of src.matchAll(/^\s*([A-Z0-9_]+_EXITS_REF)="([^"]+)"$/gm)) refs.set(m[1]!, m[2]!)
    const calls = [
      ...src.matchAll(/\b(rc_verdict|fail_check|train_check_failed) ("\$[a-z_]+")( "[^"]*")?/g),
    ]
    assert.ok(calls.length > 0, `${rel}: no classifier calls found`)
    for (const [call, , , exitsArg] of calls) {
      const name = /^ "\$([A-Z0-9_]+_EXITS_REF)"$/.exec(exitsArg ?? '')?.[1]
      assert.ok(name, `${rel}: ${call}… must pass its gate's *_EXITS_REF declaration second`)
      const ref = refs.get(name)
      assert.ok(ref, `${rel}: ${name} is not defined in this file`)
      // Exit 0 is a verdict in every declaration: `conclusive` proves the ref imports an exported VerdictExits.
      assert.equal(
        shell(`rc_verdict 0 '${ref}' '${name}'`).out.trim(),
        'conclusive',
        `${rel}: ${ref}`,
      )
    }
  }
})
