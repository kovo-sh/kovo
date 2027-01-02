/**
 * Proof (QA bug-hunt 791906465): merge-stream.sh run_docker_fidelity returns the declared infra-fault exit 75 (no
 * verdict) on host faults — a failed `git diff`, a missing prefer-mise-node.sh pin helper — and only a real suite
 * failure returns 1. Through fail_check (NODE_TEST_EXITS) the fault is GATE_UNAVAILABLE, never GATE_FAILED.
 * Real processes only: the real function text (extracted exactly as merge-batch-landing.mts does), a real git repo,
 * and a `docker` shim on PATH (< 5s, no Docker daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const MS = join(ROOT, 'scripts/merge-stream.sh')
const RC_LIB = join(ROOT, 'scripts/lib/merge-rc-verdict.sh')
const tmp = mkdtempSync(join(tmpdir(), 'df-host-fault-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

function sh(cmd: string, cwd: string): string {
  const r = spawnSync('bash', ['-c', cmd], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

// A repo whose base..tip diff touches a boundary path (worker/), plus a docker shim whose image label matches.
const repo = join(tmp, 'repo')
mkdirSync(join(repo, 'worker'), { recursive: true })
mkdirSync(join(repo, 'tests'))
writeFileSync(join(repo, 'worker/Dockerfile'), 'a\n')
// What goes into the worker image starts the wipe suite as well; here it passes.
writeFileSync(join(repo, 'tests/attorney-sandbox-wipe-docker.test.ts'), '')
const g = 'git -c user.email=t@t -c user.name=t -c commit.gpgsign=false'
sh(`git init -q && ${g} add -A && ${g} commit -qm base`, repo)
const base = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'worker/Dockerfile'), 'b\n')
writeFileSync(join(repo, 'tests/docker-boundary-fidelity.test.ts'), 'process.exit(1)\n')
sh(`${g} add -A && ${g} commit -qm tip`, repo)
const tip = sh('git rev-parse HEAD', repo)
const workerHash = sh(`git rev-parse ${tip}:worker`, repo)
const bin = join(tmp, 'bin')
mkdirSync(bin)
writeFileSync(
  join(bin, 'docker'),
  `#!/usr/bin/env bash\n[[ "$*" == *'-f '* ]] && echo ${workerHash}\nexit 0\n`,
)
chmodSync(join(bin, 'docker'), 0o755)
const pinDir = join(tmp, 'scripts')
mkdirSync(join(pinDir, 'lib'), { recursive: true })
writeFileSync(join(pinDir, 'lib/prefer-mise-node.sh'), 'prefer_mise_node() { :; }\n')
const PICKER = 'lib/docker-suite-pick.mts'
symlinkSync(join(ROOT, 'scripts', PICKER), join(pinDir, PICKER))
// The suites can be picked there, but not run: the pin helper is missing.
const noPinDir = join(tmp, 'no-pin')
mkdirSync(join(noPinDir, 'lib'), { recursive: true })
symlinkSync(join(ROOT, 'scripts', PICKER), join(noPinDir, PICKER))

function run(scriptDir: string, b: string): { rc: number; verdict: string; err: string } {
  const script =
    `set -u\nms='${MS}'\n${scriptDir ? `SCRIPT_DIR='${scriptDir}'\n` : ''}` +
    `eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"\n` +
    `source '${RC_LIB}'\nt0=$(date +%s); BASE_REF=main; BASE_SHA=${base}; MERGED_SHA=${tip}\n` +
    'emit_result() { echo "emit $1"; }\n' +
    `rc=0; run_docker_fidelity '${repo}' '${b}' '${tip}' landing || rc=$?\necho "rc=$rc"\n` +
    `(( rc == 0 )) || ( fail_check "$rc" 'scripts/lib/merge-infra-verdict.mts#NODE_TEST_EXITS' GATE_FAILED df )\n`
  const r = spawnSync('bash', ['-c', script], {
    encoding: 'utf8',
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, NODE_TEST_CONTEXT: '' },
  })
  const rc = Number(/^rc=(\d+)$/m.exec(r.stdout)?.[1] ?? -1)
  const verdict = /^emit (\S+)$/m.exec(r.stdout)?.[1] ?? ''
  return { rc, verdict, err: `${r.stdout}${r.stderr}` }
}

test('failed git diff is infra fault 75 / GATE_UNAVAILABLE, never GATE_FAILED', () => {
  const got = run(pinDir, 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef')
  assert.equal(got.rc, 75, got.err)
  assert.equal(got.verdict, 'GATE_UNAVAILABLE', got.err)
})

test('missing prefer-mise-node.sh pin helper is infra fault 75 / GATE_UNAVAILABLE', () => {
  const got = run(noPinDir, base)
  assert.equal(got.rc, 75, got.err)
  assert.equal(got.verdict, 'GATE_UNAVAILABLE', got.err)
  assert.match(got.err, /cannot load \S+prefer-mise-node\.sh/)
})

test('no answer to which suites run is infra fault 75 / GATE_UNAVAILABLE, never a pass', () => {
  const got = run(join(tmp, 'nowhere'), base)
  assert.equal(got.rc, 75, got.err)
  assert.equal(got.verdict, 'GATE_UNAVAILABLE', got.err)
  assert.match(got.err, /cannot tell which Docker suites this diff runs/)
})

test('a real suite failure is still a conclusive 1 / GATE_FAILED', () => {
  const got = run(pinDir, base)
  assert.equal(got.rc, 1, got.err)
  assert.equal(got.verdict, 'GATE_FAILED', got.err)
})
