/**
 * pmr-07881779c5a1: runLandingChecks (the real LANDING_SH over the real merge-stream.sh run_docker_fidelity) maps a
 * docker-fidelity host fault (exit 75, no verdict) to fault 'infra', never the 'lane' fault that ejects a clean
 * member; a real suite failure stays 'lane', and a tip with no boundary diff passes.
 * Real processes: a real git repo and a `docker` shim on PATH (< 5s, no Docker daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { runLandingChecks } from '../scripts/lib/merge-batch-landing.mts'

const tmp = mkdtempSync(join(tmpdir(), 'mbl-df-host-fault-'))
const savedPath = process.env.PATH
const savedTmp = process.env.KOVO_TMPDIR
after(() => {
  process.env.PATH = savedPath
  if (savedTmp === undefined) delete process.env.KOVO_TMPDIR
  else process.env.KOVO_TMPDIR = savedTmp
  rmSync(tmp, { recursive: true, force: true })
})

function sh(cmd: string, cwd: string): string {
  const r = spawnSync('bash', ['-c', cmd], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

// base -> tip touches worker/ (a boundary path) and ships a failing fidelity suite; `plain` touches nothing boundary.
const repo = join(tmp, 'repo')
mkdirSync(join(repo, 'worker'), { recursive: true })
mkdirSync(join(repo, 'tests'))
writeFileSync(join(repo, 'worker/a.txt'), 'a\n')
const g = 'git -c user.email=t@t -c user.name=t -c commit.gpgsign=false'
sh(`git init -q && ${g} add -A && ${g} commit -qm base`, repo)
const base = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'docs.md'), 'x\n')
sh(`${g} add -A && ${g} commit -qm plain`, repo)
const plain = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'worker/a.txt'), 'b\n')
writeFileSync(join(repo, 'tests/docker-boundary-fidelity.test.ts'), 'process.exit(1)\n')
sh(`${g} add -A && ${g} commit -qm tip`, repo)
const tip = sh('git rev-parse HEAD', repo)
const bin = join(tmp, 'bin')
mkdirSync(bin)
writeFileSync(
  join(bin, 'docker'),
  `#!/usr/bin/env bash\n[[ "$*" == *'-f '* ]] && echo ${sh(`git rev-parse ${tip}:worker`, repo)}\nexit 0\n`,
)
chmodSync(join(bin, 'docker'), 0o755)
process.env.PATH = `${bin}:${savedPath}`
process.env.KOVO_TMPDIR = join(tmp, 'kovo-tmp')
mkdirSync(process.env.KOVO_TMPDIR)

// runLandingChecks forwards the lane's stderr to process.stderr. Here that stream carries the stub suite's own
// `node --test` failure report (`✖ … test at tests/docker-boundary-fidelity.test.ts:1:1`, `FAIL tests/docker-…`),
// which in a gate log (a warm runner shares the gate's stderr) the failure digests would blame on the real
// tests/docker-boundary-fidelity.test.ts. Capture it per call so it is asserted here and never reaches the gate log.
async function check(baseSha: string, tipSha: string) {
  const write = process.stderr.write
  let stderr = ''
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  }) as typeof process.stderr.write
  try {
    const got = await runLandingChecks({
      repo,
      baseSha,
      tipSha,
      refs: ['agents/s1'],
      integration: false,
      stateDir: join(tmp, 'state'),
    })
    return { got, stderr }
  } finally {
    process.stderr.write = write
  }
}

test('a docker fidelity host fault (exit 75) is infra, never a lane ejection', async () => {
  const { got, stderr } = await check('deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', tip)
  assert.equal(got.ok, false)
  assert.ok(!got.ok && got.fault === 'infra', JSON.stringify(got))
  assert.match(got.ok ? '' : got.reason, /docker boundary fidelity host fault/)
  assert.match(
    stderr,
    /docker boundary fidelity cannot diff deadbeef\.\.\w{8}; no verdict \(infra fault\)/,
  )
})

test('a real fidelity suite failure is still a lane fault', async () => {
  const { got, stderr } = await check(base, tip)
  assert.ok(!got.ok && got.fault === 'lane', JSON.stringify(got))
  assert.match(got.ok ? '' : got.reason, /FAILED|docker boundary fidelity/)
  assert.match(stderr, /^== merge-stream: docker boundary fidelity \(.*worker\/a\.txt\)$/m)
  assert.match(stderr, /^FAIL tests\/docker-boundary-fidelity\.test\.ts$/m)
})

test('no boundary diff passes', async () => {
  const { got, stderr } = await check(base, plain)
  assert.deepEqual(got, { ok: true, reason: '' })
  assert.doesNotMatch(stderr, /docker boundary fidelity/)
})
