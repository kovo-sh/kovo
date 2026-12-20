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

const check = (baseSha: string, tipSha: string) =>
  runLandingChecks({
    repo,
    baseSha,
    tipSha,
    refs: ['agents/s1'],
    integration: false,
    stateDir: join(tmp, 'state'),
  })

test('a docker fidelity host fault (exit 75) is infra, never a lane ejection', async () => {
  const got = await check('deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', tip)
  assert.equal(got.ok, false)
  assert.ok(!got.ok && got.fault === 'infra', JSON.stringify(got))
  assert.match(got.ok ? '' : got.reason, /docker boundary fidelity host fault/)
})

test('a real fidelity suite failure is still a lane fault', async () => {
  const got = await check(base, tip)
  assert.ok(!got.ok && got.fault === 'lane', JSON.stringify(got))
  assert.match(got.ok ? '' : got.reason, /FAILED|docker boundary fidelity/)
})

test('no boundary diff passes', async () => {
  assert.deepEqual(await check(base, plain), { ok: true, reason: '' })
})
