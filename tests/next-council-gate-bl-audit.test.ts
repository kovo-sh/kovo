/**
 * next-council-gate.mjs `AUTO_BL_AUDIT` feeder: real-process runs of the gate against a temp git
 * fixture repo (`src/server/<subdir>` clusters) + temp `bl-audit-ledger.json`; nothing touches
 * ~/.config, SSH, or the live pool.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPTS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const SCRIPT = join(SCRIPTS_DIR, 'next-council-gate.mjs')
const NOW = '2026-12-09T12:00:00.000Z'
const GIT_ENV = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function fixtureRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'bl-audit-gate-'))
  roots.push(dir)
  const write = (rel: string, lines: string[]) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), `${lines.join('\n')}\n`)
  }
  const heuristic = (n: number) =>
    Array.from({ length: n }, (_, i) => `export const K${i}_RE = /k${i}/`)
  write('src/server/discovery/scan.ts', heuristic(260))
  write('src/server/kernel/oracle.ts', heuristic(255))
  write('src/server/core/small.ts', heuristic(5))
  write('src/server/unmapped/big.ts', heuristic(400))
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { env: GIT_ENV, stdio: 'pipe' })
  git('init', '-q')
  git('add', '.')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'fixture')
  const state = join(dir, 'state')
  mkdirSync(state)
  const pool = (ratio: number) => {
    const p = join(state, `pool-${ratio}.json`)
    const node = {
      name: 'w1',
      online: true,
      interactive: false,
      headroom: { effectiveFreeRatio: ratio },
    }
    writeFileSync(p, JSON.stringify({ nodes: [node] }))
    return p
  }
  return { dir, state, blLedger: join(state, 'bl-audit-ledger.json'), pool }
}

function gate(fx: ReturnType<typeof fixtureRepo>, args: string[]) {
  const r = spawnSync(
    process.execPath,
    [
      SCRIPT,
      ...['--ledger', join(fx.state, 'ledger.json'), '--red-lock', join(fx.state, 'red.lock')],
      ...['--priorities', join(fx.state, 'priorities.md'), '--bl-audit-ledger', fx.blLedger],
      ...['--now', NOW, ...args],
    ],
    { encoding: 'utf8', cwd: fx.dir, env: GIT_ENV },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

const evaluateArgs = (poolPath: string) => [
  ...['--json', '--skip-telemetry-probe', '--coding-councils', '3'],
  ...['--non-test-commits-since-sweep', '0', '--pool-json', poolPath],
]

describe('next-council-gate AUTO_BL_AUDIT feeder', () => {
  it('routes the top unaudited hotspot to the coordinator; recording an audit drops it', () => {
    const fx = fixtureRepo()
    const args = evaluateArgs(fx.pool(0.5))
    const first = gate(fx, args)
    assert.equal(first.action, 'AUTO_BL_AUDIT')
    assert.equal(first.reason, 'council_pipeline_full')
    assert.equal(first.recommendedCluster, 'discovery')
    assert.equal(first.researchRoom, '@coordinator')
    const ranked = first.blAuditCandidates.map((c: any) => [c.subdir, c.researchRoom, c.reason])
    assert.deepEqual(ranked, [
      ['discovery', '@coordinator', 'never_audited'],
      ['kernel', '@coordinator', 'never_audited'],
    ])
    assert.deepEqual(first.signals.blAuditCandidates, first.blAuditCandidates)
    assert.equal(first.blAuditCandidates[0].regexHits, 260)

    const rec = gate(fx, ['--record-bl-audit', 'discovery'])
    assert.equal(rec.recorded, 'discovery')
    const head = execFileSync('git', ['-C', fx.dir, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
    }).trim()
    const ledger = JSON.parse(readFileSync(fx.blLedger, 'utf8'))
    assert.deepEqual(ledger.subdirs.discovery, { lastAuditedSha: head, auditedAt: NOW })

    const second = gate(fx, args)
    assert.equal(second.action, 'AUTO_BL_AUDIT')
    assert.equal(second.recommendedCluster, 'kernel')
    assert.equal(second.researchRoom, '@coordinator')
    assert.deepEqual(
      second.blAuditCandidates.map((c: any) => c.subdir),
      ['kernel'],
    )

    gate(fx, ['--record-bl-audit', 'kernel', '--sha', head])
    const done = gate(fx, args)
    assert.equal(done.action, 'YIELD')
    assert.equal(done.reason, 'council_pipeline_full')
    assert.deepEqual(done.signals.blAuditCandidates, [])
  })

  it('low headroom (< 30%) yields cleanly while still reporting candidates', () => {
    const fx = fixtureRepo()
    const r = gate(fx, evaluateArgs(fx.pool(0.29)))
    assert.equal(r.action, 'YIELD')
    assert.equal(r.reason, 'council_pipeline_full')
    assert.equal(r.recommendedCluster, undefined)
    assert.deepEqual(
      r.signals.blAuditCandidates.map((c: any) => c.subdir),
      ['discovery', 'kernel'],
    )
  })

  it('an unreachable audit sha stays a candidate and surfaces a probe error', () => {
    const fx = fixtureRepo()
    gate(fx, ['--record-bl-audit', 'discovery', '--sha', 'deadbeefdeadbeef'])
    const r = gate(fx, evaluateArgs(fx.pool(0.5)))
    assert.equal(r.recommendedCluster, 'discovery')
    assert.equal(r.blAuditCandidates[0].reason, 'audit_sha_unreachable')
    assert.ok(r.probeErrors.includes('bl_audit_sha_unreachable:discovery'))
  })

  it('no retired persistent @research-* room handle remains under scripts/', () => {
    const offenders: string[] = []
    const walk = (dir: string) => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        if (e.name === 'node_modules') continue
        const p = join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else if (e.isFile() && /@research-[a-z]/.test(readFileSync(p, 'utf8'))) offenders.push(p)
      }
    }
    walk(SCRIPTS_DIR)
    assert.deepEqual(offenders, [])
  })
})
