import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { runAdvisoryCli } from '../src/server/app/cli/advisory-cli.ts'
import { ADVISORY_BUNDLE_FILES } from '../src/server/app/export/advisory-export.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const preflight = fileURLToPath(new URL('../scripts/lib/frozen-blind-targets.mts', import.meta.url))

test('blind-exam preflight fails closed on missing, malformed, sealed, and held-out targets', t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-blind-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const canonicalState = join(home, '.config', 'kovo')
  const state = join(home, 'custom-state')
  mkdirSync(canonicalState, { recursive: true })
  mkdirSync(state)
  const corpus = join(state, 'oss-corpus-manifest.json')
  writeFileSync(
    corpus,
    JSON.stringify({
      schema: 'kovo.oss-corpus-manifest/v1',
      repos: {
        'fixture/archived': { cohort: 'held_out_sealed' },
        'fixture/archived-twin': { cohort: 'clean_twin', cleanTwinOf: 'fixture/archived' },
        'fixture/classroom': { cohort: 'train' },
        'fixture/workshop': { cohort: 'train' },
      },
    }),
  )
  const sealed = join(canonicalState, 'frozen-blind-targets.json')
  const run = (...targets: string[]) =>
    spawnSync(process.execPath, [preflight, ...targets], {
      encoding: 'utf8',
      env: { ...process.env, HOME: home, KOVO_STATE_DIR: state },
    })
  const refuse = (targets: string[], reason: RegExp) => {
    const result = run(...targets)
    assert.equal(result.status, 1, result.stderr)
    assert.equal(result.stdout, '')
    assert.match(result.stderr, /^FROZEN_BLIND_TARGET_REFUSED:/)
    assert.match(result.stderr, reason)
    for (const target of targets) assert.ok(!result.stderr.includes(target))
  }

  refuse(['fixture/workshop'], /ENOENT/)
  const targets = ['fixture/classroom', 'https://git.example.invalid/fixture/exam.git']
  for (const malformed of ['{broken', JSON.stringify({ targets: [...targets, 23] })]) {
    writeFileSync(sealed, malformed, { mode: 0o600 })
    refuse(['fixture/workshop'], /malformed sealed manifest/)
  }
  writeFileSync(sealed, JSON.stringify({ targets }), { mode: 0o600 })

  for (const denied of [
    'CLASSROOM',
    'https://mirror.example.invalid/Fixture/Classroom.git/?ref=main',
    'git@git.example.invalid:fixture/exam.git',
    'git@git.example.invalid:/fixture/exam.git',
    'ssh://git@git.example.invalid.:22/fixture/exam.git',
    'https:/git.example.invalid/fixture/exam.git',
    'https://git.example.invalid/fixture/%65xam.git',
    'https://git.example.invalid/fixture/archived.git',
    'archived-twin',
  ]) {
    refuse(['fixture/workshop', denied], /sealed or held out/)
  }
  const permitted = run('fixture/workshop', 'fixture/classroom-tools', 'another/classroom')
  assert.equal(permitted.status, 0, permitted.stderr)
  rmSync(corpus)
  refuse(['fixture/workshop'], /OSS corpus manifest/)
})

test('offline advisory CLI keeps every new and re-exported bundle file at 0600', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-advisory-mode-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const origin = 'https://fixture.example.invalid'
  const storage = new Store(join(dir, 'data'))
  let runId: string
  try {
    const setup = await setupApprovedRun(storage, { environment: 'public', seeds: [origin] })
    runId = setup.runId
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(
      run,
      'verification',
      asset,
      'Local custody fixture',
      'fixture',
    )
    const id = randomUUID()
    const replay = storage.createReplaySpec(
      run,
      worker,
      id,
      {
        version: 1,
        kind: 'tls_audit',
        title: 'Synthetic finding for advisory custody',
        origin,
        targetOrigin: origin,
        category: 'security-misconfiguration',
        cwe: 'CWE-16',
        severity: 'high',
        severityRationale: 'Synthetic score for export eligibility.',
        impact: 'Fixture only.',
        remediation: 'Review the fixture.',
        recheckInstructions: 'Inspect the exported files.',
      },
      [origin],
      {
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          controlPassed: true,
          assertionSummary: { observed: 'fixture seeded', expected: 'fixture seeded' },
          stepStatuses: [],
          retriesRemaining: 0,
        },
      },
    )
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id,
        origin,
        title: 'Synthetic finding for advisory custody',
        status: 'confirmed',
        severity: 'high',
        reason: 'Fixture for checking output permissions.',
        remediation: 'Review the fixture.',
        category: 'security-misconfiguration',
        confidence: 'high',
        evidenceIds: [],
        scopeRevision: run.scopeRevision,
        verificationTier: 'runtime_confirmed',
        cvssScore: 8.1,
      },
      replay.id,
      [origin],
    )
  } finally {
    storage.close()
  }

  const out = join(dir, 'advisories')
  const log = t.mock.method(console, 'log', () => undefined)
  const fetch = t.mock.method(globalThis, 'fetch', () =>
    assert.fail('advisory export called fetch'),
  )
  const exportBundle = () => {
    assert.equal(
      runAdvisoryCli(['export', '--scan-dir', dir, '--run', runId, '--advisory-out', out]),
      0,
    )
    const call = log.mock.calls.at(-1)!
    const summary = JSON.parse(String(call.arguments[0]))
    assert.equal(summary.autoSubmitted, false)
    return summary
  }
  assert.equal(exportBundle().exported, 1)
  const [bundle] = readdirSync(out)
  const bundleDir = join(out, bundle!)
  const assertModes = () => {
    assert.equal(statSync(bundleDir).mode & 0o7777, 0o700)
    assert.deepEqual(readdirSync(bundleDir).sort(), [...ADVISORY_BUNDLE_FILES].sort())
    for (const name of ADVISORY_BUNDLE_FILES) {
      assert.equal(statSync(join(bundleDir, name)).mode & 0o7777, 0o600, name)
    }
    const disclosure = JSON.parse(readFileSync(join(bundleDir, 'disclosure-target.json'), 'utf8'))
    assert.equal(disclosure.autoSubmitted, false)
  }
  assertModes()

  chmodSync(bundleDir, 0o755)
  for (const name of ADVISORY_BUNDLE_FILES) {
    chmodSync(join(bundleDir, name), name === 'reproducer.mjs' ? 0o700 : 0o644)
  }
  assert.equal(exportBundle().exported, 1)
  assertModes()

  const linked = join(bundleDir, 'reproducer.mjs')
  const outside = join(dir, 'untouched')
  writeFileSync(outside, 'untouched')
  rmSync(linked)
  symlinkSync(outside, linked)
  const skipped = exportBundle()
  assert.equal(skipped.exported, 0)
  assert.match(skipped.findings[0].reason, /regular file/)
  assert.equal(readFileSync(outside, 'utf8'), 'untouched')
  assert.equal(fetch.mock.callCount(), 0)
})
