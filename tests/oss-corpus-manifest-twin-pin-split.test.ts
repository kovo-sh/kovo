import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'lib', 'oss-corpus-manifest.mjs')
const SCHEMA = 'kovo.oss-corpus-manifest/v1'

function withManifest(repos: Record<string, unknown>, fn: (path: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-corpus-pin-'))
  try {
    const path = join(dir, 'manifest.json')
    writeFileSync(path, JSON.stringify({ schema: SCHEMA, heldOutPct: 20, repos }))
    fn(path)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const run = (path: string, ...args: string[]) =>
  spawnSync(process.execPath, [SCRIPT, '--manifest', path, ...args], { encoding: 'utf8' })

const trainPair = {
  'acme/app-a': { cohort: 'train', assignedAt: '2026-01-01T00:00:00.000Z' },
  'acme/app-a-fixed': {
    cohort: 'clean_twin',
    cleanTwinOf: 'acme/app-a',
    assignedAt: '2026-01-01T00:00:00.000Z',
  },
}

test('pinning a clean twin held out while its member is train is refused (pair never straddles)', () => {
  withManifest(trainPair, path => {
    const pin = run(path, '--pin', 'acme/app-a-fixed', '--cohort', 'held_out_sealed')
    assert.equal(pin.status, 1, pin.stderr)
    assert.match(pin.stderr, /pin the vulnerable member held out first/)
    const saved = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(saved.repos['acme/app-a-fixed'].cohort, 'clean_twin')
    assert.equal(run(path, '--check-audit', 'acme/app-a').status, 0)
  })
})

test('pinning the member held out first then the twin keeps both sides held out', () => {
  withManifest(trainPair, path => {
    assert.equal(run(path, '--pin', 'acme/app-a', '--cohort', 'held_out_cve').status, 0)
    const pin = run(path, '--pin', 'acme/app-a-fixed', '--cohort', 'held_out_sealed')
    assert.equal(pin.status, 0, pin.stderr)
    assert.equal(run(path, '--check-audit', 'acme/app-a').status, 1)
    assert.equal(run(path, '--check-audit', 'acme/app-a-fixed').status, 1)
  })
})

test('a legacy manifest with a held-out twin of a train member refuses auditing the member', () => {
  withManifest(
    {
      ...trainPair,
      'acme/app-a-fixed': { ...trainPair['acme/app-a-fixed'], cohort: 'held_out_sealed' },
    },
    path => {
      const audit = run(path, '--check-audit', 'acme/app-a')
      assert.equal(audit.status, 1)
      assert.match(audit.stderr, /held-out vulnerable \/ clean-twin pair/)
    },
  )
})

test('clean twin: an unrelated train repo stays auditable', () => {
  withManifest(
    { ...trainPair, 'acme/app-b': { cohort: 'train', assignedAt: '2026-01-01T00:00:00.000Z' } },
    path => {
      assert.equal(run(path, '--pin', 'acme/app-a', '--cohort', 'held_out_cve').status, 0)
      const audit = run(path, '--check-audit', 'acme/app-b')
      assert.equal(audit.status, 0, audit.stderr)
      assert.equal(JSON.parse(audit.stdout).action, 'AUDIT_ALLOWED')
    },
  )
})

test('graduated_eval repos and their clean twins stay held out (audit refused, heldOut reported)', () => {
  withManifest(trainPair, path => {
    assert.equal(run(path, '--pin', 'acme/app-a', '--cohort', 'held_out_cve').status, 0)
    assert.equal(run(path, '--pin', 'acme/app-a', '--cohort', 'graduated_eval').status, 0)
    const saved = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(saved.repos['acme/app-a'].wasHeldOut, true)
    for (const slug of ['acme/app-a', 'acme/app-a-fixed']) {
      const audit = run(path, '--check-audit', slug)
      assert.equal(audit.status, 1, `${slug}: ${audit.stdout}`)
      assert.match(audit.stderr, /cohort firewall: offline audit refused/)
      // Idempotent re-assign of an existing repo reports the authoritative isHeldOutRepo verdict.
      const assign = run(path, '--assign', slug)
      assert.equal(assign.status, 0, assign.stderr)
      assert.equal(JSON.parse(assign.stdout).heldOut, true)
    }
  })
})

test('a graduated_eval repo pinned straight from train is sealed too, with its twin', () => {
  withManifest(trainPair, path => {
    assert.equal(run(path, '--pin', 'acme/app-a', '--cohort', 'graduated_eval').status, 0)
    assert.equal(run(path, '--check-audit', 'acme/app-a').status, 1)
    assert.equal(run(path, '--check-audit', 'acme/app-a-fixed').status, 1)
  })
})

const twinGroup = {
  ...trainPair,
  'acme/app-a-fixed-2': { ...trainPair['acme/app-a-fixed'] },
}

/** Re-assigning an existing repo is a no-op that reports the `isHeldOutRepo` verdict. */
function heldOutVerdict(path: string, slug: string): boolean {
  const assign = run(path, '--assign', slug)
  assert.equal(assign.status, 0, assign.stderr)
  return JSON.parse(assign.stdout).heldOut
}

for (const [label, seal] of [
  ['held_out_sealed', { cohort: 'held_out_sealed' }],
  ['graduated_eval', { cohort: 'graduated_eval' }],
  ['wasHeldOut provenance', { wasHeldOut: true }],
] as const)
  test(`one sealed clean twin (${label}) holds out its member and its unsealed sibling twin`, () => {
    const sealedTwin = { ...twinGroup['acme/app-a-fixed-2'], ...seal }
    const unrelated = { cohort: 'train', assignedAt: '2026-01-01T00:00:00.000Z' }
    withManifest(
      { ...twinGroup, 'acme/app-a-fixed-2': sealedTwin, 'acme/app-b': unrelated },
      path => {
        for (const slug of Object.keys(twinGroup)) {
          assert.equal(heldOutVerdict(path, slug), true, slug)
          const audit = run(path, '--check-audit', slug)
          assert.equal(audit.status, 1, `${slug}: ${audit.stdout}`)
          assert.match(audit.stderr, /cohort firewall: offline audit refused/)
        }
        assert.equal(heldOutVerdict(path, 'acme/app-b'), false)
      },
    )
  })

test('clean twins stay auditable when their member and every sibling twin are unsealed', () => {
  withManifest(twinGroup, path => {
    for (const slug of Object.keys(twinGroup)) {
      assert.equal(heldOutVerdict(path, slug), false, slug)
      const audit = run(path, '--check-audit', slug)
      assert.equal(audit.status, 0, audit.stderr)
    }
  })
})
