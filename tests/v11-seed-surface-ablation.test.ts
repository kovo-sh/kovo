/**
 * v11 Stage-Ablation seed surface (`kovo scan --seed-surface <json>` / `--seed-surface-only`).
 *
 * Dev-only fast loop: seed 1-5 specific routes into the Lead Market at T=0 and (with `--seed-surface-only`) run ONLY
 * those leads through live probing + verification, skipping the white-box pre-pass, matrix sweep, browser crawl, and the
 * background multi-lens hunters. Seeds are discovery HINTS: they never confirm anything on their own — every confirmed
 * finding still needs the run's verifier verdict (clean twin => 0 confirmed).
 *
 * Hermetic: temp files + temp SQLite, `Execution.prototype.start` patched for the CLI cases.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { loadSeedSurfaceFile, parseCliArgs, runCli } from '../scripts/cli.ts'
import {
  armedRunSeedSurface, armRunSeedSurface, MAX_SEED_SURFACE_LEADS, parseSeedSurfaceLeads,
  type SeedSurfaceConfig,
} from '../src/server/engine/seed-surface.ts'
import { Execution } from '../src/server/execution.ts'
import type { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4733'
const SEED_PATH = '/api/trpc/organisation.member.invite.find'
const SEED = [{ method: 'get', path: SEED_PATH, opId: 'organisation.member.invite.find', vulnClass: 'Intra_Tenant_RBAC_BFLA', notes: 'member reads owner-only invites' }]

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Run `runCli` with captured stderr (the CLI reports validation errors there). */
async function runCliCaptured(argv: string[]): Promise<{ code: number; stderr: string }> {
  const orig = console.error
  let stderr = ''
  console.error = (...args: unknown[]) => { stderr += `${args.map(String).join(' ')}\n` }
  try { return { code: await runCli(argv), stderr } } finally { console.error = orig }
}

// ---- CLI parsing + fail-fast validation ---------------------------------------------------------------------------

test('cli: --seed-surface / --seed-surface-only parse; invalid combinations fail at parse time', () => {
  const opts = parseCliArgs(['scan', '--origin', ORIGIN, '--seed-surface', 'seeds.json', '--seed-surface-only'])
  assert.ok(opts.seedSurfacePath?.endsWith('seeds.json'))
  assert.equal(opts.seedSurfaceOnly, true)
  assert.equal(parseCliArgs(['--origin', ORIGIN]).seedSurfaceOnly, false, 'default OFF')
  assert.throws(() => parseCliArgs(['--origin', ORIGIN, '--seed-surface-only']), /--seed-surface-only requires --seed-surface/)
  assert.throws(() => parseCliArgs(['--origin', ORIGIN, '--seed-surface', 'x.json', '--no-llm']), /cannot be combined with --no-llm/)
  assert.throws(() => parseCliArgs(['--origin', ORIGIN, '--seed-surface']), /Missing value for --seed-surface/)
})

test('cli: missing / malformed / invalid seed files exit non-zero BEFORE any SQLite or engine work', async (t) => {
  const dir = tempDir(t, 'kovo-seed-cli-')
  const write = (name: string, body: string): string => { const p = join(dir, name); writeFileSync(p, body); return p }
  const cases: Array<[string, string, RegExp]> = [
    ['missing', join(dir, 'nope.json'), /Invalid --seed-surface .*ENOENT/],
    ['directory', dir, /not a regular file/],
    ['malformed', write('bad.json', '[{"method":"GET",'), /malformed JSON/],
    ['not-array', write('obj.json', JSON.stringify(SEED[0])), /must be a JSON array/],
    ['unknown-key', write('typo.json', JSON.stringify([{ method: 'GET', pathTemplate: '/x', vulnClass: 'bola' }])), /unknown key\(s\) pathTemplate/],
    ['protocol-relative', write('pr.json', JSON.stringify([{ method: 'GET', path: '//evil.example/x', vulnClass: 'bola' }])), /origin-relative path/],
    ['foreign-origin', write('fo.json', JSON.stringify([{ ...SEED[0], origin: 'https://not-approved.example' }])), /not an approved --origin/],
    ['oversized', write('big.json', `[${' '.repeat(70 * 1024)}]`), /exceeds 65536 bytes/],
  ]
  for (const [label, path, expected] of cases) {
    const outputDir = join(dir, `out-${label}`)
    const { code, stderr } = await runCliCaptured(['--local-lab', '--origin', ORIGIN, '--seed-surface', path, '--output-dir', outputDir])
    assert.equal(code, 1, `${label}: invalid arguments exit 1 (exit 2 is reserved for confirmed findings >= --fail-on)`)
    assert.match(stderr, expected, `${label}: ${stderr}`)
    assert.equal(existsSync(join(outputDir, 'data')), false, `${label}: fail-fast before the SQLite store is created`)
  }
  const noTarget = await runCliCaptured(['--repo', dir, '--seed-surface', write('ok.json', JSON.stringify(SEED))])
  assert.equal(noTarget.code, 1)
  assert.match(noTarget.stderr, /needs a live target/)
})

test('cli: a valid seed surface is armed for the run before Execution starts, disarmed after, and flagged in summary.json', async (t) => {
  const dir = tempDir(t, 'kovo-seed-cli-ok-')
  const seedFile = join(dir, 'seeds.json')
  writeFileSync(seedFile, JSON.stringify(SEED))
  const outputDir = join(dir, 'out')
  const proto = Execution.prototype as unknown as { start: () => void }
  const originalStart = proto.start
  const captured: { armed: SeedSurfaceConfig | null; runId: string } = { armed: null, runId: '' }
  proto.start = function patchedStart(this: { storage: Store }) {
    const [run] = this.storage.runnable()
    captured.runId = run!.id
    captured.armed = armedRunSeedSurface(captured.runId)
    this.storage.updateRun(captured.runId, { status: 'complete' })
  }
  try {
    const { code } = await runCliCaptured(['--local-lab', '--origin', ORIGIN, '--seed-surface', seedFile, '--seed-surface-only', '--timeout-sec', '5', '--output-dir', outputDir])
    assert.equal(code, 0)
  } finally { proto.start = originalStart }
  const armed = captured.armed
  assert.ok(armed, 'seed surface armed for the run at T=0 (before Execution.start)')
  assert.equal(armed.only, true)
  assert.deepEqual(armed.leads.map(l => [l.method, l.path, l.vulnClass, l.opId]), [['GET', SEED_PATH, 'intra_tenant_rbac_bfla', 'organisation.member.invite.find']])
  assert.equal(armedRunSeedSurface(captured.runId), null, 'disarmed when runCli returns (no cross-run leak)')
  const summary = JSON.parse(readFileSync(join(outputDir, 'summary.json'), 'utf8')) as Record<string, unknown>
  assert.deepEqual(summary.seedSurface, { leads: 1, only: true }, 'ablation runs are labelled, never mistaken for a full scan')
})

test('validator: strict, fail-closed lead schema', () => {
  const [lead] = parseSeedSurfaceLeads([{ method: 'post', path: '/api/members/{id}', vulnClass: 'BOLA', origin: 'HTTP://127.0.0.1:4733/' }])
  assert.deepEqual(lead, { method: 'POST', path: '/api/members/{id}', vulnClass: 'bola', origin: 'http://127.0.0.1:4733' })
  const bad: Array<[unknown, RegExp]> = [
    [[], /1\.\.32 leads/],
    [Array.from({ length: MAX_SEED_SURFACE_LEADS + 1 }, () => SEED[0]), /1\.\.32 leads/],
    [[null], /must be an object/],
    [[{ method: 'TRACE', path: '/x', vulnClass: 'bola' }], /unsupported method/],
    [[{ method: 'GET', path: 'http://evil.example/x', vulnClass: 'bola' }], /origin-relative path/],
    [[{ method: 'GET', path: '/a/../admin', vulnClass: 'bola' }], /dot segments/],
    [[{ method: 'GET', path: '/x?debug=1', vulnClass: 'bola' }], /origin-relative path/],
    [[{ method: 'GET', path: '/x y', vulnClass: 'bola' }], /origin-relative path/],
    [[{ method: 'GET', path: '/x', vulnClass: 'not a class' }], /snake_case/],
    [[{ method: 'GET', path: '/x', vulnClass: 'bola', origin: 'https://h.example/path' }], /bare http\(s\) origin/],
    [[{ method: 'GET', path: '/x', vulnClass: 'bola', origin: 'file:///etc' }], /bare http\(s\) origin/],
    [[{ method: 'GET', path: '/x', vulnClass: 'bola', notes: 'n'.repeat(501) }], /exceeds 500/],
  ]
  for (const [raw, expected] of bad) assert.throws(() => parseSeedSurfaceLeads(raw), expected, JSON.stringify(raw).slice(0, 80))
  // armRunSeedSurface re-validates: an in-process caller cannot smuggle an unchecked lead past the CLI validator.
  assert.throws(() => armRunSeedSurface('run_smuggle', { leads: [{ method: 'GET', path: '//evil.example', vulnClass: 'bola' }], only: true }), /origin-relative path/)
  assert.equal(armedRunSeedSurface('run_smuggle'), null)
})

test('loader: lead origins must match an approved --origin (trailing slash / case-insensitive)', (t) => {
  const file = join(tempDir(t, 'kovo-seed-load-'), 'seeds.json')
  writeFileSync(file, JSON.stringify([{ ...SEED[0], origin: ORIGIN }]))
  assert.equal(loadSeedSurfaceFile(file, [`${ORIGIN.toUpperCase().replace('HTTP', 'http')}/`])[0]?.origin, ORIGIN)
  assert.throws(() => loadSeedSurfaceFile(file, ['http://127.0.0.1:9']), /not an approved --origin/)
})
