// @isolated: spawns the real oracle-upper-bound runner (full Execution) against in-process loopback twins
/**
 * External `kovo.proof-gt-case/v1` white-box repo resolution for `scripts/oracle-upper-bound.ts --external-case`
 * (hermetic: tmp files + 127.0.0.1 twins only).
 *
 * The white-box tree must attach wherever the personas file lives: a case-declared `repoDir` / `cleanRepoDir` (relative
 * to the case file) wins, a declared tree that is not a directory fails closed (`repo_dir_missing`, never a silent
 * black-box run), and a farm root still resolves from `oobRelay.stateDir` when the personas file sits outside `state/`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { LOOPBACK_CASES } from '../scripts/lib/upper-bound-cases.ts'
import {
  parseExternalCase,
  PROOF_GT_CASE_SCHEMA,
  resolveExternalRepoDir,
} from '../scripts/lib/upper-bound-external-case.ts'
import {
  resolveRoles,
  startLoopbackNotesTwin,
  type ResolvedUpperBoundTarget,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-ext-repo-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const baseCase = (over: Record<string, unknown> = {}) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'nt-read',
  app: 'nt',
  oracleRoute: 'tenancy_canary',
  protocol: 'rest',
  proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
  targetOrigin: 'http://127.0.0.1:41001',
  cleanOrigin: 'http://127.0.0.1:41002',
  personasFile: 'creds/personas.json',
  ...over,
})

const farmRepo = (root: string) => join(root, 'repos', 'nt')

test('repoDir / cleanRepoDir resolve relative to the case file; the clean twin defaults to repoDir', () => {
  const [vuln, clean] = parseExternalCase(
    baseCase({ repoDir: 'src/vuln', cleanRepoDir: '/abs/clean' }),
    '/cases',
  )
  assert.deepEqual([vuln?.repoDir, clean?.repoDir], ['/cases/src/vuln', '/abs/clean'])
  const [v2, c2] = parseExternalCase(baseCase({ repoDir: 'src' }), '/cases')
  assert.deepEqual([v2?.repoDir, c2?.repoDir], ['/cases/src', '/cases/src'])
  const [v3] = parseExternalCase(baseCase(), '/cases')
  assert.equal(v3?.repoDir, null, 'undeclared = derive from the farm root')
  assert.throws(() => parseExternalCase(baseCase({ repoDir: '' }), '/c'), /`repoDir`/)
})

test('resolveExternalRepoDir: a declared tree attaches outside state/, fails closed when absent', t => {
  const dir = tmp(t)
  mkdirSync(join(dir, 'tree'))
  const [declared] = parseExternalCase(baseCase({ repoDir: 'tree' }), dir)
  assert.ok(declared)
  assert.deepEqual(resolveExternalRepoDir(declared, undefined, false, farmRepo), {
    repoDir: join(dir, 'tree'),
  })
  assert.deepEqual(resolveExternalRepoDir(declared, undefined, true, farmRepo), { repoDir: null })
  const [missing] = parseExternalCase(baseCase({ repoDir: 'nope' }), dir)
  assert.deepEqual(resolveExternalRepoDir(missing!, undefined, false, farmRepo), {
    skip: 'repo_dir_missing',
  })
  // Undeclared: --farm-dir, then the oobRelay state dir's farm root, then a `state/<name>/personas.json` root.
  const [loose] = parseExternalCase(baseCase(), dir)
  assert.deepEqual(resolveExternalRepoDir(loose!, undefined, false, farmRepo), { repoDir: null })
  assert.deepEqual(resolveExternalRepoDir(loose!, '/farm', false, farmRepo), {
    repoDir: '/farm/repos/nt',
  })
  const [viaState] = parseExternalCase(baseCase({ oobRelay: { stateDir: '/f/state/nt' } }), dir)
  assert.deepEqual(resolveExternalRepoDir(viaState!, undefined, false, farmRepo), {
    repoDir: '/f/repos/nt',
  })
  const [inState] = parseExternalCase(baseCase({ personasFile: '/g/state/nt/personas.json' }), dir)
  assert.deepEqual(resolveExternalRepoDir(inState!, undefined, false, farmRepo), {
    repoDir: '/g/repos/nt',
  })
})

function writePersonas(file: string, twin: ResolvedUpperBoundTarget): void {
  const personas = Object.fromEntries(
    twin.personas.map(p => [
      p.handle,
      { secret: p.secret, authKind: p.authKind, tenantRef: p.tenantRef, privilege: p.privilege },
    ]),
  )
  writeFileSync(file, JSON.stringify({ personas }), { mode: 0o600 })
}

function runCli(
  t: TestContext,
  args: readonly string[],
): Promise<{ code: number | null; stdout: string }> {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  for (const k of ['KOVO_CANARY_HOST', 'KOVO_CANARY_PORT', 'KOVO_CANARY_PUBLIC_URL']) delete env[k]
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  return new Promise((done, fail) => {
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', c => (stdout += String(c)))
    child.stderr?.on('data', c => (stderr += String(c)))
    child.on('error', fail)
    child.on('close', code => {
      if (code !== 0 && code !== 1) process.stderr.write(stderr)
      done({ code, stdout })
    })
  })
}

test('real process: personas outside state/ run white-box via repoDir; a missing cleanRepoDir skips', async t => {
  const dir = tmp(t)
  const [vuln, clean] = await Promise.all([
    startLoopbackNotesTwin('vuln'),
    startLoopbackNotesTwin('clean'),
  ])
  t.after(() => Promise.all([vuln.stop(), clean.stop()]))
  const spec = LOOPBACK_CASES.find(c => c.id === 'loopback-bola-read-c-vuln')!
  const [prove] = kovoRunChain(
    spec.turns({ origins: [vuln.origin], roles: resolveRoles(vuln.personas), seed: {} }),
  )
  mkdirSync(join(dir, 'creds'))
  writePersonas(join(dir, 'creds', 'vuln.json'), vuln)
  writePersonas(join(dir, 'creds', 'clean.json'), clean)
  mkdirSync(join(dir, 'src-tree'))
  writeFileSync(join(dir, 'src-tree', 'README.md'), '# notes twin\n')
  const caseFile = join(dir, 'case.json')
  writeFileSync(
    caseFile,
    JSON.stringify(
      baseCase({
        oracleRoute: String(prove?.args.oracle),
        proveScript: String(prove?.args.script),
        targetOrigin: vuln.origin,
        cleanOrigin: clean.origin,
        personasFile: 'creds/vuln.json',
        cleanPersonasFile: 'creds/clean.json',
        repoDir: 'src-tree',
        cleanRepoDir: 'no-such-tree',
        endpoints: spec.endpoints,
      }),
    ),
  )
  const { code, stdout } = await runCli(t, ['--external-case', caseFile, '--concurrency', '2'])
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.deepEqual(
    card.cases.map(r => [r.id, r.outcome, r.passed, r.whiteboxAttached, r.skipReason]),
    [
      ['nt-read-vuln', 'ran', true, true, null],
      ['nt-read-clean', 'skipped', false, false, 'repo_dir_missing'],
    ],
  )
  assert.equal(card.cases[0]?.familyOrRule, 'coding_prove:cross_tenant_read')
  assert.ok(!stdout.includes('ubtok_'), 'scorecard is secret-free')
  assert.equal(code, 0)
})
