/**
 * DB-attested `plantedRows` survive every persona loader through ONE custody validator (`parsePersonaPlantedRows`):
 * Oracle Upper-Bound `personas.json` (`parseFarmPersonas` -> `toApprovedRunPersona` -> vault `.planted-rows` sidecar)
 * and `kovo scan --persona <handle:file>` parse exactly what `--persona @bundle` parses; malformed, orphan, or
 * duplicate-marker rows fail closed in-process and via the real `cli.ts` / `oracle-upper-bound.ts` processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { loadPersonaFile, loadPersonaSpecs } from '../scripts/lib/cli-persona-file.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { toApprovedRunPersona } from '../scripts/lib/synth-llm/execution-harness.ts'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import {
  parseFarmPersonas,
  upperBoundRunPersonas,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.planted-rows.example'
const MARKER_A = 'kovo-canary-plant-a1'
const MARKER_B = 'kovo-canary-plant-b2'
const CUSTODY_ROW = {
  plaintext: MARKER_A,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: '41',
  fkParents: [],
}
const LEGACY_ROW = { plaintext: MARKER_B, table: 'notes', pk: '42' }
const PLANTED = [CUSTODY_ROW, LEGACY_ROW]

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const personaBody = (over: Record<string, unknown> = {}) => ({
  authKind: 'bearer',
  secret: 'tok-owner-a',
  tenantRef: 'org-a',
  privilege: 'owner',
  canaryMarkers: [MARKER_A, MARKER_B],
  plantedRows: PLANTED,
  ...over,
})

const farmPersonas = (over: Record<string, unknown> = {}) => ({
  personas: {
    org_a_owner: personaBody(over),
    org_b_owner: {
      authKind: 'bearer',
      secret: 'tok-owner-b',
      tenantRef: 'org-b',
      privilege: 'owner',
    },
  },
})

function writeOwnerOnly(dir: string, name: string, body: unknown): string {
  const file = join(dir, name)
  writeFileSync(file, JSON.stringify(body), { mode: 0o600 })
  return file
}

const MALFORMED: ReadonlyArray<[string, unknown]> = [
  ['schema-invalid row', [{ plaintext: MARKER_A, table: 'notes' }]],
  ['forged extra field', [{ ...LEGACY_ROW, attested: true }]],
  ['orphan marker', [{ ...LEGACY_ROW, plaintext: 'not-a-registered-marker' }]],
  ['duplicate marker', [LEGACY_ROW, { ...LEGACY_ROW, pk: '43' }]],
  ['non-array', { rows: PLANTED }],
]

test('parseFarmPersonas forwards valid plantedRows into the vault planted-row sidecar', async t => {
  const parsed = parseFarmPersonas(farmPersonas())
  assert.deepEqual(parsed[0]!.plantedRows, PLANTED)
  assert.equal('plantedRows' in parsed[1]!, false, 'no rows declared => none forwarded')
  const approved = upperBoundRunPersonas(parsed, undefined).map(toApprovedRunPersona)
  assert.deepEqual(approved[0]!.plantedRows, PLANTED)

  const storage = new Store(tmp(t, 'planted-rows-ub-store-'))
  t.after(() => storage.close())
  const setup = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    personas: approved,
  })
  const resolved = resolveRunPersonas(storage, setup.projectId, setup.personaIds)
  assert.deepEqual(resolved.get('org_a_owner')!.plantedRows, PLANTED)
  assert.equal(resolved.get('org_b_owner')!.plantedRows, undefined)
})

test('parseFarmPersonas rejects malformed / unattested plantedRows fail-closed', () => {
  for (const [label, plantedRows] of MALFORMED)
    assert.throws(
      () => parseFarmPersonas(farmPersonas({ plantedRows })),
      /persona org_a_owner: plantedRows /,
      label,
    )
})

test('--persona handle:file parses plantedRows identically to @bundle', t => {
  const dir = tmp(t, 'planted-rows-cli-')
  const file = writeOwnerOnly(dir, 'owner.json', personaBody())
  const bundle = writeOwnerOnly(dir, 'bundle.json', {
    version: 1,
    personas: [{ handle: 'org_a_owner', originAllowlist: [ORIGIN], ...personaBody() }],
  })
  const single = loadPersonaFile(`org_a_owner:${file}`, [ORIGIN], false)
  const [fromBundle] = loadPersonaSpecs(`@${bundle}`, [ORIGIN], false)
  assert.deepEqual(single.plantedRows, PLANTED)
  assert.deepEqual(single.plantedRows, fromBundle!.plantedRows)
  assert.deepEqual(single.canaryMarkers, fromBundle!.canaryMarkers)

  for (const [label, plantedRows] of MALFORMED) {
    const bad = writeOwnerOnly(
      dir,
      `bad-${label.replaceAll(' ', '-')}.json`,
      personaBody({ plantedRows }),
    )
    assert.throws(
      () => loadPersonaFile(`org_a_owner:${bad}`, [ORIGIN], false),
      /plantedRows /,
      label,
    )
    const badBundle = writeOwnerOnly(dir, `bad-bundle-${label.replaceAll(' ', '-')}.json`, [
      { handle: 'org_a_owner', originAllowlist: [ORIGIN], ...personaBody({ plantedRows }) },
    ])
    assert.throws(() => loadPersonaSpecs(`@${badBundle}`, [ORIGIN], false), /plantedRows /, label)
  }
})

test('real process: kovo scan --persona handle:file with an orphan planted row fails closed', t => {
  const dir = tmp(t, 'planted-rows-cli-proc-')
  const file = writeOwnerOnly(
    dir,
    'owner.json',
    personaBody({ plantedRows: [{ ...LEGACY_ROW, plaintext: 'not-a-registered-marker' }] }),
  )
  const res = spawnSync(
    process.execPath,
    [
      ...PRODUCTION_NODE_FLAGS,
      'scripts/cli.ts',
      'scan',
      '--origin',
      ORIGIN,
      '--persona',
      `owner_a:${file}`,
    ],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 },
  )
  assert.equal(res.status, 1, res.stderr)
  assert.match(res.stderr, /plantedRows must name distinct canaryMarkers of the same persona/)
  assert.ok(!res.stderr.includes('tok-owner-a'), 'stderr carries no credential bytes')
})

test('real process: oracle-upper-bound --external-case fails a forged planted row closed', async t => {
  const dir = tmp(t, 'planted-rows-ub-proc-')
  const twin = await listenDisposable(t, (_req, res) => void res.end('ok'))
  writeOwnerOnly(
    dir,
    'personas.json',
    farmPersonas({ plantedRows: [{ ...LEGACY_ROW, attested: true }] }),
  )
  const caseFile = writeOwnerOnly(dir, 'case.json', {
    schema: PROOF_GT_CASE_SCHEMA,
    id: 'planted-read',
    app: 'nt',
    oracleRoute: 'tenancy_canary',
    protocol: 'rest',
    proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
    targetOrigin: twin.origin,
    personasFile: 'personas.json',
  })
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const runner = resolve(REPO_ROOT, 'scripts/oracle-upper-bound.ts')
  const { child } = spawnDisposable(t, process.execPath, [runner, '--external-case', caseFile], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  const { code, stdout, stderr } = await new Promise<{
    code: number | null
    stdout: string
    stderr: string
  }>((done, fail) => {
    let out = ''
    let err = ''
    child.stdout?.on('data', c => (out += String(c)))
    child.stderr?.on('data', c => (err += String(c)))
    child.on('error', fail)
    child.on('close', c => done({ code: c, stdout: out, stderr: err }))
  })
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.equal(card.cases.length, 1, stderr)
  assert.equal(card.cases[0]?.passed, false)
  assert.equal(card.cases[0]?.runStatus, 'error')
  assert.match(String(card.cases[0]?.detail), /persona org_a_owner: plantedRows is invalid/)
  assert.ok(!stdout.includes('tok-owner-a'), 'scorecard is secret-free')
  assert.equal(code, 1)
})
