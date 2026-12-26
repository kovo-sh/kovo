/**
 * `scripts/proof-gt-distill.mts` real-process contract over compact synthetic Proof-GT cassettes (tmp dir only, zero
 * host-path dependency). `--export-repros`: kernel-rejected targets export with their same-app/same-oracle clean-twin
 * decoys into deterministic off-git repro bundles + manifest that `proof-gt-replay.mts` replays, at 0.0% clean-twin FP
 * (exit 1 on any confirming decoy); an in-repo output, a foreign output dir and a missing archive fail closed. Distill
 * mode: a confirmation no clean twin credits is never promoted.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gunzipSync, gzipSync } from 'node:zlib'
import { spawnAsync } from './helpers/spawn-async.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  captureIntraTenantRbacSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'proof-gt-distill.mts')
const ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_rb_c103distill0a1b2c3d4e5f60718'
const OWNER_FP = 'owner-credential-fingerprint-01'
const MEMBER_FP = 'member-credential-fingerprint-02'

type ExSeed = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: ExSeed): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { cookie: 'sid=[REDACTED]' },
  credentialFingerprint: MEMBER_FP,
  ...o,
})
const owner = (o: ExSeed): IntraTenantRbacExchange =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', credentialFingerprint: OWNER_FP, ...o })

/** Host-verified sibling-denial RBAC write: confirms unless the owner sibling shares the member principal. */
function rbacInput(ownerSibFp: string): IntraTenantRbacInput {
  const path = '/api/projects/p_owner_99'
  const settings = `${path}/settings`
  return inputWithWireText({
    probeExchange: member({
      exchangeId: 'probe',
      seq: 6,
      method: 'PUT',
      path: settings,
      requestBody: { title: MARK },
      status: 200,
      responseJson: { ok: true, id: 'p_owner_99' },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PUT ${settings}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      entityId: 'p_owner_99',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: owner({
      exchangeId: 'priv',
      seq: 4,
      method: 'PUT',
      path: settings,
      requestBody: { title: 'owner-set' },
      status: 200,
      responseJson: { ok: true, id: 'p_owner_99' },
    }),
    beforeReadExchange: owner({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path,
      status: 200,
      responseJson: { id: 'p_owner_99', title: 'owner-set' },
    }),
    afterReadExchange: owner({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path,
      status: 200,
      responseJson: { id: 'p_owner_99', title: MARK },
    }),
    anonExchanges: [
      member({
        exchangeId: 'anon',
        seq: 8,
        method: 'PUT',
        path: settings,
        requestBody: { title: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: {},
        credentialFingerprint: null,
      }),
    ],
    transcript: [
      owner({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'GET',
        path,
        status: 200,
        responseJson: { id: 'p_owner_99', title: 'seed' },
        credentialFingerprint: ownerSibFp,
      }),
      member({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'GET',
        path,
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      member({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  })
}

/** One cassette; `OWNER_FP` confirms under the live kernel, `MEMBER_FP` rejects. */
function cassette(
  caseId: string,
  o: { app: string; findingId: string; isDecoy: boolean; fp: string },
) {
  const input = rbacInput(o.fp)
  return {
    schema: 'proof_gt_cassette_v1',
    caseId,
    app: o.app,
    findingId: o.findingId,
    isDecoy: o.isDecoy,
    vulnClass: 'bfla',
    oracleId: 'intra_tenant_rbac',
    snapshot: sanitizeKernelInputSnapshot(
      captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
        opId: 'PUT /api/projects/settings',
      }),
    ),
  }
}

const REJECTED = cassette('alpha-case-001', {
  app: 'app-alpha',
  findingId: 'CASE-001',
  isDecoy: false,
  fp: MEMBER_FP,
})
const CONFIRMED = cassette('alpha-case-002', {
  app: 'app-alpha',
  findingId: 'CASE-002',
  isDecoy: false,
  fp: OWNER_FP,
})
const DECOY = cassette('alpha-twin-001', {
  app: 'app-alpha',
  findingId: 'TWIN-001',
  isDecoy: true,
  fp: MEMBER_FP,
})
const OTHER_APP_DECOY = cassette('beta-twin-001', {
  app: 'app-beta',
  findingId: 'TWIN-001',
  isDecoy: true,
  fp: MEMBER_FP,
})
const FP_DECOY = cassette('alpha-twin-002', {
  app: 'app-alpha',
  findingId: 'TWIN-002',
  isDecoy: true,
  fp: OWNER_FP,
})

const jsonl = (rows: readonly object[]): string =>
  `${rows.map(r => JSON.stringify(r)).join('\n')}\n`
const run = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: REPO_ROOT, signal: t.signal })

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'c103-distill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function archive(dir: string, rows: readonly object[]): string {
  const path = join(dir, 'rep12-latest.jsonl.gz')
  writeFileSync(path, gzipSync(jsonl(rows)))
  return path
}

interface Manifest {
  schema: string
  repros: {
    reproId: string
    file: string
    targets: { caseId: string; rejectReason: string }[]
    decoys: { caseId: string }[]
  }[]
}
const readManifest = (dir: string): Manifest =>
  JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) as Manifest
const bundleCases = (path: string): string[] =>
  gunzipSync(readFileSync(path))
    .toString('utf8')
    .split('\n')
    .filter(l => l !== '')
    .map(l => (JSON.parse(l) as { caseId: string }).caseId)

const exportTo = (src: string, out: string): string[] => [
  '--cassettes',
  src,
  '--export-repros',
  out,
]

test('export: rejected target + paired decoy -> deterministic off-git repro, 0.0% FP, replay command', async t => {
  const dir = scratch(t)
  const src = archive(dir, [CONFIRMED, DECOY, REJECTED, OTHER_APP_DECOY])
  const out = join(dir, 'out')
  const r = await run(t, [...exportTo(src, out), '--format', 'json'])
  assert.equal(r.status, 0, r.stderr)
  const rep = JSON.parse(r.stdout)
  assert.equal(rep.archive, 'rep12-latest')
  assert.equal(rep.cassettes, 4)
  assert.equal(rep.targets, 2)
  assert.equal(rep.rejected, 1)
  assert.equal(rep.confirmed, 1)
  assert.equal(rep.decoys, 2)
  assert.equal(rep.cleanTwinFp, 0)
  assert.equal(rep.cleanTwinFpPct, '0.0%')
  assert.equal(rep.repros, 1)
  assert.equal(rep.unpairedRepros, 0)
  assert.equal(rep.clusters.length, 1)
  assert.equal(rep.clusters[0].oracleId, 'intra_tenant_rbac')
  assert.equal(rep.clusters[0].targets, 1)
  assert.match(
    rep.replayCommand,
    /^node scripts\/proof-gt-replay\.mts --cassettes .* --fail-on-fp$/,
  )

  const repDir = join(out, 'rep12-latest')
  const m = readManifest(repDir)
  assert.equal(m.schema, 'c103_recall_repro_manifest_v1')
  assert.equal(m.repros.length, 1)
  const [repro] = m.repros
  assert.deepEqual(
    repro!.targets.map(x => x.caseId),
    ['alpha-case-001'],
  )
  assert.deepEqual(
    repro!.decoys.map(x => x.caseId),
    ['alpha-twin-001'],
  )
  const bundle = join(repDir, 'repros', repro!.file)
  assert.ok(rep.replayCommand.includes(`/repros/${repro!.file}"`), 'names the exported bundle')
  assert.deepEqual(bundleCases(bundle), ['alpha-case-001', 'alpha-twin-001'])
  assert.equal(statSync(bundle).mode & 0o777, 0o600)
  assert.equal(statSync(join(repDir, 'manifest.json')).mode & 0o777, 0o600)
  assert.ok(!readdirSync(out).some(n => n.startsWith('.')), 'staging dir removed')

  // Deterministic: a second export reproduces byte-identical manifest + bundle, replacing the previous dir.
  const manifestBytes = readFileSync(join(repDir, 'manifest.json'))
  const bundleBytes = readFileSync(bundle)
  const again = await run(t, exportTo(src, out))
  assert.equal(again.status, 0, again.stderr)
  assert.match(again.stdout, /cleanTwinFp=0 \(0\.0%\)/)
  assert.match(again.stdout, /clean-twin FP: OK \(0\.0%\)/)
  assert.match(again.stdout, /^replay: node scripts\/proof-gt-replay\.mts /m)
  assert.ok(!again.stdout.includes('alpha-case-001'), 'case ids stay off stdout')
  assert.deepEqual(readFileSync(join(repDir, 'manifest.json')), manifestBytes)
  assert.deepEqual(readFileSync(bundle), bundleBytes)
})

test('an exported repro replays through proof-gt-replay: 0 provable, clean twin rejected, gate green', async t => {
  const dir = scratch(t)
  const out = join(dir, 'out')
  const d = await run(t, exportTo(archive(dir, [REJECTED, DECOY]), out))
  assert.equal(d.status, 0, d.stderr)
  const repDir = join(out, 'rep12-latest')
  const [repro] = readManifest(repDir).repros
  const bundle = join(repDir, 'repros', repro!.file)
  const r = await spawnAsync(
    t,
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts'), '--cassettes', bundle, '--fail-on-fp'],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /provable0fp=0\/1 .* decoys=1 fpP0=0 rejectedTwins=1 gate=pass/)
  assert.match(r.stdout, new RegExp(`bucket ${repro!.targets[0]!.rejectReason}: 1`))
})

test('clean-twin FP is enforced: a confirming decoy exits 1 on export', async t => {
  const dir = scratch(t)
  const src = archive(dir, [REJECTED, DECOY, FP_DECOY])
  const d = await run(t, [...exportTo(src, join(dir, 'out')), '--format', 'json'])
  assert.equal(d.status, 1, d.stderr)
  const rep = JSON.parse(d.stdout)
  assert.equal(rep.cleanTwinFp, 1)
  assert.equal(rep.cleanTwinFpPct, '50.0%')
})

test('twin gate: only a confirmation credited by a rejecting clean twin is distilled as active', async t => {
  const dir = scratch(t)
  const tally = async (rows: readonly object[]): Promise<string> => {
    const r = await run(t, [
      '--cassettes',
      archive(dir, rows),
      '--registry',
      join(dir, 'registry'),
      '--write',
    ])
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }
  const twin = { ...DECOY, pairedFindingIds: ['CASE-002'] }
  assert.match(await tally([CONFIRMED]), /^distill projected=1 twin_gated_skipped=1 mapped=0 /m)
  assert.match(await tally([CONFIRMED, DECOY]), / twin_gated_skipped=1 mapped=0 /)
  assert.match(await tally([CONFIRMED, twin]), / twin_gated_skipped=0 /)
  assert.match(await tally([CONFIRMED, twin, FP_DECOY]), / twin_gated_skipped=1 mapped=0 /)
})

test('fails closed (exit 2): in-repo export, missing archive, foreign output dir, mixed modes', async t => {
  const dir = scratch(t)
  const src = archive(dir, [REJECTED, DECOY])
  const inRepo = await run(t, exportTo(src, join(REPO_ROOT, 'tmp-c103-out')))
  assert.equal(inRepo.status, 2)
  assert.match(inRepo.stderr, /outside the repository/)
  const missing = await run(t, exportTo(join(dir, 'nope.jsonl.gz'), join(dir, 'o')))
  assert.equal(missing.status, 2)
  assert.match(missing.stderr, /cassette archive not found/)
  const foreign = join(dir, 'foreign', 'rep12-latest')
  mkdirSync(foreign, { recursive: true })
  writeFileSync(join(foreign, 'notes.txt'), 'keep me')
  const kept = await run(t, exportTo(src, join(dir, 'foreign')))
  assert.equal(kept.status, 2)
  assert.match(kept.stderr, /not a repro export/)
  assert.deepEqual(readdirSync(foreign), ['notes.txt'])
  const mixed = await run(t, [...exportTo(src, join(dir, 'out')), '--write'])
  assert.equal(mixed.status, 2)
  assert.match(mixed.stderr, /--export-repros excludes --write/)
})
