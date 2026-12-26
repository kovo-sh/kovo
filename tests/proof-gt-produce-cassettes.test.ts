/**
 * `scripts/proof-gt-produce-cassettes.mts` real-process contract over synthetic retained `kovo.sqlite` runs: rows
 * persisted as `kis-cas/v3` (bodies split into `kis_exchanges`) are inlined, sanitized and anonymized into one bundle the
 * real `proof-gt-replay.mts` credits; no target name, private id, or credential reaches the bundle or stdout; one refused
 * manifest row publishes nothing; a run without ground truth never yields a decoy nor touches `latest.jsonl.gz`.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gunzipSync, gzipSync } from 'node:zlib'
import { pinProofGtBundle } from '../scripts/lib/proof-gt-bundle-pin.mts'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  captureIntraTenantRbacSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { MEMBER_FP, OWNER_FP, rbacInput } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const PRODUCE = join(REPO_ROOT, 'scripts', 'proof-gt-produce-cassettes.mts')
const REPLAY = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')

/** A synthetic two-part target name and every spelling the recorded wire carries it in. */
const TARGET = 'quuxly-ledger'
const SPELLED = /quuxly[^a-z0-9]?ledger/i
const SECRET = 'S3cretHunter2Value'
const RUN_ID = 'run-private-0001'
/** The runs directory (the default pulse id); no keyed `<kind>-<hex>` token can spell it. */
const PULSE_DIR = 'private-pulse'
const DB = `${TARGET}/white_box/data/kovo.sqlite`

/** One recorded RBAC capsule whose wire names the target; `OWNER_FP` confirms, `MEMBER_FP` rejects. */
function capsule(ownerSibFp: string, extra: Partial<KisFact> = {}): KernelInputSnapshotV1 {
  const input = rbacInput(ownerSibFp)
  const s = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
    opId: `PUT /${TARGET}/settings`,
  })
  const noise: KisFact = {
    exchangeId: 'noise',
    seq: 0,
    origin: `http://${TARGET}.example.test`,
    method: 'GET',
    path: '/',
    status: 200,
    requestHeaders: { authorization: `Bearer ${SECRET}`, 'x-app': 'QuuxlyLedger' },
    responseHeaders: { 'content-type': 'text/html' },
    // Past the inline ceiling, so the body persists as a content-addressed `kis_exchanges` row.
    responseBody: `<title>Quuxly Ledger</title>${'<p>row</p>'.repeat(600)}`,
    actorPersona: null,
    actorTenant: null,
    ...extra,
  }
  return { ...s, facts: [...s.facts, noise] } as KernelInputSnapshotV1
}

interface RowSpec {
  readonly attempt: number
  readonly snapshot: KernelInputSnapshotV1
}

/** A retained run database written through the real persistence path. */
function runDb(runsDir: string, rel: string, rows: readonly RowSpec[]): void {
  const path = join(runsDir, rel)
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
    attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT, outcome TEXT NOT NULL, reason_code TEXT,
    snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE kis_exchanges (run_id TEXT, sha256 TEXT, body TEXT, PRIMARY KEY (run_id, sha256))`)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?,?,?,?,?,?,?,?,?)')
  const body = db.prepare('INSERT OR IGNORE INTO kis_exchanges VALUES (?,?,?)')
  for (const { attempt, snapshot } of rows) {
    const createdAt = new Date().toISOString()
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot: r => {
          const row = { ...r, id: `kis-${attempt}`, attemptIndex: attempt, createdAt }
          for (const e of r.exchanges) body.run(r.runId, e.sha256, e.body)
          insert.run(
            row.id,
            r.runId,
            attempt,
            r.oracle,
            r.opId,
            r.outcome,
            r.reasonCode,
            r.snapshotJson,
            createdAt,
          )
          return row
        },
      },
      snapshot,
      { runId: RUN_ID },
    )
    assert.ok(saved.saved)
  }
  assert.ok(
    db.prepare('SELECT 1 FROM kis_exchanges').get() !== undefined,
    'fixture exercises kis-cas/v3 bodies',
  )
}

const pair = (attemptIndex: number, over: Record<string, unknown> = {}) => ({
  sqlite: DB,
  runId: RUN_ID,
  attemptIndex,
  app: TARGET,
  findingId: 'PRIVATE-1',
  isDecoy: false,
  vulnClass: 'bfla',
  oracleId: 'intra_tenant_rbac_bfla',
  ...over,
})
const PAIRED_TWIN = { findingId: 'PRIVATE-T1', isDecoy: true, pairedFindingIds: ['PRIVATE-1'] }
const manifestOf = (cases: readonly object[]) => ({
  schema: 'proof_gt_pairs_v1',
  guardianSha: '0123456789abcdef0123456789abcdef01234567',
  cases,
})

interface Bench {
  readonly dir: string
  readonly runs: string
  readonly out: string
  readonly produce: (
    args?: readonly string[],
    env?: NodeJS.ProcessEnv,
  ) => ReturnType<typeof spawnAsync>
  readonly manifest: (doc: unknown) => string
}

function bench(t: TestContext): Bench {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-produce-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const runs = join(dir, PULSE_DIR)
  mkdirSync(runs)
  const out = join(dir, 'out')
  const targets = join(dir, 'targets.txt')
  writeFileSync(targets, `${TARGET}\n`)
  const base = ['--runs-dir', runs, '--out-dir', out, '--key-file', join(dir, 'anon.key')]
  return {
    dir,
    runs,
    out,
    produce: (args = [], env = process.env) =>
      spawnAsync(t, process.execPath, [PRODUCE, ...base, '--private-targets', targets, ...args], {
        cwd: REPO_ROOT,
        signal: t.signal,
        env,
      }),
    manifest: doc => {
      const path = join(dir, 'pairs.json')
      writeFileSync(path, JSON.stringify(doc))
      return path
    },
  }
}

const cassettesOf = (path: string): Record<string, any>[] =>
  gunzipSync(readFileSync(path))
    .toString('utf8')
    .split('\n')
    .filter(l => l !== '')
    .map(l => JSON.parse(l))

function assertAnonymous(text: string, where: string): void {
  assert.doesNotMatch(text, SPELLED, `${where} spells the target name`)
  for (const s of [SECRET, RUN_ID, 'PRIVATE-', PULSE_DIR])
    assert.ok(!text.includes(s), `${where} leaks ${s}`)
}

describe('proof-gt-produce-cassettes CLI', { concurrency: true }, () => {
  test('a paired pulse publishes an anonymous latest bundle the real replay credits as fresh', async t => {
    const b = bench(t)
    runDb(b.runs, DB, [
      { attempt: 0, snapshot: capsule(OWNER_FP) },
      { attempt: 1, snapshot: capsule(MEMBER_FP) },
      { attempt: 2, snapshot: capsule(OWNER_FP) },
    ])
    mkdirSync(b.out)
    const previous = gzipSync('previous generation\n')
    writeFileSync(join(b.out, 'latest.jsonl.gz'), previous)
    const manifest = b.manifest(manifestOf([pair(0), pair(1, PAIRED_TWIN)]))
    const r = await b.produce(['--manifest', manifest, '--json'])
    assert.equal(r.status, 0, r.stderr)
    assertAnonymous(r.stdout + r.stderr, 'CLI output')
    const rep = JSON.parse(r.stdout)
    assert.deepEqual(
      [rep.alias, rep.findings, rep.decoys, rep.parity, rep.refused],
      ['latest.jsonl.gz', 1, 1, 2, {}],
    )

    const latest = join(b.out, 'latest.jsonl.gz')
    assertAnonymous(gunzipSync(readFileSync(latest)).toString('utf8'), 'bundle')
    const [finding, decoy] = cassettesOf(latest)
    assert.equal(decoy!.isDecoy, true)
    assert.deepEqual(decoy!.pairedFindingIds, [finding!.findingId], 'twins still join')
    assert.equal(decoy!.app, finding!.app)
    const named = `${rep.sha256.slice(0, 16)}.jsonl.gz`
    assert.deepEqual(pinProofGtBundle(latest), {
      kind: 'ready',
      path: realpathSync(join(b.out, 'bundles', named)),
      sha256: rep.sha256,
      immutable: true,
    })
    assert.equal(statSync(latest).mode & 0o777, 0o600)
    const kept = readdirSync(join(b.out, 'bundles')).filter(n => n !== named)
    assert.equal(kept.length, 1, 'the previous generation is kept, and nothing is left staged')
    assert.deepEqual(readFileSync(join(b.out, 'bundles', kept[0]!)), previous)

    const replay = (...args: string[]) =>
      spawnAsync(
        t,
        process.execPath,
        [REPLAY, '--cassettes', latest, '--fail-on-fp', '--fail-on-stale', ...args],
        { cwd: REPO_ROOT, signal: t.signal },
      )
    const [fresh, other] = await Promise.all([
      replay('--expect-pulse', rep.pulse, '--expect-sha', rep.sha256),
      replay('--expect-pulse', 'pulse-0000000000000000'),
    ])
    assert.equal(fresh.status, 0, fresh.stderr)
    assert.match(fresh.stdout, /provable0fp=1\/1 .* fpP0=0 rejectedTwins=1 gate=pass/)
    assert.match(fresh.stdout, / stale=0 verdict=fresh$/m)
    assert.equal(other.status, 75, other.stdout)
  })

  test('one refused manifest row publishes nothing; the private report names it, stdout does not', async t => {
    const b = bench(t)
    runDb(b.runs, DB, [
      { attempt: 0, snapshot: capsule(OWNER_FP) },
      { attempt: 1, snapshot: capsule(MEMBER_FP, { responseBody: '<p>lost</p>'.repeat(600) }) },
    ])
    {
      // The decoy's own content-addressed body is gone, so its recorded kernel input cannot be rebuilt.
      using db = new DatabaseSync(join(b.runs, DB))
      const lost = db.prepare("DELETE FROM kis_exchanges WHERE body LIKE '%<p>lost</p>%'").run()
      assert.ok(lost.changes > 0)
    }
    const report = join(b.dir, 'refusals.json')
    const refusal = async (cases: readonly object[]) => {
      const r = await b.produce([
        '--manifest',
        b.manifest(manifestOf(cases)),
        '--private-report',
        report,
      ])
      assert.equal(r.status, 1, r.stdout)
      assertAnonymous(r.stdout + r.stderr, 'CLI output')
      assert.ok(!existsSync(join(b.out, 'latest.jsonl.gz')))
      assert.deepEqual(readdirSync(join(b.out, 'bundles')), [], 'no staged bundle survives')
      return JSON.parse(readFileSync(report, 'utf8')).refusals.map(
        (x: { attemptIndex: number; code: string }) => [x.attemptIndex, x.code],
      )
    }
    assert.deepEqual(await refusal([pair(0), pair(1, PAIRED_TWIN)]), [[1, 'unreadable_snapshot']])
    assert.deepEqual(await refusal([pair(0), pair(9, PAIRED_TWIN)]), [[9, 'missing_row']])
    assert.equal(statSync(report).mode & 0o777, 0o600)
  })

  test('a password in a multipart upload, decodable or not, is published only as its fingerprint', async t => {
    const b = bench(t)
    const upload = (contentType: string, requestBody: string): Partial<KisFact> => ({
      method: 'POST',
      requestHeaders: { 'content-type': contentType },
      requestBody,
    })
    const part = `Content-Disposition: form-data; name="password"\r\n\r\n${SECRET}`
    const whole = upload('multipart/form-data; boundary=B', `--B\r\n${part}\r\n--B--\r\n`)
    const unreadable = upload('multipart/form-data', `password ${SECRET}`)
    runDb(b.runs, DB, [
      { attempt: 0, snapshot: capsule(OWNER_FP, whole) },
      { attempt: 1, snapshot: capsule(MEMBER_FP, unreadable) },
    ])
    const r = await b.produce([
      '--manifest',
      b.manifest(manifestOf([pair(0), pair(1, PAIRED_TWIN)])),
    ])
    assert.equal(r.status, 0, r.stderr)
    const bundle = gunzipSync(readFileSync(join(b.out, 'latest.jsonl.gz'))).toString('utf8')
    assertAnonymous(bundle, 'bundle')
    assert.match(bundle, /name=\\"password\\"\\r\\n\\r\\nkis-fp-[0-9a-f]{16}\\r\\n/)
  })

  test('without a manifest: live-parity bundle, no invented decoy, latest untouched, stable ids', async t => {
    const b = bench(t)
    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0]), Buffer.from(TARGET)])
    const binary = { responseBinary: { bodyBase64: png.toString('base64'), truncated: false } }
    runDb(b.runs, DB, [
      { attempt: 0, snapshot: capsule(OWNER_FP, binary) },
      { attempt: 1, snapshot: capsule(MEMBER_FP) },
    ])
    runDb(b.runs, 'cell-01/data/kovo.sqlite', [{ attempt: 0, snapshot: capsule(OWNER_FP) }])
    const r = await b.produce()
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /alias=micro-live\.jsonl\.gz .* findings=2 decoys=0 parity=2\/2 /)
    assert.match(r.stdout, / refused_unattributed_app=1$/m)
    assertAnonymous(r.stdout + r.stderr, 'CLI output')
    assert.ok(!existsSync(join(b.out, 'latest.jsonl.gz')))
    const path = join(b.out, 'micro-live.jsonl.gz')
    const rows = cassettesOf(path)
    assertAnonymous(gunzipSync(readFileSync(path)).toString('utf8'), 'bundle')
    assert.deepEqual(
      rows.map(c => [c.isDecoy, c.vulnClass]),
      [
        [false, 'unlabeled'],
        [false, 'unlabeled'],
      ],
    )
    assert.ok(!JSON.stringify(rows).includes(png.toString('base64')), 'opaque bytes are withheld')

    const bytes = readFileSync(path)
    assert.equal((await b.produce()).status, 0)
    assert.deepEqual(readFileSync(path), bytes, 'same rows + same key = the same bundle')
  })

  test('usage and malformed manifests exit 2; an in-repo output is refused', async t => {
    const b = bench(t)
    runDb(b.runs, DB, [{ attempt: 0, snapshot: capsule(OWNER_FP) }])
    const bad: readonly (readonly [unknown, RegExp])[] = [
      [{ schema: 'other', cases: [] }, /not a proof_gt_pairs_v1 document/],
      [manifestOf([pair(0)]), /names no decoy/],
      [
        manifestOf([pair(0), pair(1, { ...PAIRED_TWIN, pairedFindingIds: ['PRIVATE-9'] })]),
        /paired with a finding the manifest lacks/,
      ],
      [manifestOf([pair(0), pair(0, PAIRED_TWIN)]), /repeats an earlier case or its row/],
    ]
    for (const [doc, message] of bad) {
      const r = await b.produce(['--manifest', b.manifest(doc)])
      assert.equal(r.status, 2, r.stdout)
      assert.match(r.stderr, message)
      assertAnonymous(r.stderr, 'usage error')
    }
    const inRepo = await b.produce(['--out-dir', join(REPO_ROOT, 'tmp-produce-out')])
    assert.equal(inRepo.status, 2)
    assert.match(inRepo.stderr, /outside the repository/)
  })

  test('--sync ships the published file; a failed worker is a host fault after a local publish', async t => {
    const b = bench(t)
    runDb(b.runs, DB, [{ attempt: 0, snapshot: capsule(OWNER_FP) }])
    const bin = join(b.dir, 'bin')
    mkdirSync(bin)
    writeFileSync(join(bin, 'ssh'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    const log = join(b.dir, 'rsync.log')
    writeFileSync(join(bin, 'rsync'), `#!/bin/sh\necho "$*" >> '${log}'\nexit 12\n`, {
      mode: 0o755,
    })
    const pool = join(b.dir, 'compute-pool.json')
    writeFileSync(pool, JSON.stringify([{ name: 'local' }, { name: 'w-1', host: 'w-1' }]))
    const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, KOVO_POOL_CONFIG: pool }
    const r = await b.produce(['--sync'], env)
    assert.equal(r.status, 75, r.stdout)
    assert.match(r.stdout, /^SYNC_FAIL w-1 step=rsync exit=12$/m)
    const published = join(b.out, 'micro-live.jsonl.gz')
    assert.ok(readFileSync(log, 'utf8').includes(`${realpathSync(published)} w-1:`))
    assert.ok(statSync(published).isFile())
  })
})
