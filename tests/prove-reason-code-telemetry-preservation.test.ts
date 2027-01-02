/**
 * Gate-2 `redacted:58+` telemetry erasure: a rejected proof must carry the kernel's structured
 * machine code (`rejectedBy` / a code-shaped reason / `failureCode`) as `reasonCode`, never the verdict's prose, so the
 * code survives end to end — seam `verify_result` event -> product-shaped `kovo.sqlite` -> a real
 * `recall-death-map.mjs` process over `sqlite-funnel-reader.mjs` — instead of collapsing to `redacted`. Prose rides
 * `hint` only and never reaches telemetry. Fast (< 5s), loopback only, zero internal mocks: every rejection is the real
 * sealed kernel's own verdict over live 127.0.0.1 hops, settled through the real seam kernel port.
 *
 * Credential-shaped values are assembled at runtime from synthetic parts so repository secret scanners never see them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { MACHINE_CODE_SHAPE } from '../src/server/core/ports/reject-reason-codes.ts'
import { machineCode } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEATH_MAP = join(REPO_ROOT, 'scripts/recall-death-map.mjs')
/** A synthetic origin the hand-written telemetry rows carry (nothing listens there). */
const origin = 'http://127.0.0.1:1'
const SYNTHETIC_TOKEN = `${'gh'}p_${'a1B2c3D4e5'.repeat(3)}F6g7H8`
const PROSE =
  `probe exchange sh-prb at ${origin}/api/v1/admin/settings?access_token=${SYNTHETIC_TOKEN} ` +
  'did not substantiate the claimed delta'
const PATH = `/api/v1/admin/settings?access_token=${SYNTHETIC_TOKEN}`
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-0c7e5a91f3' },
]
/** An anonymous control and a forged-token probe of one admin path, both denied by the clean twin. */
const FORGED_TOKEN_SCRIPT = `
  await kovo.control(() => kovo.user('anonymous').fetch(kovo.args.path))
  await kovo.probe(() => kovo.user('anonymous').fetch(kovo.args.path, {
    method: 'GET',
    headers: { authorization: 'Bearer kovo-invalid-probe' },
  }))
`

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** The real seam kernel port over a real 127.0.0.1 target that denies every request (real broker + hop recorder). */
async function seamHarness(t: TestContext) {
  const target = await startJsonFixture(t, PERSONAS, () => [401, { error: 'unauthorized' }])
  const factLog = createHostFactLog()
  const verdicts: Rec[] = []
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail as Rec)
        },
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: { persistSwarmLead: () => {}, factLog },
      },
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, target, PERSONAS, factLog),
    [target],
    loopbackPersonaInfos(PERSONAS),
  )
  const prove = (oracle: string) =>
    kernel.runProofScript({ oracle, script: FORGED_TOKEN_SCRIPT, args: { path: PATH } })
  return { prove, verdicts, counters }
}

/** Product-shaped `events` table holding the seam's `verify_result` details, read by a real death-map process. */
function deathMapVerifyHistogram(details: readonly Rec[]): unknown[][] {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-reason-code-telemetry-'))
  roots.push(dir)
  const dbPath = join(dir, 'kovo.sqlite')
  const db = new DatabaseSync(dbPath)
  db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
    message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);`)
  const ins = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, 0)',
  )
  for (const d of details) ins.run('run-1', 'v9.option7.verify_result', PROSE, JSON.stringify(d))
  db.close()
  const manifest = writeRecallCorpusManifest(dir, { app: 'train' })
  const r = spawnSync(
    process.execPath,
    [DEATH_MAP, '--sqlite', `app=${dbPath}`, '--corpus-manifest', manifest, '--json'],
    { encoding: 'utf8', timeout: 5000 },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.ok(!r.stdout.includes(SYNTHETIC_TOKEN), 'death map leaked the credential')
  assert.ok(!r.stdout.includes(origin), 'death map leaked the probe URL')
  const target = (JSON.parse(r.stdout) as { targets: Rec[] }).targets[0]!
  return (target['rejectionHistogram'] as Rec[])
    .filter(x => x['stage'] === 'verify')
    .map(x => [x['oracle'], x['reasonCode'], x['count']])
}

describe('rejected proof: structured reasonCode survives seam -> sqlite -> funnel reader', () => {
  for (const [oracle, expected] of [
    // The kernel names its own code beside its prose reason.
    ['auth_state_machine', 'auth_bypass_probe_not_served'],
    ['sqli', 'missing_host_boolean_pair'],
    // The kernel's reason is itself code-shaped.
    ['economic_conservation', 'missing_baseline_readback_record'],
    // The settlement names a structured code beside a prose hint.
    ['missing_authentication', 'probe_denied'],
  ] as const) {
    it(`${oracle}: ${expected}`, async t => {
      const h = await seamHarness(t)
      const out = await h.prove(oracle)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, expected, JSON.stringify(out))
      assert.match(expected, MACHINE_CODE_SHAPE)
      assert.equal(h.counters.get(`kernel.rejected.${expected}`), 1)
      assert.equal(h.verdicts.length, 1)
      const v = h.verdicts[0]!
      assert.equal(v['rejectedBy'], expected)
      assert.equal(v['reason'], expected)
      // The rejection's own words ride the agent-facing hint; its prose never reaches a code slot or telemetry.
      assert.ok(out.hint, 'the rejection keeps its hint')
      if (!MACHINE_CODE_SHAPE.test(out.hint)) {
        assert.ok(!JSON.stringify(h.verdicts).includes(out.hint), 'prose reached telemetry')
      }
      assert.ok(!JSON.stringify(h.verdicts).includes(SYNTHETIC_TOKEN))
      assert.deepEqual(deathMapVerifyHistogram(h.verdicts), [[oracle, expected, 1]])
    })
  }

  it('the settlement code precedence: `:`-bearing code kept whole; prose-only falls back to the host literal', () => {
    // The candidate order a terminal settlement passes (rejectedBy, modernSaas rejectedBy, reason, failureCode).
    assert.equal(
      machineCode('kernel_rejected', 'composite:control_legitimacy', undefined, PROSE, undefined),
      'composite:control_legitimacy',
    )
    assert.equal(
      machineCode('kernel_rejected', undefined, undefined, PROSE, undefined),
      'kernel_rejected',
    )
    const rejected = {
      verified: false,
      outcome: 'rejected',
      oracleId: 'auth_state_machine',
      failedStage: 'kernel_prove',
    }
    assert.deepEqual(
      deathMapVerifyHistogram([
        {
          ...rejected,
          rejectedBy: 'composite:control_legitimacy',
          reason: 'composite:control_legitimacy',
        },
        { ...rejected, rejectedBy: 'kernel_rejected', reason: 'kernel_rejected' },
      ]),
      [
        ['auth_state_machine', 'composite:control_legitimacy', 1],
        ['auth_state_machine', 'kernel_rejected', 1],
      ],
    )
  })
})

describe('sqlite-funnel-reader keeps prose / credentials redacted', () => {
  it('legacy prose rejections and credential-shaped codes never surface verbatim', () => {
    const rejected = (fields: Rec): Rec => ({
      verified: false,
      outcome: 'rejected',
      oracleId: 'tenant_read',
      failedStage: 'kernel_prove',
      ...fields,
    })
    assert.deepEqual(
      deathMapVerifyHistogram([
        // Pre-fix producer shape: prose in both code slots keeps only the reason's leading word, never the prose.
        rejected({ rejectedBy: PROSE, reason: PROSE }),
        rejected({ rejectedBy: SYNTHETIC_TOKEN, reason: SYNTHETIC_TOKEN }),
        // A structured code beats the leading word of a free-text reason.
        rejected({ rejectedBy: 'secret_disclosed', reason: 'missing_premise: free text' }),
      ]),
      [
        ['tenant_read', 'probe', 1],
        ['tenant_read', 'redacted', 1],
        ['tenant_read', 'secret_disclosed', 1],
      ],
    )
  })
})
