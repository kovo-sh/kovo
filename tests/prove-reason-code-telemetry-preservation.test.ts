/**
 * Gate-2 `redacted:58+` telemetry erasure: a rejected single-hop `kernel.prove` must carry the kernel's structured
 * machine code (`rejectedBy` / a code-shaped reason / `failureCode`) as `reasonCode`, never the verdict's prose, so the
 * code survives end to end — seam `verify_result` event -> product-shaped `kovo.sqlite` -> a real
 * `recall-death-map.mjs` process over `sqlite-funnel-reader.mjs` — instead of collapsing to `redacted`. Prose rides
 * `hint` only and never reaches telemetry. Fast (< 5s), no network, zero internal mocks: every rejection is the real
 * sealed kernel's own verdict over a per-case host fact log, settled through the real seam kernel port.
 *
 * Credential-shaped values are assembled at runtime from synthetic parts so repository secret scanners never see them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeProveResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  MACHINE_CODE_SHAPE,
  machineCode,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

type Rec = Record<string, unknown>
/** A rejected single-hop settlement keeps the kernel prose on its agent-facing `hint`. */
type ProveOut = RuntimeProveResult & { readonly hint?: string }

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEATH_MAP = join(REPO_ROOT, 'scripts/recall-death-map.mjs')
const origin = 'http://127.0.0.1:1'
const SYNTHETIC_TOKEN = `${'gh'}p_${'a1B2c3D4e5'.repeat(3)}F6g7H8`
const PROSE =
  `probe exchange sh-prb at ${origin}/api/v1/admin/settings?access_token=${SYNTHETIC_TOKEN} ` +
  'did not substantiate the claimed delta'
const PATH = `/api/v1/admin/settings?access_token=${SYNTHETIC_TOKEN}`
const singleHop = {
  oracle: 'auth_state_machine',
  hypothesis: 'forged token reads admin settings',
  evidenceRefs: ['sh-prb', 'sh-ctl'],
}

/** Anonymous 401 control + a forged-token probe the target denies (the clean twin). */
function deniedForgedToken(factLog: HostFactLog): void {
  factLog.recordExchange({
    exchangeId: 'sh-ctl',
    method: 'GET',
    origin,
    pathAndQuery: PATH,
    status: 401,
    rawResponseBody: '{"error":"unauthorized"}',
    timestampMs: 1000,
    cleanSession: true,
    actor: 'anonymous',
  })
  factLog.recordExchange({
    exchangeId: 'sh-prb',
    method: 'GET',
    origin,
    pathAndQuery: PATH,
    status: 401,
    requestHeaders: { authorization: 'Bearer forged.unsigned.token' },
    rawResponseBody: '{"error":"unauthorized"}',
    timestampMs: 1100,
    cleanSession: true,
    actor: 'anonymous',
  })
}

/** Anonymous 401 control, then a derived capability credential (`cap:` actor) reading the same record. */
function derivedCapabilityRead(factLog: HostFactLog): void {
  factLog.recordExchange({
    exchangeId: 'sh-ctl',
    method: 'GET',
    origin,
    pathAndQuery: PATH,
    status: 401,
    rawResponseBody: '{}',
    timestampMs: 1000,
    cleanSession: true,
    actor: 'anonymous',
  })
  factLog.recordExchange({
    exchangeId: 'sh-prb',
    method: 'GET',
    origin,
    pathAndQuery: PATH,
    status: 200,
    requestHeaders: { authorization: 'Bearer share-link-capability' },
    rawResponseBody: '{"id":1,"tenant":"t-a","secret":"s1"}',
    timestampMs: 1100,
    actor: 'cap:share',
  })
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** The real seam kernel port over a real per-case fact log (`record` seeds the host-recorded exchanges). */
function seamHarness(record: (factLog: HostFactLog) => void) {
  const factLog = createHostFactLog()
  record(factLog)
  const verdicts: Rec[] = []
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail as Rec)
        },
        storage: {
          event: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: { persistSwarmLead: () => {}, factLog },
      },
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [origin],
    [],
  )
  return { kernel, verdicts, counters }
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

describe('rejected single-hop prove: structured reasonCode survives seam -> sqlite -> funnel reader', () => {
  const cases = [
    {
      label: 'rejectedBy wins over failureCode',
      // The kernel names both `rejectedBy` and `failureCode: oracle_disagreement`; the structured rejection wins.
      record: derivedCapabilityRead,
      input: { ...singleHop, oracle: 'auth_bypass' },
      expected: 'derived_credential_requires_composite',
    },
    {
      label: 'failureCode when the kernel names no rejectedBy (prose reason)',
      record: deniedForgedToken,
      input: { ...singleHop, oracle: 'sqli' },
      expected: 'oracle_disagreement',
    },
    {
      label: 'code-shaped kernel reason when the kernel names no rejectedBy / failureCode',
      record: deniedForgedToken,
      input: { ...singleHop, oracle: 'economic_conservation' },
      expected: 'missing_baseline_readback_record',
    },
  ] as const
  for (const { label, record, input, expected } of cases) {
    it(label, async () => {
      const h = seamHarness(record)
      const out: ProveOut = await h.kernel.prove(input)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, expected, JSON.stringify(out))
      assert.equal(h.counters.get(`kernel.rejected.${expected}`), 1)
      assert.equal(h.verdicts.length, 1)
      const v = h.verdicts[0]!
      assert.equal(v['rejectedBy'], expected)
      assert.equal(v['reason'], expected)
      // The kernel's own reason rides the agent-facing hint; its prose never reaches a code slot or telemetry.
      assert.ok(out.hint, 'kernel reason kept on the hint')
      if (!MACHINE_CODE_SHAPE.test(out.hint)) {
        assert.ok(!JSON.stringify(h.verdicts).includes(out.hint), 'kernel prose reached telemetry')
      }
      assert.ok(!JSON.stringify(h.verdicts).includes(SYNTHETIC_TOKEN))
      assert.deepEqual(deathMapVerifyHistogram(h.verdicts), [[input.oracle, expected, 1]])
    })
  }

  it('the real kernel clean-twin rejection reports its machine code verbatim (never `redacted`)', async () => {
    const h = seamHarness(deniedForgedToken)
    const out: ProveOut = await h.kernel.prove(singleHop)
    assert.equal(out.confirmed, false)
    const code = out.reasonCode
    assert.match(code, MACHINE_CODE_SHAPE)
    assert.ok(!JSON.stringify(h.verdicts).includes(SYNTHETIC_TOKEN))
    assert.deepEqual(deathMapVerifyHistogram(h.verdicts), [['auth_state_machine', code, 1]])
  })

  it('the settlement code precedence: `:`-bearing code kept whole; prose-only falls back to the host literal', () => {
    // The exact candidate order `settleSingleHopProve` passes (rejectedBy, modernSaas rejectedBy, reason, failureCode).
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
