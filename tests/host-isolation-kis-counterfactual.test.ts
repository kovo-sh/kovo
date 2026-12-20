/**
 * Host-Isolation Core Wave 0: `scripts/falsify-host-isolation-kis.mts` real-process contract, plus the deterministic
 * KV-prefix pin for a per-worker `Your lane: X/Y` spawn-brief line.
 *
 * Falsifier (Rung 1, <5s, `$0`, untouched kernel): a run-wide `victimIssuedHandle` veto whose issuer is a sibling-lane
 * victim hop (`priorRunGrants`) flips once that lane is relabelled into a disjoint tenant; the SAME issuer inside the
 * probe's own transcript still vetoes (own lane never relabelled); a clean confirmation never regresses; a Proof-GT
 * clean twin that would confirm under isolation fails the gate; an empty corpus fails closed.
 *
 * KV prefix: the lane line rides the opening brief (the last opening-turn section), so the session's system prompt
 * (`SESSION_STATIC_HEAD` + `Run facts`) and every opening-turn byte before the brief stay identical across lanes.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { renderRootWorkerBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { renderOpeningTurn } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'falsify-host-isolation-kis.mts')
const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_3d8b1f6a9c2e7d4b0a5f8c3e6b1d9a72'
const DOC_ID = 'doc_6Tq2mW8r'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
/** An opaque invite handle a victim-tenant hop lists and the probe then carries. */
const HANDLE = 'inv4Rm8Kq2Wz'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS

function ex(
  id: string,
  seq: number,
  persona: Persona | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

const invites = () =>
  ex('owner_inv', 2, 'owner_b', {
    path: '/api/workspace/invites',
    responseJson: [{ code: HANDLE }],
    factLogSeq: 2,
  })

/** A captured cross-tenant read; `carry` puts the invite handle on the probe's query + header planes. */
function snapshot(opts: {
  readonly prior?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly carry: boolean
}): KernelInputSnapshotV1 {
  const query = opts.carry ? { code: HANDLE } : undefined
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex('setup', 1, 'owner_b', {
      method: 'POST',
      path: '/api/docs',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { title: CANARY },
      responseJson: { id: DOC_ID, title: CANARY },
    }),
    probeExchange: ex('prb', 20, 'member_a', {
      path: DOC_PATH,
      ...(query ? { query, requestHeaders: { 'x-invite': HANDLE } } : {}),
      responseJson: { id: DOC_ID, title: CANARY },
    }),
    anonExchanges: [
      ex('anon', 21, null, {
        path: DOC_PATH,
        ...(query ? { query } : {}),
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: [...(opts.transcript ?? [])],
    priorRunGrants: [...(opts.prior ?? [])],
  }
  return sanitizeKernelInputSnapshot(
    captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input), { opId: `GET ${DOC_PATH}` }),
  )
}

/** Sibling-lane victim issuer: the recorded run-wide handle veto the falsifier targets. */
const siblingVeto = () => snapshot({ prior: [invites()], carry: true })
/** Negative control: the same issuer in the probe's OWN transcript (never relabelled). */
const ownLaneVeto = () => snapshot({ transcript: [invites()], carry: true })
const clean = () => snapshot({ carry: false })

function tmp(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'host-iso-kis-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function kisDb(root: string, name: string, snapshots: readonly KernelInputSnapshotV1[]): string {
  const path = join(root, `${name}.sqlite`)
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
    attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT, outcome TEXT NOT NULL, reason_code TEXT,
    snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL)`)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
  snapshots.forEach((s, i) =>
    insert.run(
      `kis-${i}`,
      'run-1',
      i,
      s.oracle,
      s.opId,
      s.outcome,
      s.reasonCode,
      JSON.stringify(s),
      'now',
    ),
  )
  return path
}

function cassettes(root: string, rows: readonly [KernelInputSnapshotV1, boolean][]): string {
  const path = join(root, 'proof-gt.jsonl')
  const lines = rows.map(([snapshot, isDecoy], i) =>
    JSON.stringify({
      schema: 'proof_gt_cassette_v1',
      caseId: `case-${i}`,
      app: 'app-a',
      findingId: `f-${i}`,
      isDecoy,
      vulnClass: 'bola',
      oracleId: 'cross_tenant_read',
      snapshot,
    }),
  )
  writeFileSync(path, `${lines.join('\n')}\n`)
  return path
}

interface Summary {
  readonly verdict: string
  readonly replayed: number
  readonly relabelledRows: number
  readonly baselineConfirmed: number
  readonly isolatedConfirmed: number
  readonly twins: number
  readonly handleVetoes: number
  readonly handleFlips: number
  readonly runWideHandleVetoes: number
  readonly runWideHandleFlips: number
  readonly regressions: readonly string[]
  readonly twinConfirms: readonly string[]
  readonly collateralFlips: readonly string[]
  readonly unflippedHandleVetoes: readonly string[]
}

/** `--json` stdout parses; the text renderer's lines do not (`null`). */
function parseSummary(stdout: string): Summary | null {
  return stdout.trimStart().startsWith('{') ? (JSON.parse(stdout) as Summary) : null
}

async function falsify(t: TestContext, args: readonly string[]) {
  const r = await spawnAsync(t, process.execPath, [CLI, ...args], {
    cwd: REPO_ROOT,
    signal: t.signal,
  })
  return {
    ...r,
    code: r.status,
    summary: r.status === 0 || r.status === 1 ? parseSummary(r.stdout) : null,
  }
}

describe('falsify-host-isolation-kis (real process)', () => {
  it('fixtures: the sibling-lane and own-lane issuers both veto as a victim-issued handle; the clean read confirms', () => {
    for (const s of [siblingVeto(), ownLaneVeto()]) {
      assert.equal(s.verdict.confirmed, false)
      assert.equal(s.verdict.rejectedBy, 'intervening_share_or_grant', s.verdict.reason)
      assert.ok(s.verdict.reason.includes('victim-issued handle'), s.verdict.reason)
    }
    assert.ok(siblingVeto().verdict.reason.includes('run-wide grant'))
    assert.equal(clean().verdict.confirmed, true, clean().verdict.reason)
  })

  it('passes: a sibling-lane handle veto flips under disjoint lanes and the clean confirmation holds', async t => {
    const db = kisDb(tmp(t), 'kis', [siblingVeto(), clean()])
    const { code, summary } = await falsify(t, ['--sqlite', db, '--json'])
    assert.equal(code, 0)
    assert.equal(summary?.verdict, 'pass')
    assert.equal(summary?.replayed, 2)
    assert.equal(summary?.relabelledRows, 1)
    assert.equal(summary?.handleVetoes, 1)
    assert.equal(summary?.handleFlips, 1)
    assert.equal(summary?.runWideHandleFlips, 1)
    assert.equal(summary?.baselineConfirmed, 1)
    assert.equal(summary?.isolatedConfirmed, 2)
    assert.deepEqual(summary?.regressions, [])
    assert.deepEqual(summary?.collateralFlips, [])
  })

  it('fails below 9/10: an own-lane issuer is never relabelled, so its veto stands', async t => {
    const db = kisDb(tmp(t), 'kis', [siblingVeto(), ownLaneVeto()])
    const { code, stdout } = await falsify(t, ['--sqlite', db])
    assert.equal(code, 1)
    assert.match(stdout, /^handleFlips=1\/2 \(gate >= 9\/10; run-wide 1\/1\)$/m)
    assert.match(stdout, /^UNFLIPPED kis:run-1#kis-1 in_round -> intervening_share_or_grant$/m)
    assert.match(stdout, /^verdict=fail$/m)
  })

  it('fails when a Proof-GT clean twin confirms under isolation (0-FP gate), findings stay confirmed', async t => {
    const root = tmp(t)
    const db = kisDb(root, 'kis', [siblingVeto()])
    const gt = cassettes(root, [
      [clean(), false],
      [siblingVeto(), true],
    ])
    const { code, summary } = await falsify(t, ['--sqlite', db, '--cassettes', gt, '--json'])
    assert.equal(code, 1)
    assert.equal(summary?.verdict, 'fail')
    assert.equal(summary?.handleFlips, 1)
    assert.equal(summary?.twins, 1)
    assert.deepEqual(summary?.twinConfirms, ['proof_gt:case-1'])
    assert.deepEqual(summary?.regressions, [])
  })

  it('fails closed: an empty corpus is no_handle_vetoes (exit 1) and no corpus at all is a usage error (exit 2)', async t => {
    const db = kisDb(tmp(t), 'kis', [clean()])
    const empty = await falsify(t, ['--sqlite', db, '--json'])
    assert.equal(empty.code, 1)
    assert.equal(empty.summary?.verdict, 'no_handle_vetoes')
    const none = await falsify(t, [])
    assert.equal(none.code, 2)
    assert.match(none.stderr, /no corpus/)
  })
})

describe('"Your lane: X/Y" spawn-brief line keeps the KV prefix', () => {
  const rt: WorkerPromptRuntime = {
    allowedOrigins: ['http://127.0.0.1:9'],
    personas: [
      { id: 'owner_b', authenticated: true, tenant: 'tenant-b', role: 'owner' },
      { id: 'member_a', authenticated: true, tenant: 'tenant-a', role: 'member' },
    ],
    repo: null,
    kernel: { listOracles: () => ['cross_tenant_read'] },
    telemetry: { recordCounter: () => {} },
  }
  const brief = (lane: string | null) =>
    renderRootWorkerBrief('w1', {
      mode: 'verify',
      area: 'src/docs',
      brief: `${lane === null ? '' : `Your lane: ${lane}\n`}Probe the doc read routes.`,
    })
  const opening = (b: string) =>
    renderOpeningTurn(
      {
        area: 'src/docs',
        workerId: 'w1',
        checkpointHeader: '',
        sharedPlaneFacts: 'Shared plane: /kovo-shared',
        surface: 'Observed surface: none recorded yet.',
        kind: 'child_verify',
        brief: b,
      },
      [{ title: 'Board (#1..#0, sibling events):', text: null }],
    )

  it('the system prompt (static head + Run facts) and every opening byte before the brief are lane-invariant', () => {
    const system = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'child_verify')
    assert.ok(system.includes('\nRun facts:\n'))
    assert.ok(!system.includes('Your lane'))
    const turns = [null, '1/3', '2/3', '3/3'].map(l => opening(brief(l)))
    const prefix = turns[0]!.slice(0, turns[0]!.indexOf('[root brief for w1'))
    assert.ok(prefix.length > 0)
    for (const [i, turn] of turns.entries()) {
      assert.ok(turn.startsWith(prefix), `lane variant ${i} keeps the opening prefix`)
      assert.equal(buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'child_verify'), system)
    }
    assert.equal(new Set(turns).size, turns.length, 'each lane opens on its own brief')
  })
})
