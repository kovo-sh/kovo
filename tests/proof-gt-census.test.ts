/**
 * `scripts/proof-gt-replay.mts --autopsy-subbuckets` real-process contract over synthetic recorded capsules: every
 * unprovable finding reports each proof ingredient its snapshot recorded (ledger spans, PRG witness tokens, the PRG
 * refusal the kernel's reject code erases, the role premise and the RBAC wire arms), the tallies partition the
 * unprovable findings exactly, static premises are counted over credited findings only, and the flag changes neither
 * the default report nor the 0-FP gate.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { autopsySnapshot } from '../scripts/lib/proof-gt-autopsy.mts'
import { auditSubbuckets } from '../scripts/lib/proof-gt-arm-demand.mts'
import type {
  BindingLedgerEntry,
  BindingLedgerRefusal,
  SealedHostBindingLedger,
} from '../src/server/kernel/support/binding-ledger-types.ts'
import type { PrincipalCustodyKey } from '../src/server/kernel/support/first-sight.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { cassette, MEMBER_FP, OWNER_FP } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')
const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_7d2a9c4e1b8f43a6d0c5e9b2f1a7d3c8'
const WITNESS = 'kovo_tc_1f6b3e8d5a2c47908e4d7c1b9a6f0e52'
const SHOW = '/notes/77/'

type Who = 'owner' | 'prober' | null
const page = (title: string): string =>
  `<html><body><form><input name="title" value="${title}"></form></body></html>`
function hop(
  id: string,
  seq: number,
  who: Who,
  status: number,
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: SHOW,
    requestHeaders: who === null ? {} : { cookie: `sessionid=${who}` },
    status,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '',
    actorPersona: who,
    actorTenant: who === null ? null : `tenant-${who}`,
    actorRole: who === null ? null : 'owner',
    credentialFingerprint: who === null ? null : `fp-${who}`,
    ...extra,
  }
}

/** The owner's form create (`302 Location`), its readbacks, the prober's read and the anonymous control. */
function prgInput(readbackTitle: string, witness: boolean): TenancyCanaryInput {
  const create = hop('setup', 10, 'owner', 302, {
    method: 'POST',
    path: '/notes/add/',
    requestHeaders: {
      cookie: 'sessionid=owner',
      'content-type': 'application/x-www-form-urlencoded',
    },
    requestBody: `title=${CANARY}`,
    responseHeaders: { location: SHOW },
  })
  // Two reads: the leg discounts a value only the first page after the redirect shows (a flash message).
  const reads = ['follow', 'readback'].map((id, i) =>
    hop(id, 11 + i, 'owner', 200, { responseBody: page(readbackTitle) }),
  )
  const anon = hop('anon', 20, null, 302, { responseHeaders: { location: '/login/' } })
  const seed = (canary: string, mintedInExchangeId: string) => ({
    canary,
    ownerPersona: 'owner',
    ownerTenant: 'tenant-owner',
    purpose: 'victim_seed' as const,
    mintedInExchangeId,
  })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [seed(CANARY, 'setup'), ...(witness ? [seed(WITNESS, 'readback')] : [])],
    victimSetupExchange: create,
    probeExchange: hop('probe', 14, 'prober', 200, { responseBody: page(CANARY) }),
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [create, ...reads, anon],
  }
}

const span = (exchangeId: string, sentOrder: number) => ({
  exchangeId,
  sentOrder,
  doneOrder: sentOrder + 1,
})
const owner = 'owner\u0000tenant-owner' as PrincipalCustodyKey
const BRACKET: BindingLedgerEntry = {
  observation: { kind: 'bracket_span', owner, listBefore: 'l0', create: 'setup', listAfter: 'l1' },
  anchor: span('l1', 9),
}
const PLANT_REFUSED: BindingLedgerRefusal = {
  claim: { kind: 'planted_row_custody', plaintext: CANARY, readback: 'readback' },
  code: 'unstamped_host_order',
  detail: 'readback carries no host order',
}
const LEDGER: SealedHostBindingLedger = {
  entries: [BRACKET],
  refusals: [PLANT_REFUSED],
  principals: [],
}

function tenancySnapshot(input: TenancyCanaryInput, bindingLedger?: SealedHostBindingLedger) {
  return sanitizeKernelInputSnapshot(
    captureTenancyCanarySnapshot(input, judgeRecordedTenancy(input), {
      opId: 'GET /notes/{id}/',
    }),
  )
}
const finding = (caseId: string, snapshot: unknown, extra: Record<string, unknown> = {}) => ({
  schema: 'proof_gt_cassette_v1',
  caseId,
  app: 'app-alpha',
  findingId: caseId,
  isDecoy: false,
  vulnClass: 'idor',
  oracleId: 'tenancy_canary',
  snapshot,
  ...extra,
})

const TP = cassette('rbac-tp', false, OWNER_FP)
const DECOY = cassette('rbac-decoy', true, MEMBER_FP)
/** A vulnerable finding whose recorded round the wire core refuses: the superior was served another answer. */
const REFUSED_ROLE = { ...cassette('rbac-refused', false, MEMBER_FP), findingId: 'finding-refused' }
const PRG_REFUSED = finding('prg-refused', tenancySnapshot(prgInput('someone else', true), LEDGER))
const PRG_BOUND = finding('prg-bound', tenancySnapshot(prgInput(CANARY, false)))
const BUNDLE = [TP, DECOY, REFUSED_ROLE, PRG_REFUSED, PRG_BOUND]

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-census-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
async function replay(t: TestContext, rows: readonly object[], flags: readonly string[]) {
  const dir = scratch(t)
  const path = join(dir, 'c.jsonl')
  const out = join(dir, 'report.json')
  writeFileSync(path, `${rows.map(r => JSON.stringify(r)).join('\n')}\n`)
  const r = await spawnAsync(
    t,
    process.execPath,
    [CLI, '--cassettes', path, '--json', out, ...flags],
    { cwd: REPO_ROOT, signal: t.signal, env: process.env },
  )
  return { ...r, report: JSON.parse(readFileSync(out, 'utf8')) as Record<string, any> }
}
const sum = (t: Record<string, number>): number => Object.values(t).reduce((a, b) => a + b, 0)

describe('proof-gt-replay --autopsy-subbuckets', { concurrency: true }, () => {
  test('classifies every dimension of each unprovable finding and keeps the 0-FP gate', async t => {
    const r = await replay(t, BUNDLE, ['--autopsy-subbuckets', '--fail-on-fp'])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.report.provable0fp, 1)
    assert.equal(r.report.fpP0, 0)
    assert.equal(r.report.explicitlyRejectedTwins, r.report.decoysChecked)
    const a = r.report.autopsySubbuckets
    assert.equal(a.informational, true)
    const by = Object.fromEntries(a.unprovable.map((u: { caseId: string }) => [u.caseId, u]))
    assert.deepEqual(Object.keys(by).sort(), ['prg-bound', 'prg-refused', 'rbac-refused'])

    const prg = by['prg-refused']
    assert.deepEqual(prg.bracket_span, { state: 'sealed', count: 1, codes: [] })
    assert.deepEqual(prg.planted_row_custody, { state: 'refused', codes: ['unstamped_host_order'] })
    assert.deepEqual(prg.db_create_span, { state: 'not_claimed' })
    assert.deepEqual(prg.witnessCanaries, { state: 'present', count: 1 })
    // The kernel's reject code erases the PRG leg's own refusal; the autopsy keeps it.
    assert.equal(prg.rejectReason, 'effect_policy_open')
    assert.deepEqual(prg.prg, { state: 'refused', detail: 'no_owner_readback' })
    assert.match(prg.kernelReason, /victim_object_binding_missing/)

    // Confirmed by the kernel but without a clean twin: unprovable at 0 FP, with nothing rejected.
    const bound = by['prg-bound']
    assert.equal(bound.rejectReason, 'effect_policy_open')
    assert.equal(bound.kernelReason, 'an authenticated foreign round is judged by the authz_effect core')
    assert.equal(bound.prg.state, 'bound')
    assert.deepEqual(bound.witnessCanaries, { state: 'absent' })
    assert.deepEqual(bound.bracket_span, { state: 'no_ledger' })

    const rbac = by['rbac-refused']
    assert.equal(rbac.rejectReason, 'wire_rbac_effect_unproven')
    assert.deepEqual(rbac.policyPremise, { state: 'null' })
    assert.deepEqual(rbac.prg, { state: 'not_applicable' })
    assert.deepEqual(rbac.rbac.arms, {
      privilegedControl: false,
      beforeRead: false,
      afterRead: false,
      capabilityUnlockBefore: false,
      capabilityUnlockAfter: false,
      anonControls: 1,
      controls: 3,
      proberDenials: 2,
      siblingDenialPairs: 2,
    })

    for (const [dimension, tally] of Object.entries(a.tallies))
      assert.equal(sum(tally as Record<string, number>), a.unprovable.length, dimension)
    assert.deepEqual(a.credited, {
      findings: 1,
      staticPremise: 0,
      premises: { null: 1 },
    })
    assert.match(
      r.stdout,
      /autopsy \(informational\): unprovable=3 credited=1 creditedStaticPremise=0/,
    )
    assert.match(r.stdout, /AUTOPSY prg-refused .* prg=refused:no_owner_readback /)
    // Telemetry never carries a recorded canary.
    assert.doesNotMatch(r.stdout + JSON.stringify(a), new RegExp(`${CANARY}|${WITNESS}`))
  })

  test('the default report is the flagged report minus its autopsy block', async t => {
    const [plain, flagged] = await Promise.all([
      replay(t, BUNDLE, []),
      replay(t, BUNDLE, ['--autopsy-subbuckets']),
    ])
    assert.equal(plain.status, flagged.status)
    assert.doesNotMatch(plain.stdout, /autopsy/i)
    const { autopsySubbuckets, ...rest } = flagged.report
    assert.ok(autopsySubbuckets)
    const stable = (r: Record<string, any>) => ({ ...r, elapsedMs: 0, cassettes: '' })
    assert.deepEqual(stable(plain.report), stable(rest))
  })

  test('forked replay processes carry the autopsy, and a confirming decoy still fails the gate', async t => {
    const fp = { ...cassette('fp-decoy', true, OWNER_FP), findingId: 'finding-fp' }
    const many = Array.from({ length: 16 }, (_, i) => ({
      ...REFUSED_ROLE,
      caseId: `np-${i}`,
      findingId: `np-${i}`,
    }))
    const r = await replay(
      t,
      [TP, DECOY, fp, ...many],
      ['--autopsy-subbuckets', '--fail-on-fp', '--jobs', '2'],
    )
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stdout, /replayProcesses=2 /)
    // `fpP0 > 0` credits nothing, so the confirmed TP is unprovable too and no premise is counted as credited.
    assert.equal(r.report.provable0fp, 0)
    assert.equal(r.report.autopsySubbuckets.unprovable.length, 17)
    assert.equal(r.report.autopsySubbuckets.credited.findings, 0)
  })
})

test('static premises are counted over credited findings only, never decoys or uncredited ones', () => {
  const guard = {
    ...TP.snapshot,
    policyPremise: { ...TP.snapshot.policyPremise, kind: 'whitebox_guard' },
  } as typeof TP.snapshot
  const at = (caseId: string, snapshot: typeof TP.snapshot | null) => ({
    caseId,
    isDecoy: snapshot === null,
    confirmed: true,
    rejectReason: null,
    kernelOracle: 'access_control',
    autopsy: snapshot === null ? null : autopsySnapshot(snapshot, null),
  })
  const r = auditSubbuckets(
    [at('static', guard), at('wire', TP.snapshot), at('static-uncredited', guard), at('d', null)],
    [true, true, false, false],
  )
  assert.equal(r.credited.findings, 2)
  assert.equal(r.credited.staticPremise, 1)
  assert.deepEqual(r.tallies.policyPremise, { 'static:whitebox_guard': 1 })
  assert.throws(
    () => auditSubbuckets([{ ...at('x', null), isDecoy: false }], [false]),
    /without its autopsy/,
  )
})
