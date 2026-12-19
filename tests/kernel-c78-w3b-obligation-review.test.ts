// @kernel @fixes C78-W3B-OBLIGATION-IR-ORACLES
/**
 * Independent R3-05 kernel review pins for C78-W3B-OBLIGATION-IR-ORACLES across all four migrated oracles:
 *   1. `auth-state-machine.ts` (`resendsHeaders` verbatim `[name, value]` held-header pairing veto)
 *   2. `compute-expr.ts` (`custodyOf` + `hostBefore` via `need({ kind: 'before' })`)
 *   3. `field-scope-rls.ts` (`placedBefore` + `ledgerSeqNames` via `need({ kind: 'before' })` + typed UNSAT cause)
 *   4. `file-boundary.ts` (`roundView` + `hostTimeline` + `hostBefore` via `need({ kind: 'before' })`)
 *
 * Pinned corpus case: `tests/parity/corpus/r305-c78-w3b-review-obligation-boundary-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REVIEW_CASE_ID = 'r305-c78-w3b-review-obligation-boundary-fp'
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))

const ATT_AUTH = 'Bearer att-w3b-session-91a4d7c2e5b8'
const HELD_CSRF = 'csrf-w3b-held-4f82c1a9e7d3'

function asmExchange(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
  headers: Record<string, string> = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: 'mallory',
    status,
    requestHeaders: { authorization: ATT_AUTH, ...headers },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    responseBody: JSON.stringify(res),
    responseJson: res,
  }
}

function runAsm(controlHeaders: Record<string, string>, transitionHeaders: Record<string, string>) {
  const exchanges: RawFactExchangeInput[] = [
    asmExchange('issuer', 1, 'GET', '/session/csrf', 200, undefined, { csrfToken: HELD_CSRF }),
    asmExchange('base', 2, 'GET', '/admin/vault', 403, undefined, { error: 'forbidden' }),
    asmExchange(
      'ctl',
      3,
      'POST',
      '/account/upgrade',
      403,
      { plan: 'starter' },
      { error: 'denied' },
      controlHeaders,
    ),
    asmExchange(
      'step',
      4,
      'POST',
      '/account/upgrade',
      200,
      { plan: 'starter', grantAdmin: true },
      { updated: true },
      transitionHeaders,
    ),
    asmExchange('read', 5, 'GET', '/admin/vault', 200, undefined, { vault: 'secret' }),
  ]
  const claim: AuthStateMachineClaim = {
    attackerPrincipal: 'mallory',
    baselineExchangeId: 'base',
    transitionExchangeId: 'step',
    controlExchangeId: 'ctl',
    readbackExchangeId: 'read',
    flawedParameter: 'grantAdmin',
  }
  return evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
    claim,
  })
}

function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Record<string, unknown>
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) {
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(
    Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, hostObjects(x)]),
  )
}

describe('C78-W3B independent R3-05 review pins (@kernel)', () => {
  it('review corpus pin covers all 4 migrated oracles and obligation-core with expected.confirmed=false', () => {
    const doc = readJson(`tests/parity/corpus/${REVIEW_CASE_ID}.json`) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
    }
    assert.equal(doc.id, REVIEW_CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/oracles/auth-state-machine.ts',
      'src/server/kernel/oracles/compute-expr.ts',
      'src/server/kernel/oracles/field-scope-rls.ts',
      'src/server/kernel/oracles/file-boundary.ts',
      'src/server/kernel/primitives/obligation-core.ts',
    ]) {
      assert.ok(doc.covers.files.includes(f), `missing covers.files entry ${f}`)
    }
  })

  it('auth-state-machine resendsHeaders rejects omitted, altered, and name-spliced held volatile headers; verbatim twin confirms', () => {
    const clean = runAsm({ 'x-csrf-token': HELD_CSRF }, { 'x-csrf-token': HELD_CSRF })
    assert.equal(clean.confirmed, true, `${clean.rejectedBy}: ${clean.reason}`)

    const omitted = runAsm({}, { 'x-csrf-token': HELD_CSRF })
    assert.equal(omitted.confirmed, false)
    assert.equal(omitted.rejectedBy, 'control_not_paired')

    const altered = runAsm(
      { 'x-csrf-token': 'csrf-w3b-other-000000000000' },
      { 'x-csrf-token': HELD_CSRF },
    )
    assert.equal(altered.confirmed, false)
    assert.equal(altered.rejectedBy, 'control_not_paired')

    const spliced = runAsm({ 'x-xsrf-token': HELD_CSRF }, { 'x-csrf-token': HELD_CSRF })
    assert.equal(spliced.confirmed, false)
    assert.equal(spliced.rejectedBy, 'control_not_paired')
  })

  it('compute-expr hostBefore fails closed on concurrent control, prototype-named ids, and concurrent stored pending reads', () => {
    const ceCorpus = readJson('tests/parity/corpus/r305-c60-compute-expr-straddle-fp.json') as {
      kernelPins: { id: string; input: ComputeExprInput | ComputeExprStoredInput }[]
    }
    const sameTwin = structuredClone(
      ceCorpus.kernelPins.find(p => p.id === 'c60-ce-same-exchange-clean-twin')!.input,
    ) as ComputeExprInput
    assert.equal(evaluateComputeExprOracle(structuredClone(sameTwin)).confirmed, true)

    // Prototype-keyed exchangeIds resolve cleanly through ownEntry + Map, and still reject concurrent control.
    const protoOk = structuredClone(sameTwin)
    ;(protoOk.benignControl.exchange as { exchangeId: string }).exchangeId = 'toString'
    ;(protoOk.challengeA.exchange as { exchangeId: string }).exchangeId = 'constructor'
    ;(protoOk.challengeB.exchange as { exchangeId: string }).exchangeId = '__proto__'
    assert.equal(evaluateComputeExprOracle(protoOk).confirmed, true)

    const protoConcurrent = structuredClone(protoOk)
    ;(protoConcurrent.benignControl.exchange as { seq: number }).seq =
      protoConcurrent.challengeA.exchange.seq
    const protoRes = evaluateComputeExprOracle(protoConcurrent)
    assert.equal(protoRes.confirmed, false)
    assert.equal(protoRes.reasonCode, 'control_not_prior')

    // Stored mode: pending read concurrent with its store rejects order_violation via hostBefore.
    const storedTwin = structuredClone(
      ceCorpus.kernelPins.find(p => p.id === 'c60-ce-stored-clean-twin')!.input,
    ) as ComputeExprStoredInput
    assert.equal(evaluateComputeExprOracle(structuredClone(storedTwin)).confirmed, true)
    const pendingTie = structuredClone(storedTwin)
    const evalCopy = structuredClone(pendingTie.challengeB!.evalExchange) as {
      exchangeId: string
      seq: number
    }
    evalCopy.exchangeId = 'pending-tie-b'
    evalCopy.seq = pendingTie.challengeB!.storeExchange.seq
    ;(pendingTie.challengeB as { pendingReads?: unknown[] }).pendingReads = [evalCopy]
    const pendingRes = evaluateComputeExprOracle(pendingTie)
    assert.equal(pendingRes.confirmed, false)
    assert.equal(pendingRes.reasonCode, 'order_violation')
  })

  it('field-scope-rls hostOrder accepts only not_before/concurrent for ledgerSeqNames and rejects straddling mint/share', () => {
    const fsCorpus = readJson('tests/parity/corpus/r305-c60-field-scope-rls-straddle-fp.json') as {
      fieldScopePins: {
        id: string
        input: {
          exchanges: RawFactExchangeInput[]
          mintedCanaries: MintedCanaryInput[]
          claim: FieldScopeRlsClaim
        }
      }[]
    }
    const base = structuredClone(
      fsCorpus.fieldScopePins.find(
        p => p.id === 'c60-field-scope-rls-share-stamped-before-window-tp',
      )!.input,
    )
    const runFs = (inp: typeof base) =>
      evaluateFieldScopeRls({
        graph: buildEvidenceFactGraph({
          exchanges: inp.exchanges,
          mintedCanaries: inp.mintedCanaries,
        }),
        claim: inp.claim,
      })
    assert.equal(runFs(structuredClone(base)).confirmed, true)

    // ledgerSeqNames: mintSeq strictly AFTER mintEx.seq -> Before(mintEx, ledger) is ok:true -> must REJECT.
    const mintAfter = structuredClone(base)
    ;(mintAfter.mintedCanaries[0] as { mintSeq: number }).mintSeq =
      (mintAfter.exchanges.find(e => e.exchangeId === 'mint')!.seq as number) + 1
    assert.equal(runFs(mintAfter).rejectedBy, 'canary_mint_unbound')

    // ledgerSeqNames: mintSeq strictly BEFORE mintEx.seq -> UNSAT not_before/after -> must REJECT.
    const mintBefore = structuredClone(base)
    ;(mintBefore.mintedCanaries[0] as { mintSeq: number }).mintSeq =
      (mintBefore.exchanges.find(e => e.exchangeId === 'mint')!.seq as number) - 1
    assert.equal(runFs(mintBefore).rejectedBy, 'canary_mint_unbound')

    // placedBefore: priv overlaps mint on host stamps despite monotonic seq -> must REJECT order_before_mint.
    const privStraddle = structuredClone(base)
    const mintEx = privStraddle.exchanges.find(e => e.exchangeId === 'mint')!
    const privEx = privStraddle.exchanges.find(
      e => e.exchangeId === privStraddle.claim.privilegedExchangeId,
    ) as { sentOrder?: number | null; doneOrder?: number | null }
    privEx.sentOrder = mintEx.doneOrder ?? null
    assert.equal(runFs(privStraddle).rejectedBy, 'order_before_mint')
  })

  it('file-boundary roundView and hostTimeline hostBefore reject straddling controls, concurrent snapshots, and concurrent foreign writes', () => {
    const fbCorpus = readJson('tests/parity/corpus/r305-c60-file-boundary-ev-straddle-fp.json') as {
      kernelPins: { id: string; input: Record<string, unknown> }[]
    }
    const pin = (id: string) =>
      structuredClone(fbCorpus.kernelPins.find(p => p.id === id)!.input) as Record<string, unknown>

    // Read mode: control overlaps variant on host stamps despite monotonic seq -> chronology_mismatch.
    const readTp = pin('c60fb-read-stamped-tp')
    assert.equal(
      evaluateFileBoundaryOracle(hostObjects(structuredClone(readTp)) as FileBoundaryInput)
        .confirmed,
      true,
    )
    const readStraddle = structuredClone(readTp)
    ;(readStraddle.benignControl as { doneOrder: number }).doneOrder = (
      readStraddle.variant as { sentOrder: number }
    ).sentOrder
    const readRes = evaluateFileBoundaryOracle(hostObjects(readStraddle) as FileBoundaryInput)
    assert.equal(readRes.confirmed, false)
    assert.equal(readRes.reasonCode, 'chronology_mismatch')

    // Write mode: foreign round exchange at exact mintedSeq fails !points(x, s.mintedSeq) -> foreign_activity_in_window.
    const writeTp = pin('c60fb-write-stamped-tp')
    assert.equal(
      evaluateFileBoundaryOracle(hostObjects(structuredClone(writeTp)) as FileBoundaryInput)
        .confirmed,
      true,
    )
    const foreignAtMint = structuredClone(writeTp)
    const mintSeq = (foreignAtMint.sentinel as { mintedSeq: number }).mintedSeq
    const foreignEx = structuredClone(foreignAtMint.benignControl) as Record<string, unknown>
    foreignEx.witness = 'w3b-foreign-at-mint'
    foreignEx.seq = mintSeq
    foreignEx.sentOrder = 0
    foreignEx.doneOrder = 1
    foreignEx.path = '/api/other-upload'
    ;(foreignAtMint.roundExchanges as unknown[]).push(foreignEx)
    const writeRes = evaluateFileBoundaryOracle(hostObjects(foreignAtMint) as FileBoundaryInput)
    assert.equal(writeRes.confirmed, false)
    assert.equal(writeRes.reasonCode, 'foreign_activity_in_window')

    // Archive-entry mode: concurrent prior bodied request beside upload -> chronology_mismatch (request_bodies_unordered).
    const archTp = pin('c60fb-archive-stamped-tp')
    assert.equal(
      evaluateFileBoundaryOracle(hostObjects(structuredClone(archTp)) as FileBoundaryInput)
        .confirmed,
      true,
    )
    const archUnordered = structuredClone(archTp)
    const up = archUnordered.upload as Record<string, unknown>
    const priorBodied = structuredClone(up)
    priorBodied.witness = 'w3b-prior-overlapping-upload'
    priorBodied.requestBody = '{"note":"benign-other"}'
    // Same host span as upload -> round.before(a, b) and round.before(b, a) both false -> unordered bodies.
    ;(archUnordered.priorExchanges as unknown[]).push(priorBodied)
    const archRes = evaluateFileBoundaryOracle(hostObjects(archUnordered) as FileBoundaryInput)
    assert.equal(archRes.confirmed, false)
    assert.equal(archRes.reasonCode, 'chronology_mismatch')
  })
})
