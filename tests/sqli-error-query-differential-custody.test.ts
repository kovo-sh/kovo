/**
 * `sqli_error` / `nosqli` clean-twin precision: the `query_differential` family confirms only from its host custody
 * kernel (host-minted `hostBooleanPair` rounds), never from single-hop error-signature matching.
 *
 * Live failure class (Wave #5 clean-twin certification): a clean endpoint confirmed CWE-89 (`sqli_error`, Mode D,
 * one round over two `POST 200 application/json` exchanges) because a benign driver/package token in a JSON error
 * response satisfied the single-hop injection fingerprint rule. Pinned seam: `verifyNonAuthzFinding` rejects a
 * confirmed family proof whose `adjudicatorPath` is not the custody kernel, and persists nothing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  verifyNonAuthzFinding,
  type NonAuthzOracleId,
  type NonAuthzScriptProofResult,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'

const SCRIPT = 'export default async function (ctx) { return true }'

describe('verify_finding: a confirmed family proof needs the custody kernel adjudicatorPath', () => {
  const sinkSpy = () => {
    const persisted: unknown[] = []
    const sink = {
      confirm(outcome: unknown) {
        persisted.push(outcome)
        return { findingId: 'f-qd-gate', created: true }
      },
    } as unknown as FindingSink
    return { sink, persisted }
  }
  const nonAuthz = (oracle: NonAuthzOracleId, res: NonAuthzScriptProofResult) => {
    const { sink, persisted } = sinkSpy()
    const out = verifyNonAuthzFinding({
      oracle,
      factLog: new HostFactLog({ runId: 'run-qd-gate' }),
      exchangeIds: [],
      script: SCRIPT,
      sink,
      runScriptProof: async () => res,
    })
    return { out, persisted }
  }
  const confirmedStub = (
    vulnClass: string,
    adjudicatorPath?: string,
  ): NonAuthzScriptProofResult => ({
    confirmed: true,
    reason: 'host settled',
    vulnClass,
    findingId: 'f-stub',
    ...(adjudicatorPath ? { adjudicatorPath } : {}),
  })

  test('single-hop / unattributed confirmations of sqli_error, nosqli, sqli_boolean are rejected', async () => {
    for (const oracle of ['sqli_error', 'nosqli', 'sqli_boolean'] as const) {
      for (const path of ['single_hop_kernel', 'none', undefined]) {
        const { out, persisted } = nonAuthz(oracle, confirmedStub(oracle, path))
        const res = await out
        assert.equal(res.verified, false, `${oracle}/${path}`)
        assert.equal(!res.verified && res.failureCode, 'query_differential_custody_missing')
        assert.equal(!res.verified && res.rejectedBy, 'kernel:query_differential')
        assert.equal(persisted.length, 0, `${oracle}/${path}: nothing persisted`)
      }
    }
  })

  test('custody-kernel confirmations and other families are unchanged', async () => {
    const custody = await nonAuthz('sqli_error', confirmedStub('sqli_error', 'v8_family_kernel'))
      .out
    assert.equal(custody.verified, true)
    assert.equal(custody.verified && custody.vulnClass, 'sqli_error')
    const ssrf = await nonAuthz('ssrf', confirmedStub('ssrf')).out
    assert.equal(ssrf.verified, true, 'non-family oracles keep their seam')
  })
})
