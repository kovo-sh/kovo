/**
 * `ctx.prove.authTakeover` SDK typing for rotated-credential readback (`readbackCredential`).
 * (The loopback `VerifyRpcServer` kernel cases were deleted with `verify/rpc/**` in DEL-LEGACY Wave 2A-1.)
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  createVerifyProveApi,
  type AuthTakeoverInput,
  type ProofHost,
} from '../worker/kovo_verify/kovo_verify.ts'

describe('SDK typing for readbackCredential', () => {
  test('createVerifyProveApi.authTakeover accepts typed AuthTakeoverInput with readbackCredential', async () => {
    const sent: Array<{ op: string; args: Record<string, unknown> }> = []
    const host: ProofHost = {
      callRpc: async (op, args) => {
        sent.push({ op, args })
        return { ok: true, confirmed: true }
      },
      recordProofClaims: () => undefined,
    }
    const input: AuthTakeoverInput = {
      persona: 'mallory',
      baseline: { path: '/api/admin/report' },
      control: { method: 'POST', path: '/api/rotate', json: {} },
      transition: { method: 'POST', path: '/api/rotate', json: { elevateOrg: true } },
      flawedParameter: 'elevateOrg',
      readbackCredential: {
        jsonPath: '$.token',
        headerName: 'X-Auth-Token',
        headerPrefix: 'Token ',
      },
    }
    const out = await createVerifyProveApi(host).authTakeover(input)
    assert.equal(out.confirmed, true)
    assert.equal(sent[0]?.op, 'prove.authTakeover')
    assert.deepEqual(sent[0]?.args.readbackCredential, input.readbackCredential)
  })
})
