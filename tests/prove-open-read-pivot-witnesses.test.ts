/**
 * RBAC write-denial witness facts: the settlement facts carry deduplicated `METHOD <path template>` write-denial
 * routes beside the write count (rendered as the ` writeDenialWitnesses= writeDenialRoutes=` hint facts).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  writeDenialFactsNote,
  writeDenialFactsOf,
} from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'

const witnesses = [
  { method: 'DELETE', pathAndQuery: '/api/project/1/keys/2' },
  { method: 'delete', pathAndQuery: '/api/project/7/keys/9?x=1' },
  { method: 'POST', pathAndQuery: '/api/project/1/users' },
  { method: 'GET', pathAndQuery: '/api/project/1/keys' },
]

describe('writeDenialRoutes settlement fact', () => {
  it('deduplicates state-changing witnesses into METHOD <path template>', () => {
    assert.equal(
      writeDenialFactsNote(writeDenialFactsOf(witnesses)),
      ' writeDenialWitnesses=3 writeDenialRoutes=[DELETE /api/project/:id/keys/:id; POST /api/project/:id/users]',
    )
    assert.deepEqual(
      writeDenialFactsOf([{ method: 'GET', pathAndQuery: '/a' }]).writeDenialRoutes,
      [],
    )
  })
})
