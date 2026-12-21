/**
 * pmr-462ccf8b5108 (<5s, `$0`, Rung 1): per-persona vault identities reach `roundLabPersonasOf` through ONE channel,
 * the run fact log's prober identity port. The replay / Gate-6 retest binds that port on its fresh fact log
 * (`retestFactLogOf`) exactly as the live run does, and the grant persona projection (`provePersonasOfGrant`) carries
 * no second identity field: over an unbound log the same personas stay handle-only (fail closed). Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { roundLabPersonasOf } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveEvidenceBinding } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proberIdentityPortOf } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  provePersonasOfGrant,
  retestFactLogOf,
} from '../src/server/verify/replay/replay-prove-retest.ts'

const SECRET = 'opaque-session-7f3a91c2'

function loginPersona(handle: string, email: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    tenantRef: `tenant_${handle}`,
    originAllowlist: ['http://127.0.0.1:9'],
    authKind: 'login',
    secret: SECRET,
    canaryMarkers: [],
    loginConfig: { email },
  } as unknown as ResolvedPersona
}

const grant = {
  personas: new Map([
    ['alice', loginPersona('alice', 'alice@org-a.test')],
    ['bob', loginPersona('bob', 'bob@org-b.test')],
  ]),
}

function coreOf(evidence: ProveEvidenceBinding): ProveHostCore {
  const personaMap = new Map(provePersonasOfGrant(grant).map(p => [p.id, p]))
  return { personaMap, evidence } as unknown as ProveHostCore
}

describe('retest prober identity port: the one identity channel', () => {
  it('retestFactLogOf binds the grant vault identities so the retest resolves the live round’s parties', () => {
    const factLog = retestFactLogOf(grant)
    const port = proberIdentityPortOf(factLog)
    assert.equal(port.kind, 'bound')
    const personas = roundLabPersonasOf(
      coreOf({ kind: 'recorded', factLog, recordedIds: new Set() }),
    )
    assert.deepEqual(
      personas.map(p => [p.handle, [...p.identities].sort()]),
      [
        ['alice', ['alice', 'alice@org-a.test']],
        ['bob', ['bob', 'bob@org-b.test']],
      ],
    )
    assert.ok(!JSON.stringify(personas).includes(SECRET))
  })

  it('the grant persona projection carries no identity side channel: an unbound log stays handle-only', () => {
    for (const p of provePersonasOfGrant(grant)) assert.ok(!('dbIdentities' in p), p.id)
    const personas = roundLabPersonasOf(coreOf({ kind: 'unbound', reason: 'test' }))
    assert.deepEqual(
      personas.map(p => p.identities),
      [['alice'], ['bob']],
    )
  })
})
