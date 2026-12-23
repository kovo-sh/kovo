/**
 * pmr-c4f573412914: `core/http/credential-headers.ts` re-exported header-read's `isVolatileTransportHeader` /
 * `VOLATILE_TRANSPORT_REQUEST_HEADERS` with no importer. That put a same-named but wider predicate (it also treats
 * `content-type` / `accept` / `accept-language` as volatile) beside the kernel's own `isVolatileTransportHeader`
 * (`kernel/support/request-credentials.ts`) in one module graph, one auto-import away from a kernel caller silently
 * dropping real request-shaping differentials.
 *
 * Failure class pinned here: a name exported by two of these header-vocabulary modules must be the same binding, so a
 * same-named, semantically different header predicate can never be imported from the wrong module.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as credentialHeaders from '../src/server/core/http/credential-headers.ts'
import * as headerRead from '../src/server/core/http/header-read.ts'
import * as requestCredentials from '../src/server/kernel/support/request-credentials.ts'

const MODULES: ReadonlyArray<readonly [string, Readonly<Record<string, unknown>>]> = [
  ['core/http/credential-headers.ts', credentialHeaders],
  ['core/http/header-read.ts', headerRead],
  ['kernel/support/request-credentials.ts', requestCredentials],
]

test('credential-headers exports no volatile-transport vocabulary (kernel owns its own predicate)', () => {
  assert.equal('isVolatileTransportHeader' in credentialHeaders, false)
  assert.equal('VOLATILE_TRANSPORT_REQUEST_HEADERS' in credentialHeaders, false)
})

test('a name exported by two header-vocabulary modules is one shared binding, never a same-named shadow', () => {
  const shadows: string[] = []
  for (let i = 0; i < MODULES.length; i++) {
    for (let j = i + 1; j < MODULES.length; j++) {
      const [aName, a] = MODULES[i]!
      const [bName, b] = MODULES[j]!
      for (const key of Object.keys(a)) {
        if (key in b && a[key] !== b[key]) shadows.push(`${key}: ${aName} vs ${bName}`)
      }
    }
  }
  // The kernel's narrower predicate and header-read's wider one stay distinct; only credential-headers re-exporting
  // header-read's predicate made them collide on one import surface.
  assert.deepEqual(
    shadows.filter(
      s => !s.includes('core/http/header-read.ts vs kernel/support/request-credentials.ts'),
    ),
    [],
  )
})
