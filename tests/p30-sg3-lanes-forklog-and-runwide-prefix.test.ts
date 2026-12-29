/**
 * P30 smoking gun PR 2 (`<3s`, `$0`), over the real prove host: an explore round whose fork checkout fails logs the redacted
 * root cause once.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'

const ORIGIN = 'http://127.0.0.1:4100'

const PERSONAS = attestedPersonas([
  testProvePersona('alice', 'tenant-a'),
  testProvePersona('bob', 'tenant-b'),
])

/** Run two concurrent explore hops over a lab whose every checkout goes through `fork`; the warnings + counters. */
async function exploreOver(
  t: TestContext,
  fork: Extract<ProveForkUniversePort, { kind: 'bound' }>['port']['fork'],
) {
  const warn = t.mock.method(console, 'warn', () => {})
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse: { kind: 'bound', port: { forkability: forkableAtS0, fork } },
    runId: 'p30-sg3-fork',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => void counters.push(name),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const out = await host.runExploreScript({
    script: `await Promise.all([kovo.user('alice').fetch('/a'), kovo.user('alice').fetch('/b')])`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const warnings = warn.mock.calls
    .map(c => String(c.arguments[0]))
    .filter(line => line.includes('explore fork unavailable'))
  return { warnings, counters }
}

describe('explore_unavailable: redacted root cause', () => {
  it('a thrown checkout logs every aggregated cause once, with its secrets masked', async t => {
    const { warnings, counters } = await exploreOver(t, async () => {
      throw new AggregateError(
        [
          new Error('port 41001 already allocated'),
          new Error(
            'connect postgres://app:dsn-pw-1@db:5432/x refused; POSTGRES_PASSWORD=env-pw-2',
          ),
          new Error(`answered "CREATE USER 'app'@'%' IDENTIFIED BY 'sql-pw-3'"`),
        ],
        'S_0 freeze failed',
      )
    })
    assert.equal(warnings.length, 1, 'concurrent first hops share one warning')
    const line = warnings[0]!
    assert.match(line, /checkout failed: S_0 freeze failed \[port 41001 already allocated; /)
    assert.match(line, /@db:5432\/x refused/)
    assert.doesNotMatch(line, /dsn-pw-1|env-pw-2|sql-pw-3/)
    assert.ok(counters.includes('coding_prove.fork.explore_unavailable.checkout_failed'))
  })

  it('a typed refusal logs its reason token', async t => {
    const { warnings, counters } = await exploreOver(t, async () => ({
      kind: 'unavailable',
      reason: 'engine_unforkable',
    }))
    assert.deepEqual(warnings, ['[coding-prove] explore fork unavailable: engine_unforkable'])
    assert.ok(counters.includes('coding_prove.fork.explore_unavailable.engine_unforkable'))
  })
})
