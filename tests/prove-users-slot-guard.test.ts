/**
 * `kovo.users` fail-fast slot guard: the script's copy of the fixed role-slot map keeps every own member (an unfilled
 * slot included) and its key enumeration, a persona id reads its user, and an array-method or unknown read throws an actionable `TypeError`
 * instead of a silent `undefined`. Driven through the real prove host realm (no wire: these scripts send nothing).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

function host() {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `users-guard-${randomUUID()}`,
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'member_a', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'member_b', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => {
      throw new Error('users-guard test scripts never send')
    },
  })
}

const run = async (script: string): Promise<unknown> => {
  const out = await host().runExploreScript({ timeoutMs: 4_000, script })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return out.returnValue
}

/** `[name, isTypeError, message]` of what `expr` throws inside the realm. */
const thrown = (expr: string): Promise<unknown> =>
  run(
    `try { ${expr}; return 'no throw' } catch (e) { return [e.name, e instanceof TypeError, e.message] }`,
  )

describe('kovo.users fixed slot map guard', () => {
  it('destructuring, Object.keys and inherited members stay standard with unfilled slots', async () => {
    const out = await run(`
      const { owner, outsider, peer, admin, anon, all } = kovo.users
      return [owner.id, outsider.id, String(peer), String(admin), anon.id, all.length,
        Object.keys(kovo.users).join(','), String(kovo.users.admin ?? owner.id), typeof kovo.users.hasOwnProperty,
        'find' in kovo.users, { ...kovo.users }.owner.id, kovo.users.all.find(u => u.tenant === 't-b').id]`)
    assert.deepEqual(out, [
      'member_a',
      'member_b',
      'undefined',
      'undefined',
      'anonymous',
      3,
      'owner,outsider,peer,admin,anon,all,disposable,disposableUser',
      'member_a',
      'function',
      false,
      'member_a',
      'member_b',
    ])
  })

  it('an array method read throws a TypeError pointing at kovo.users.all', async () => {
    for (const method of ['find', 'map', 'filter', 'forEach']) {
      const [name, isTypeError, message] = (await thrown(
        `kovo.users['${method}'](u => u)`,
      )) as string[]
      assert.equal(name, 'ProveSandboxApiMisuseError')
      assert.equal(isTypeError, true)
      assert.match(message as string, /fixed slot map .*not an array/)
      assert.ok((message as string).includes(`kovo.users.all.${method}(...)`), message)
    }
  })

  it('a persona id read is the user kovo.user(id) returns; an unknown id throws naming the slots and ids', async () => {
    const same = await run(`return [kovo.users.member_b === kovo.user('member_b'),
      kovo.users.anonymous === kovo.users.anon, 'member_b' in kovo.users]`)
    assert.deepEqual(same, [true, true, true])
    const [, isTypeError, message] = (await thrown(
      `kovo.users['alice'].fetch("/x")`,
    )) as string[]
    assert.equal(isTypeError, true)
    assert.ok((message as string).includes('peer (unfilled)'), message)
    assert.ok((message as string).includes('kovo.personas ids: member_a, member_b, anonymous'))
  })

  it("kovo.user('anon') is the anon slot", async () => {
    const [, , message] = (await thrown(
      `throw new Error(String(kovo.user('anon') === kovo.users.anon))`,
    )) as string[]
    assert.equal(message, 'true')
  })
})
