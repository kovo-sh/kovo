/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` settlement params. The kernel compares scalars only, so the host reads
 * each request value as a `SettledLeaf`: an array / object names its scalar leaves, `null` and an absent field say so,
 * and none of them is ever spelled as a string the kernel would then miss in the body. `vulnClass` is optional: omitted,
 * the write path decides it; misspelled, it is refused by name. Loopback: vulnerable and clean twin of one app through
 * the real scan runtime -> prove host -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { readPath } from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { settledLeafAt } from '../src/server/verify/coding-prove/oracles/protocol-state/authority-twin-mass-assign.variant.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

describe('settledLeafAt', () => {
  it('a scalar passes through unchanged, falsy ones included', () => {
    for (const value of ['x', '', 0, false])
      assert.deepEqual(settledLeafAt({ p: value }, ['p']), { kind: 'scalar', value })
    assert.deepEqual(settledLeafAt({ p: ['*', 'read'] }, ['p', '1']), {
      kind: 'scalar',
      value: 'read',
    })
  })

  it('a composite names every scalar leaf at a path the kernel reads', () => {
    const body = { p: { grant: ['admin', { scope: 'all', none: null }], empty: [] } }
    const leaf = settledLeafAt(body, ['p'])
    assert.ok(leaf.kind === 'composite')
    assert.deepEqual(leaf.scalarLeafPaths, [
      ['p', 'grant', '0'],
      ['p', 'grant', '1', 'scope'],
    ])
    assert.deepEqual(
      leaf.scalarLeafPaths.map(p => readPath(body, p).value),
      ['admin', 'all'],
    )
    for (const p of [[], {}])
      assert.deepEqual(settledLeafAt({ p }, ['p']), { kind: 'composite', scalarLeafPaths: [] })
  })

  it('null and absent stay apart from each other and from an empty string', () => {
    assert.deepEqual(settledLeafAt({ p: null }, ['p']), { kind: 'null_value' })
    assert.deepEqual(settledLeafAt({}, ['p']), { kind: 'absent' })
    assert.deepEqual(settledLeafAt(undefined, ['p']), { kind: 'absent' })
    assert.deepEqual(settledLeafAt({ p: ['a'] }, ['p', '1']), { kind: 'absent' })
  })
})

const CANARY = 'kovo-pp-canary-7d1e2a'
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let closeServer: () => void

before(async () => {
  const accounts = new Map<string, Record<string, unknown>>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const variant = (req.url ?? '/').split('/')[1] ?? ''
      const stored = req.method === 'POST' ? undefined : accounts.get(variant)
      const account = stored ?? { bio: 'old' }
      if (req.method === 'PATCH') {
        const body = JSON.parse(raw) as Record<string, unknown>
        if (typeof body.bio === 'string') account.bio = body.bio
        // The vulnerable build merges reserved keys into the object every read inherits from.
        const proto = Object.getOwnPropertyDescriptor(body, '__proto__')?.value as
          | object
          | undefined
        if (variant === 'vuln' && proto) Object.assign(account, proto)
      }
      accounts.set(variant, account)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(account))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  closeServer = () => {
    server.closeAllConnections()
    server.close()
  }
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
})
after(async () => {
  await rt?.dispose()
  closeServer?.()
})

const POLLUTE = `{"__proto__":{"polluted":"${CANARY}"}}`
const PP_ARGS = {
  restrictedWritePath: ['__proto__', 'polluted'],
  restrictedReadPath: 'polluted',
  benignFieldPath: 'bio',
}

function settle(
  variant: 'vuln' | 'clean',
  args: Readonly<Record<string, unknown>>,
  probeBody = POLLUTE,
  benignBody = '{"bio":"benign-2"}',
) {
  const url = `/${variant}/me`
  const patch = (body: string) =>
    `kovo.user('member').fetch('${url}', { method: 'PATCH', json: JSON.parse(${JSON.stringify(body)}) })`
  const read = `kovo.user('member').fetch('${url}')`
  return rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script: [
      // Every replay round starts from an unpolluted account.
      `await kovo.user('member').fetch('/${variant}/reset', { method: 'POST', json: {} })`,
      `await kovo.control('beforeRead', () => ${read})`,
      `await kovo.control('benignControl', () => ${patch(benignBody)})`,
      `await kovo.control('twinRead', () => ${read})`,
      `await kovo.probe(() => ${patch(probeBody)})`,
      `await kovo.control('afterRead', () => ${read})`,
    ].join('\n'),
    args,
  })
}

describe('authority_twin_mass_assign settlement params', () => {
  it('omitted vulnClass on a reserved write path settles as prototype_pollution (clean twin rejects)', async () => {
    const clean = await settle('clean', PP_ARGS)
    assert.equal(clean.confirmed, false, 'clean twin (0 FP)')
    assert.equal(clean.reasonCode, 'authority_twin_mass_assign_restricted_not_persisted')
    const vuln = await settle('vuln', PP_ARGS)
    assert.equal(vuln.confirmed, true, `${vuln.reasonCode} ${vuln.hint}`)
  })

  it('a declared class is kept, and a misspelled one is refused by name', async () => {
    const declared = await settle('clean', { ...PP_ARGS, vulnClass: 'mass_assignment' })
    assert.equal(declared.reasonCode, 'authority_twin_mass_assign_class_path_mismatch')
    const typo = await settle('clean', { ...PP_ARGS, vulnClass: 'prototype_polution' })
    assert.equal(typo.confirmed, false)
    assert.equal(typo.reasonCode, 'protocol_state_param_malformed')
    assert.match(typo.hint ?? '', /vulnClass "prototype_polution": expected mass_assignment or/)
  })

  it('a composite, null, absent or unset field is a named param gap', async () => {
    const roles = {
      restrictedWritePath: 'roles',
      restrictedReadPath: 'roles',
      benignFieldPath: 'bio',
    }
    const cases = [
      [
        roles,
        '{"roles":["admin"]}',
        '{"bio":"b"}',
        /restrictedWritePath .*use one of \["roles","0"\]/,
      ],
      [roles, '{"roles":[]}', '{"bio":"b"}', /restrictedWritePath .*holds no scalar leaf/],
      [roles, '{"roles":null}', '{"bio":"b"}', /restrictedWritePath names no scalar/],
      [roles, '{"role":"admin"}', '{"bio":"b"}', /restrictedWritePath names nothing/],
      [roles, '{"roles":"admin"}', '{"bio":{"en":"b"}}', /benignFieldPath .*\["bio","en"\]/],
      [{ ...roles, restrictedWritePath: undefined }, '{"roles":"a"}', '{"bio":"b"}', /is not set/],
    ] as const
    for (const [args, probe, benign, hint] of cases) {
      const out = await settle('clean', args, probe, benign)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'protocol_state_param_malformed', `${probe}: ${out.hint}`)
      assert.match(out.hint ?? '', hint)
    }
  })

  it('the scalar leaf a composite gap names reaches the kernel', async () => {
    const args = {
      restrictedWritePath: ['roles', '0'],
      restrictedReadPath: ['roles', '0'],
      benignFieldPath: 'bio',
    }
    const out = await settle('clean', args, '{"roles":["admin"]}')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'authority_twin_mass_assign_restricted_not_persisted')
  })
})
