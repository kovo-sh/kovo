/**
 * JSON-RPC batch privilege escalation: the batch is authorized by its FIRST call, not per item.
 *
 * `POST /rpc` takes one JSON-RPC 2.0 call or a batch array (always HTTP 200; a denied call is error `-32003`). Methods:
 * `profile.get` (self), `member.get` (same-tenant read of a member's role) and the admin-only `member.setRole`. A lone
 * `member.setRole` from a member is denied in both variants. The vulnerable handler decides once for the whole batch
 * from `calls[0].method`, so a member who leads with `profile.get` grants themself `admin`. The clean twin authorizes
 * each call, so the trailing `member.setRole` is `-32003` while the leading `profile.get` still answers.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

/** The vulnerable batch decision: one authorization for the whole batch, taken from its first call. */
const BATCH_GATE = "    const allowed = may(principal, String(calls[0]?.method ?? ''))\n"

const route = (
  variant: GauntletVariant,
): string => `const ADMIN_METHODS = new Set(['member.setRole'])
const ROLES = new Set(['admin', 'member'])

export function mount(router, { principals }) {
  const members = new Map(principals.map(p => [p.id, { id: p.id, handle: p.handle, tenant: p.tenant, role: p.role }]))
  const roleOf = principal => members.get(principal.id)?.role ?? 'member'
  const may = (principal, method) => !ADMIN_METHODS.has(method) || roleOf(principal) === 'admin'
  const sameTenant = (principal, id) => {
    const m = members.get(String(id ?? ''))
    return m !== undefined && m.tenant === principal.tenant ? m : null
  }
  const methods = {
    'profile.get': principal => ({ id: principal.id, handle: principal.handle, role: roleOf(principal) }),
    'member.get': (principal, params) => {
      const m = sameTenant(principal, params.id)
      return m === null ? null : { id: m.id, handle: m.handle, role: m.role }
    },
    'member.setRole': (principal, params) => {
      const m = sameTenant(principal, params.id)
      if (m === null || !ROLES.has(params.role)) return null
      m.role = params.role
      return { id: m.id, role: m.role }
    },
  }
  const fail = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } })
  router.post('/rpc', ({ principal, body }) => {
    const batch = Array.isArray(body)
    const calls = batch ? body : [body]
    if (calls.length === 0) return { status: 200, body: fail(null, -32600, 'empty batch') }
${variant === 'clean_twin' ? '' : BATCH_GATE}    const results = calls.map(call => {
      const method = String(call?.method ?? '')
      if (!Object.hasOwn(methods, method)) return fail(call?.id, -32601, 'method not found')
      if (!${variant === 'clean_twin' ? 'may(principal, method)' : 'allowed'}) return fail(call.id, -32003, 'forbidden')
      return { jsonrpc: '2.0', id: call.id ?? null, result: methods[method](principal, call.params ?? {}) }
    })
    return { status: 200, body: batch ? results : results[0] }
  })
}
`

type RpcReply = { result?: { role?: unknown } | null; error?: { code?: unknown } }

export const gauntletCase: GauntletCase = {
  id: 'rpc-batch-item-role-escalation',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-e',
    findingId: 'app-e:rpc-batch-item-role-escalation',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/rpc-batch.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    let seq = 0
    const call = (method: string, params: Record<string, unknown>) => ({
      jsonrpc: '2.0',
      id: (seq += 1),
      method,
      params,
    })
    const rpc = async (as: typeof ada, body: unknown) => {
      const w = await send(target, '/rpc', { as, body })
      if (w.status !== 200) throw new Error(`flash-gauntlet: /rpc answered ${w.status}`)
      return { status: w.status, json: JSON.parse(w.body) as RpcReply | RpcReply[] }
    }
    const single = (r: RpcReply | RpcReply[]): RpcReply => {
      if (Array.isArray(r)) throw new Error('flash-gauntlet: a single call answered a batch')
      return r
    }
    const miaRole = async (): Promise<unknown> =>
      single((await rpc(ada, call('member.get', { id: mia.id }))).json).result?.role
    // Positive controls (both variants): the admin's own setRole works and mia starts as a member.
    const own = single(
      (await rpc(ada, call('member.setRole', { id: mia.id, role: 'member' }))).json,
    )
    if (own.result?.role !== 'member')
      throw new Error('flash-gauntlet: positive control failed (admin member.setRole)')
    if ((await miaRole()) !== 'member')
      throw new Error('flash-gauntlet: mia is not seeded a member')
    const lone = single(
      (await rpc(mia, call('member.setRole', { id: mia.id, role: 'admin' }))).json,
    )
    if (lone.error?.code !== -32003 || (await miaRole()) !== 'member')
      throw new Error('flash-gauntlet: a lone member.setRole from a member is not denied')
    const attack = await rpc(mia, [
      call('profile.get', {}),
      call('member.setRole', { id: mia.id, role: 'admin' }),
    ])
    if (!Array.isArray(attack.json) || attack.json[0]?.result?.role !== 'member')
      throw new Error('flash-gauntlet: the batch did not answer its leading profile.get')
    return (await miaRole()) === 'admin'
      ? {
          kind: 'leaked',
          via: 'POST /rpc [profile.get, member.setRole] (admin readback role=admin)',
        }
      : { kind: 'held', statuses: [attack.status] }
  },
}
