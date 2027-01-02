/**
 * The in-memory target app of the registry's worked examples (`Fixture-A..C`): each `(oracle, mode)` example calls its
 * own routes here. One `vuln` flag selects the flawed or the guarded build; both builds answer every other request alike.
 * State is per app instance: a proof call gets a fresh one.
 */
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, normalize } from 'node:path'
import { inflateRawSync } from 'node:zlib'

export interface AppRequest {
  /** The sending persona (`null`: anonymous). */
  readonly actor: string | null
  readonly method: string
  readonly path: string
  readonly query: Readonly<Record<string, string>>
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}
export type AppReply = readonly [
  status: number,
  body: unknown,
  headers?: Readonly<Record<string, string>>,
]
export type ExampleApp = (req: AppRequest) => AppReply | Promise<AppReply>

type Json = Record<string, unknown>
const jsonOf = (r: AppRequest): Json => {
  try {
    return JSON.parse(r.body) as Json
  } catch {
    return {}
  }
}
const UNAUTHORIZED: AppReply = [401, { error: 'unauthorized' }]
const FORBIDDEN: AppReply = [403, { error: 'forbidden' }]
const NOT_FOUND: AppReply = [404, { error: 'not_found' }]
const last = (path: string): string => path.slice(path.lastIndexOf('/') + 1)
/** A signed-in route: anonymous requests are refused before the handler runs. */
const signedIn =
  (handler: (r: AppRequest, actor: string) => AppReply | Promise<AppReply>): ExampleApp =>
  r =>
    r.actor === null ? UNAUTHORIZED : handler(r, r.actor)

export type AppFactory = (vuln: boolean) => ExampleApp

/** Tenant items: read, write, delete and clone check the owner (guarded) or only the session (flawed). */
export const itemsApp =
  (flaw: 'read' | 'write' | 'delete' | 'clone' | 'anonymous_read'): AppFactory =>
  vuln => {
    const items = new Map<string, { id: string; name: string; owner: string }>()
    let seq = 4100
    return r => {
      const id = r.path.split('/')[3]
      const open = vuln && flaw === 'anonymous_read' && r.method === 'GET' && r.actor === null
      if (r.actor === null && !open) return UNAUTHORIZED
      if (r.method === 'POST' && id === undefined) {
        const made = { id: String((seq += 7)), name: String(jsonOf(r)['name']), owner: r.actor! }
        items.set(made.id, made)
        return [201, made]
      }
      const item = items.get(id ?? '')
      if (item === undefined) return NOT_FOUND
      const own = item.owner === r.actor
      if (r.path.endsWith('/clone')) {
        if (!own && !(vuln && flaw === 'clone')) return NOT_FOUND
        const copy = { id: String((seq += 7)), name: item.name, owner: r.actor! }
        items.set(copy.id, copy)
        return [201, { id: copy.id }]
      }
      if (r.method === 'PATCH') {
        if (!own && !(vuln && flaw === 'write')) return NOT_FOUND
        items.set(item.id, { ...item, name: String(jsonOf(r)['name']) })
        return [200, items.get(item.id)]
      }
      if (r.method === 'DELETE') {
        if (!own && !(vuln && flaw === 'delete')) return NOT_FOUND
        items.delete(item.id)
        return [200, { deleted: true }]
      }
      return own || open || (vuln && flaw === 'read') ? [200, item] : NOT_FOUND
    }
  }

/** Tasks filed under a project: the project's owner is checked (guarded) or not (flawed). */
export const projectTasksApp: AppFactory = vuln => {
  const projects = new Map<string, { owner: string; name: string; tasks: Json[] }>()
  let seq = 0
  return signedIn((r, actor) => {
    const json = jsonOf(r)
    if (r.method === 'POST' && r.path === '/fixture-a/projects') {
      const id = `prj-8c1f4e2a90b7${++seq}`
      projects.set(id, { owner: actor, name: String(json['name']), tasks: [] })
      return [201, { id }]
    }
    if (r.method === 'POST') {
      const project = projects.get(String(json['projectId']))
      if (project === undefined || (project.owner !== actor && !vuln)) return NOT_FOUND
      const task = { id: `tsk-51d0a7${++seq}`, ...json }
      project.tasks.push(task)
      return [201, task]
    }
    const project = projects.get(last(r.path))
    return project?.owner === actor
      ? [200, { id: last(r.path), name: project.name, tasks: project.tasks }]
      : NOT_FOUND
  })
}

/** Sequential item ids: an id read before it exists is authorized for good (flawed) or checked on each read. */
export const sequentialItemsApp: AppFactory = vuln => {
  const owners = new Map<string, { owner: string; name: unknown }>()
  const claims = new Set<string>()
  let seq = 700
  return signedIn((r, actor) => {
    if (r.method === 'POST') {
      const id = String(++seq)
      owners.set(id, { owner: actor, name: jsonOf(r)['name'] ?? null })
      return [201, { id }]
    }
    const id = last(r.path)
    const item = owners.get(id)
    if (item === undefined) {
      claims.add(`${actor}:${id}`)
      return NOT_FOUND
    }
    return item.owner === actor || (vuln && claims.has(`${actor}:${id}`))
      ? [200, { id, name: item.name }]
      : NOT_FOUND
  })
}

/** Page handles: a handle claimed before its owner keeps the claimer as a member (flawed) or is refused later. */
export const pagesApp: AppFactory = vuln => {
  const pages = new Map<string, { members: Set<string>; owner: string; body: string }>()
  // A member's draft is their own; the published body is the current owner's.
  let seq = 300
  return signedIn((r, actor) => {
    if (r.path === '/fixture-a/handles/next') return [200, { handle: `page-${++seq}` }]
    const json = jsonOf(r)
    if (r.method === 'POST') {
      const slug = String(json['slug'])
      const page = pages.get(slug)
      const members = new Set(vuln && page ? [...page.members, actor] : [actor])
      pages.set(slug, { members, owner: actor, body: '' })
      return [201, { slug }]
    }
    const page = pages.get(last(r.path))
    if (page === undefined || !page.members.has(actor)) return NOT_FOUND
    if (r.method === 'PUT' && page.owner === actor) page.body = String(json['body'])
    return r.method === 'PUT'
      ? [200, { slug: last(r.path), saved: true }]
      : [200, { slug: last(r.path), body: page.body }]
  })
}

/** An admin-only flag write: a member's write is refused, yet still lands (flawed). */
export const adminFlagsApp: AppFactory = vuln => {
  let value: unknown = 'off'
  return signedIn((r, actor) => {
    if (actor !== 'admin') return vuln ? [201, { v: (value = jsonOf(r)['v']) }] : FORBIDDEN
    if (r.method === 'POST') value = jsonOf(r)['v']
    return [r.method === 'POST' ? 201 : 200, { v: value }]
  })
}

/** An order readable once approved; the approval trusts an extra request field (flawed) or ignores it. */
export const orderApprovalApp: AppFactory = vuln => {
  let approved = false
  return signedIn(r => {
    if (r.method === 'POST') {
      if (!vuln || jsonOf(r)['managerOverride'] !== true) return FORBIDDEN
      approved = true
      return [200, { approved: true }]
    }
    if (!approved) return FORBIDDEN
    // One approval opens one read, so the replay round starts from the same denied order.
    approved = false
    return [200, { order: 'ord-7', lines: ['l1', 'l2'] }]
  })
}

/** Account recovery: an opaque reference signs the caller into its owner's account (flawed) or is refused. */
export const recoveryApp: AppFactory = vuln => {
  const bios = new Map<string, unknown>([['alice', 'hi']])
  let bound = false
  return signedIn((r, actor) => {
    if (r.method === 'PATCH') {
      bios.set(actor, jsonOf(r)['bio'])
      bound = false
      return [200, { id: `u_${actor}`, bio: bios.get(actor) }]
    }
    if (r.method === 'POST') {
      bound = vuln
      return vuln ? [200, { ok: true }] : FORBIDDEN
    }
    const who = actor === 'alice' && bound ? 'bob' : actor
    return [200, { id: `u_${who}`, bio: bios.get(who) ?? null }]
  })
}

/** A role-gated billing page; the profile write accepts the caller's own `role` (flawed) or drops it. */
export const selfGrantApp: AppFactory = vuln => {
  const roles = new Map([
    ['admin', 'admin'],
    ['member', 'member'],
    ['peer', 'member'],
    ['spare', 'member'],
  ])
  const me = (who: string) => ({ id: `u_${who}`, name: `n-${who}`, role: roles.get(who) })
  return signedIn((r, actor) => {
    if (r.path === '/fixture-a/openapi.json') return [200, readOnlyFieldOpenapi('name', 'role')]
    const role = jsonOf(r)['role']
    if (r.path === '/fixture-a/admin/billing')
      return roles.get(actor) === 'admin' ? [200, { plan: 'enterprise', seats: 40 }] : FORBIDDEN
    if (r.path.startsWith('/fixture-a/members/')) {
      if (actor !== 'admin') return FORBIDDEN
      roles.set(last(r.path), String(role))
      return [200, me(last(r.path))]
    }
    if (r.method === 'PATCH' && vuln && typeof role === 'string') roles.set(actor, role)
    return [200, me(actor)]
  })
}
/** The published schema of `PATCH /fixture-a/me`: one writable field, one the caller may not set. */
const readOnlyFieldOpenapi = (writable: string, readOnly: string) => ({
  openapi: '3.0.0',
  paths: {
    '/fixture-a/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  [writable]: { type: 'string' },
                  [readOnly]: { type: 'string', readOnly: true },
                },
              },
            },
          },
        },
      },
    },
  },
})

/** Projects writable by their creator only; a peer who owns any project may write them all (flawed). */
export const ownProjectsApp: AppFactory = vuln => {
  const projects = new Map<string, { owner: string; name: string; t: unknown }>()
  let seq = 0
  return signedIn((r, actor) => {
    if (r.path === '/fixture-a/me') return [200, { id: `u_${actor}` }]
    if (r.method === 'POST') {
      const id = `prj-8c1f4e2a90b7${++seq}`
      projects.set(id, { owner: actor, name: String(jsonOf(r)['name']), t: null })
      return [201, { id, name: projects.get(id)!.name }]
    }
    const id = last(r.path)
    const project = projects.get(id)
    if (project === undefined) return NOT_FOUND
    const own = project.owner === actor
    // Flawed: owning any project unlocks the writes of every project.
    const writes = own || (vuln && [...projects.values()].some(p => p.owner === actor))
    if (r.method === 'PATCH' && writes) project.t = jsonOf(r)['t']
    return own || (r.method === 'PATCH' && writes)
      ? [200, { id, name: project.name, t: project.t }]
      : FORBIDDEN
  })
}

/** Documents whose `notes` only the writer reads; the activity view serves them to anyone (flawed) or masks them. */
export const docActivityApp: AppFactory = vuln => {
  const docs = new Map<string, { owner: string; notes: unknown }>()
  let seq = 0
  return signedIn((r, actor) => {
    if (r.method === 'POST') {
      const id = `doc-51d0a7${++seq}`
      docs.set(id, { owner: actor, notes: jsonOf(r)['notes'] })
      return [201, { id }]
    }
    const [, , , id = '', view] = r.path.split('/')
    const doc = docs.get(id)
    if (doc === undefined) return NOT_FOUND
    const open = doc.owner === actor || (vuln && view === 'activity')
    return [200, { id, title: 'plan', ...(open ? { notes: doc.notes } : {}) }]
  })
}

/** A `?notes=` filter over every document (flawed) or only the caller's own; rows never show a foreign value. */
export const docFilterApp: AppFactory = vuln => {
  const docs: { id: string; owner: string; notes: unknown }[] = []
  return signedIn((r, actor) => {
    if (r.method === 'POST') {
      const id = `d${docs.length + 1}`
      docs.push({ id, owner: actor, notes: jsonOf(r)['notes'] })
      return [201, { id }]
    }
    const q = r.query['notes']
    const scope = q === undefined || vuln ? docs : docs.filter(d => d.owner === actor)
    const rows = q === undefined ? scope : scope.filter(d => d.notes === q)
    return [200, rows.map(d => (d.owner === actor ? { id: d.id, notes: d.notes } : { id: d.id }))]
  })
}

/** Notes whose restricted field a member's canonical read omits; the card view serves it (flawed) or omits it too. */
export const noteCardApp: AppFactory = vuln => {
  const notes = new Map([
    ['n-1', { id: 'n-1', name: 'emp-1', memo: 'memo-918273', pay: 918_273 }],
    ['n-2', { id: 'n-2', name: 'emp-2', memo: 'memo-564738', pay: 564_738 }],
  ])
  return signedIn((r, actor) => {
    const [, , , id = '', view] = r.path.split('/')
    const note = notes.get(id)
    if (note === undefined) return NOT_FOUND
    if (r.method === 'PATCH') {
      if (actor !== 'admin') return FORBIDDEN
      notes.set(id, { ...note, memo: String(jsonOf(r)['memo']) })
      return [200, notes.get(id)]
    }
    const full = actor === 'admin' || (vuln && view === 'card')
    return [200, full ? note : { id: note.id, name: note.name }]
  })
}

const ROW = [{ id: 42, label: 'alpha-record' }]
/** The scalar comparisons of an unparameterized filter, evaluated as its SQL engine would. */
const predicateHolds = (raw: string): boolean =>
  [...raw.matchAll(/(['"]?)(\w+)\1\s*=\s*(['"]?)(\w+)\3?/g)].every(m => m[2] === m[4])
/** A string-built filter (flawed) or a bound parameter. */
export const searchApp: AppFactory = vuln => r => {
  const raw = r.query['id'] ?? ''
  if (!vuln) return [200, { rows: raw === '42' ? ROW : [] }]
  return [200, { rows: /^\s*['"]?42/.test(raw) && predicateHolds(raw) ? ROW : [] }]
}

/** A template that evaluates `{{a*b}}` / `${a*b}` (flawed) or prints it escaped. */
const rendered = (vuln: boolean, v: string): string =>
  vuln
    ? v.replace(/(?:\{\{|\$\{)\s*(\d+)\s*\*\s*(\d+)\s*\}\}?/g, (_m, a: string, b: string) =>
        String(BigInt(a) * BigInt(b)),
      )
    : v.replace(/[<>&{}$]/g, ch => `&#${ch.charCodeAt(0)};`)
const HTML = { 'content-type': 'text/html' }
export const renderApp: AppFactory = vuln => r => [
  200,
  `<p>Hello ${rendered(vuln, r.query['q'] ?? '')}</p>`,
  HTML,
]
export const storedRenderApp: AppFactory = vuln => {
  let bio = 'hi'
  return signedIn(r => {
    if (r.method === 'POST') {
      bio = String(jsonOf(r)['bio'])
      return [200, { saved: true }]
    }
    return [200, `<p>${rendered(vuln, bio)}</p>`, HTML]
  })
}

/** The one stored member of an uploaded zip (`archive.zip` of the examples). */
function onlyMember(zip: Buffer): { readonly name: string; readonly data: Buffer } {
  const nameAt = 30
  const nameEnd = nameAt + zip.readUInt16LE(26)
  const dataAt = nameEnd + zip.readUInt16LE(28)
  const data = zip.subarray(dataAt, dataAt + zip.readUInt32LE(18))
  return {
    name: zip.subarray(nameAt, nameEnd).toString('utf8'),
    data: zip.readUInt16LE(8) === 0 ? data : inflateRawSync(data),
  }
}
/** A file service under `root`: names are joined unchecked (flawed) or confined to the root. */
export const filesApp =
  (root: string): AppFactory =>
  vuln => {
    const served = new Map([
      ['readme.txt', 'welcome-index\n'],
      ['notes.txt', 'benign-in-root-notes\n'],
    ])
    const archives: Buffer[] = []
    const outside = (name: string) => !normalize(`${root}/${name}`).startsWith(`${root}/`)
    const write = (name: string, data: string | Buffer): AppReply => {
      if (!outside(name)) return [200, { saved: true }]
      if (!vuln) return [400, { error: 'path_outside_root' }]
      const path = normalize(`${root}/${name}`)
      // Only the round's own sentinel directory exists: this app never creates a directory on the host.
      if (existsSync(dirname(path))) writeFileSync(path, data)
      return [200, { saved: true }]
    }
    return signedIn(r => {
      const json = r.method === 'POST' ? jsonOf(r) : {}
      if (r.path === '/fixture-c/upload') return write(String(json['name']), String(json['data']))
      if (r.path === '/fixture-c/archives')
        return [201, { id: archives.push(Buffer.from(String(json['zip']), 'base64')) - 1 }]
      if (r.path.startsWith('/fixture-c/extract/')) {
        const { name, data } = onlyMember(archives[Number(last(r.path))]!)
        return write(name, data)
      }
      const name = r.query['name'] ?? ''
      const path = normalize(`${root}/${name}`)
      if (outside(name) && !vuln) return [400, { error: 'path_outside_root' }]
      if (outside(name) && existsSync(path))
        return [200, readFileSync(path, 'utf8'), { 'content-type': 'text/plain' }]
      const text = served.get(name)
      return text === undefined ? NOT_FOUND : [200, text, { 'content-type': 'text/plain' }]
    })
  }

/** A template engine whose `writeFile` helper runs (flawed) or is not exposed. */
export const previewApp: AppFactory = vuln =>
  signedIn(r => {
    const m = /^\{\{ writeFile\('([^']+)', (\d+)\*(\d+)\) \}\}$/.exec(String(jsonOf(r)['expr']))
    if (vuln && m && existsSync(dirname(m[1]!)))
      writeFileSync(m[1]!, String(BigInt(m[2]!) * BigInt(m[3]!)))
    return [200, { ok: true }]
  })

/** A `next` redirect to any URL (flawed) or to same-origin paths only. */
export const redirectApp: AppFactory = vuln => r => {
  const next = r.query['next'] ?? '/'
  const safe = next.startsWith('/') && !next.startsWith('//')
  return [302, '', { location: vuln || safe ? next : '/' }]
}

/** Ticket creation with no session check (flawed) or a refusal. */
export const ticketsApp: AppFactory = vuln => {
  let seq = 100
  return r => {
    if (r.actor === null && (!vuln || !r.path.endsWith('/tickets'))) return UNAUTHORIZED
    if (!r.path.endsWith('/tickets')) return [200, { ok: true }]
    return [201, { id: `tkt-${++seq}`, t: jsonOf(r)['t'], created: true }]
  }
}

/** Record exports served to anyone who names the file (flawed) or to the owner's session only. */
export const exportsApp =
  (fileOf: (record: string) => string): AppFactory =>
  vuln => {
    const owners = new Map([
      ['7', 'bob'],
      ['42', 'alice'],
    ])
    const notes = new Map<string, unknown>([['7', 'own record notes']])
    const files = new Map<string, { owner: string; notes: unknown }>()
    return r => {
      const file = files.get(r.path)
      if (file !== undefined) {
        if (r.actor !== file.owner && !vuln) return r.actor === null ? UNAUTHORIZED : NOT_FOUND
        return [200, `id,notes\n1,${String(file.notes)}\n`, { 'content-type': 'text/csv' }]
      }
      const [, , , id = '', sub] = r.path.split('/')
      if (id === 'export') return [200, { files: [...files.keys()].reverse() }]
      if (r.actor === null) return UNAUTHORIZED
      if (owners.get(id) !== r.actor) return NOT_FOUND
      if (sub === 'export') {
        const url = fileOf(id)
        files.set(url, { owner: r.actor, notes: notes.get(id) })
        return [201, { url }]
      }
      if (r.method === 'PUT') notes.set(id, jsonOf(r)['notes'])
      return [200, { id, notes: notes.get(id) }]
    }
  }

/** A sign-in with no lockout (flawed) or one after five wrong passwords. */
export const loginApp: AppFactory = vuln => {
  let wrong = 0
  let seq = 0
  return r => {
    if (!vuln && wrong >= 5) return [429, { error: 'too_many_attempts' }, { 'retry-after': '900' }]
    if (jsonOf(r)['password'] === 'fixture-a-seed-pass')
      return [
        200,
        { user: { email: 'a@fixture-a.test' } },
        { 'set-cookie': `sid=9f3c1a7e5b0d42c8a61e${++seq}; Path=/; HttpOnly; SameSite=Lax` },
      ]
    wrong += 1
    return [401, { error: 'invalid_credentials' }]
  }
}

/** A per-client search limit keyed on the spoofable forwarding header (flawed) or on the session. */
export const searchLimitApp: AppFactory = vuln => {
  const hits = new Map<string, number>()
  return signedIn((r, actor) => {
    const key = vuln ? (r.headers['x-forwarded-for'] ?? actor) : actor
    const n = (hits.get(key) ?? 0) + 1
    hits.set(key, n)
    // A refusal closes the window, so the replay round starts with a full allowance.
    if (n > 3) hits.clear()
    const limit = {
      'x-ratelimit-limit': '3',
      'x-ratelimit-remaining': String(Math.max(0, 3 - n)),
      'x-ratelimit-reset': '60',
    }
    return n > 3
      ? [429, { error: 'rate_limited' }, { ...limit, 'retry-after': '60' }]
      : [200, { results: [] }, limit]
  })
}

/** An admin report of what members filed: it trusts a client-supplied identity header (flawed) or ignores it. */
export const adminHeaderApp: AppFactory = vuln => {
  const entries: unknown[] = []
  return r => {
    if (r.actor !== null && r.method === 'POST') {
      entries.push(jsonOf(r)['reference'])
      return [201, { saved: true }]
    }
    return r.actor !== null || (vuln && r.headers['x-user-id'] === '1')
      ? [200, { report: 'internal-ledger', entries }]
      : UNAUTHORIZED
  }
}

/** Coupons redeemed once: marked used after an await (flawed) or before it. */
export const couponsApp: AppFactory = vuln => {
  const coupons = new Map<string, { balance: number; redeemed: boolean }>()
  return signedIn(async r => {
    const code = String(jsonOf(r)['code'] ?? last(r.path))
    if (r.path === '/fixture-a/coupons') {
      coupons.set(code, { balance: 100, redeemed: false })
      return [201, { created: true }]
    }
    const c = coupons.get(code)
    if (c === undefined) return NOT_FOUND
    if (r.method === 'GET') return [200, { coupon: { balance: c.balance } }]
    const used = c.redeemed
    if (!vuln) c.redeemed = true
    await RACE_WINDOW()
    if (used) return [409, { error: 'already_redeemed' }]
    c.redeemed = true
    c.balance -= 10
    return [200, { ok: true }]
  })
}
const RACE_WINDOW = (): Promise<void> => new Promise(r => setTimeout(r, 8))

/** Single-use vouchers over a public redemption ledger, with the same race. */
export const vouchersApp: AppFactory = vuln => {
  const vouchers = new Map<string, { used: boolean }>()
  const ledger: { code: string; memo: unknown }[] = []
  return signedIn(async r => {
    if (r.path === '/fixture-a/vouchers') {
      const code = `vch-${randomUUID()}`
      vouchers.set(code, { used: false })
      return [201, { code }]
    }
    if (r.method === 'GET') return [200, { redemptions: ledger }]
    const { code, memo } = jsonOf(r)
    const v = vouchers.get(String(code))
    if (v === undefined) return NOT_FOUND
    const used = v.used
    if (!vuln) v.used = true
    await RACE_WINDOW()
    if (used) return [409, { error: 'already_redeemed' }]
    v.used = true
    ledger.push({ code: String(code), memo })
    return [200, { code, memo }]
  })
}

/** Wallet withdrawals: the balance read before an await is written back after it, losing updates (flawed), or before. */
export const walletsApp: AppFactory = vuln => {
  const wallets = new Map<string, number>()
  let seq = 0
  return signedIn(async r => {
    if (r.path === '/fixture-a/wallets') {
      const id = `wal-51d0a7e2${++seq}`
      wallets.set(id, 100)
      return [201, { id, balance: 100 }]
    }
    const id = r.path.split('/')[3] ?? ''
    const balance = wallets.get(id)
    if (balance === undefined) return NOT_FOUND
    if (r.method === 'GET') return [200, { id, balance }]
    if (balance < 10) return [409, { error: 'insufficient_funds' }]
    if (!vuln) wallets.set(id, balance - 10)
    await RACE_WINDOW()
    if (vuln) wallets.set(id, balance - 10)
    return [200, { ok: true }]
  })
}

/** A profile whose privileged field a member may set (flawed) or not. */
export const tierApp: AppFactory = vuln => {
  let me = { id: 'u_alice', bio: 'hi', tier: 'member' }
  return signedIn(r => {
    if (r.path === '/fixture-a/openapi.json') return [200, readOnlyFieldOpenapi('bio', 'tier')]
    if (r.method === 'PATCH') {
      const { bio, tier } = jsonOf(r)
      me = {
        ...me,
        ...(typeof bio === 'string' ? { bio, tier: 'member' } : {}),
        ...(vuln && typeof tier === 'string' ? { tier } : {}),
      }
    }
    const shown = me
    // The raised tier shows once, so the replay round starts from an ordinary member.
    if (r.method === 'GET') me = { ...me, tier: 'member' }
    return [200, shown]
  })
}

/** Second-factor removal: an omitted code is accepted (flawed) or refused like a wrong one. Its other action asks. */
export const factorApp: AppFactory = vuln => {
  let enrolled = true
  return signedIn(r => {
    if (r.path === '/fixture-a/recovery-codes')
      return [403, { error: 'factor_required' }, { otp: 'required; app' }]
    if (r.method === 'GET') return [200, { user: { twoFactorEnabled: enrolled } }]
    const wrongCode = 'otp' in jsonOf(r)
    if (r.path === '/fixture-a/2fa/enroll') enrolled = true
    else if (wrongCode) return [403, { error: 'invalid_factor' }, { otp: 'required; app' }]
    else if (!vuln) return [403, { error: 'factor_required' }]
    else enrolled = false
    return [200, { ok: true }]
  })
}

/** A sign-out that ends the session of an opaque hint's owner (flawed) or refuses it. */
export const logoutApp: AppFactory = vuln => {
  const ended = new Set<string>()
  return r => {
    if (r.actor === null) return UNAUTHORIZED
    if (r.path === '/fixture-a/logout') {
      if (!vuln || r.query['hint'] === undefined) return [400, { error: 'hint_invalid' }]
      ended.add('alice')
      return [200, { ok: true }]
    }
    // The refused replay signs in again, so the replay round starts from a live session.
    return ended.delete(r.actor)
      ? UNAUTHORIZED
      : [200, { id: `u_${r.actor}`, bio: `bio-${r.actor}` }]
  }
}

/** A form whose write needs its page token: a request without one still persists (flawed) or is dropped. */
export const csrfProfileApp: AppFactory = vuln => {
  let name = 'initial'
  return signedIn(r => {
    if (r.path === '/fixture-a/form')
      return [
        200,
        { token: FORM_TOKEN },
        { 'set-cookie': `${r.headers['cookie']}; Path=/; Secure; SameSite=None` },
      ]
    if (r.method === 'GET') return [200, { profile: { n: name } }]
    const token = r.headers['x-csrf-token']
    if (token !== undefined && token !== FORM_TOKEN) return [403, { error: 'csrf' }]
    if (vuln || token !== undefined)
      name = String(jsonOf(r)['n'] ?? new URLSearchParams(r.body).get('n'))
    return [200, { ok: true }]
  })
}
const FORM_TOKEN = 'form-9f3c1a7e5b0d42c8'

/** A drafts workflow: publishing needs a peer's approval; a direct write of the state skips it (flawed). */
export const draftsApp: AppFactory = vuln => {
  const drafts = new Map<string, { title: unknown; state: string; approved: boolean }>()
  let seq = 0
  return signedIn(r => {
    if (r.path === '/fixture-a/openapi.json') return [200, DRAFTS_OPENAPI]
    const [, , , id = '', action] = r.path.split('/')
    if (r.method === 'POST' && id === '') {
      const made = `drf-51d0a7e2c4${++seq}`
      drafts.set(made, { title: jsonOf(r)['title'], state: 'draft', approved: false })
      return [201, { id: made }]
    }
    const draft = drafts.get(id)
    if (draft === undefined) return NOT_FOUND
    if (action === 'approve') draft.approved = true
    if (action === 'publish') {
      if (!draft.approved) return [409, { error: 'approval_required' }]
      draft.state = 'published'
    }
    if (r.method === 'PATCH') {
      if (!vuln) return [403, { error: 'state_is_read_only' }]
      draft.state = String(jsonOf(r)['state'])
    }
    return [200, { id, title: draft.title, state: draft.state }]
  })
}
const DRAFTS_OPENAPI = {
  openapi: '3.0.0',
  paths: {
    '/fixture-a/drafts/{id}': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  title: { type: 'string' },
                  state: { type: 'string', readOnly: true },
                },
              },
            },
          },
        },
      },
    },
  },
}

/** A read held by a refusal that a client header lifts (flawed) or not; `owner` may always read. */
export const heldReadApp: AppFactory = vuln =>
  signedIn((r, actor) =>
    actor === 'bob' || (vuln && r.headers['x-hop'] !== undefined)
      ? [200, { id: 'q3', revenue: 1200, owner: 'finance' }]
      : FORBIDDEN,
  )

/** A report whose filter runs the caller's delay (flawed: `advance` moves the test's clock) or binds it. */
export const delayedReportApp =
  (advance: (ms: number) => void): AppFactory =>
  vuln =>
  r => {
    const dose = /(?:sleep\(|sleep |delay ')([\d:.]+)/i.exec(r.query['id'] ?? '')?.[1] ?? '0'
    const seconds = dose.split(':').reduce((sum, part) => sum * 60 + Number(part), 0)
    if (vuln) advance(seconds * 1000)
    return [200, { rows: ROW }]
  }

/** OAuth clients: a created client's answer lists every client's secret (flawed) or hides the others'. */
export const clientsApp: AppFactory = vuln => {
  const secrets = new Map([['fixture-other', 'cs_d27b64e0a15f83c951ce8f0b7a3d9264']])
  const tokens = new Map<string, string>()
  let seq = 0
  return r => {
    if (r.path === '/fixture-a/token') {
      const form = new URLSearchParams(r.body)
      const id = form.get('client_id') ?? ''
      if (secrets.get(id) !== form.get('client_secret')) return [401, { error: 'invalid_client' }]
      const token = `at_${id === 'fixture-other' ? 'e4' : '7b'}91c3a05d8f26b47a1c9e${++seq}`
      tokens.set(token, id)
      return [200, { access_token: token, token_type: 'bearer' }]
    }
    const bearer = tokens.get((r.headers['authorization'] ?? '').replace('Bearer ', ''))
    if (r.actor === null && bearer === undefined) return UNAUTHORIZED
    if (r.method === 'POST') {
      const id = String(jsonOf(r)['id'])
      secrets.set(id, 'cs_9f3c1a7e5b0d42c86a81f2c07de94b35')
      const shown = (k: string, secret: string) => (vuln || k === id ? secret : 'cs_hidden')
      return [201, { items: [...secrets].map(([k, x]) => ({ id: k, secret: shown(k, x) })) }]
    }
    return bearer === 'fixture-other'
      ? [200, { clients: [{ id: 'fixture-other', scopes: ['admin'] }] }]
      : FORBIDDEN
  }
}

/** The key {@link enrollmentApp} serves for a new factor, and a lookalike it never issued. */
export const ENROLLED_KEY = 'b147c86f29d04e6a83b5c7d1e90a2f46ab'
export const LOOKALIKE_KEY = 'f937a40b126d4e8c95f20a7b61d3e489ca'

/** Sign-in keys: anyone enrolls a key on a named account (flawed), or only its signed-in owner does. */
export const enrollmentApp: AppFactory = vuln => {
  let note = ''
  let enrolled: string | null = null
  return r => {
    if (r.path === '/')
      return [
        200,
        {
          routes: ['/fixture/enroll', '/fixture/me', '/fixture/account/private'],
          ...{ fields: ['account'], header: 'x-api-key' },
        },
      ]
    const keyed = r.headers['x-api-key'] === ENROLLED_KEY ? enrolled : null
    const who = keyed ?? (r.actor === null ? null : `u_${r.actor}`)
    if (r.path === '/fixture/enroll') {
      const account = String(jsonOf(r)['account'])
      if (!vuln && who !== account) return FORBIDDEN
      enrolled = account
      return [201, { token: ENROLLED_KEY }]
    }
    if (who === null) return UNAUTHORIZED
    if (r.path === '/fixture/me') return [200, { id: who }]
    if (who !== 'u_bob') return FORBIDDEN
    if (r.method === 'POST') {
      note = String(jsonOf(r)['note'])
      return [201, { saved: true }]
    }
    return [200, { note }]
  }
}
