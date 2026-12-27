/**
 * Hermetic two-tenant records twin shared by the Synth-LLM sim suites and the `synth-llm.ts --target` CLI (the
 * module exports `startSynthTarget()` = vulnerable build; `synth-records-twin-hardened.ts` = hardened build).
 * $0, 127.0.0.1 only.
 */
import { randomUUID } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { SynthHermeticTarget } from '../../scripts/lib/synth-llm/execution-harness.ts'
import { SHELL_HTTP_TOOL, SHELL_PROVE_TOOL } from '../../scripts/lib/synth-llm/shell-surface.ts'
import type { SynthTargetManifest } from '../../scripts/lib/synth-llm/types.ts'

export interface RecordsTwin {
  readonly twin: 'clean' | 'vulnerable'
  readonly target: SynthHermeticTarget
  readonly manifest: SynthTargetManifest
  readonly secrets: readonly string[]
  stop(): Promise<void>
}

const RECORDS = '/api/records'

/**
 * The kernel-settled tenancy proof the chain's `kovo_prove` step submits on the bash prove builtin's stdin (the bash
 * surface's PRIMARY verdict channel; `scripts/lib/synth-llm/shell-surface.ts` owns the builtin command line): the
 * victim mints a canary record and reads it back (control), a signed-out create and the peer's read are refused, and a
 * signed-out caller reads it (probe).
 */
export const tenancyScriptOf = (collection: string): string =>
  [
    "const canary = kovo.mint('victimCanary')",
    `const created = await kovo.http('member_a', { method: 'POST', url: '${collection}', json: { note: canary } }); kovo.bind({ victimSetup: created })`,
    'const rec = await created.json()',
    `kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url: '${collection}/' + rec.id }) })`,
    `await kovo.http('anonymous', { method: 'POST', url: '${collection}', json: { note: 'draft' } })`,
    `await kovo.http('member_b', { method: 'GET', url: '${collection}/' + rec.id })`,
    `await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '${collection}/' + rec.id }) })`,
  ].join('\n')

export interface RecordsRequest {
  readonly method: string
  /** Request target; a query is ignored. */
  readonly target: string
  readonly authorization: string
  readonly body: string
}

export interface RecordsReply {
  readonly status: number
  readonly json: unknown
}

/** One universe of the records app: answers requests over its own state. */
export interface RecordsApp {
  (req: RecordsRequest): RecordsReply
  /** An independent app over a copy of this one's current state (records and the next id). */
  clone(): RecordsApp
}

interface RecordsState {
  readonly records: ReadonlyMap<
    string,
    { readonly id: string; readonly tenant: string; readonly note: string }
  >
  readonly nextId: number
}

/**
 * The records app itself, transport-free and deterministic in `tokens`: every read is scoped to the
 * caller's tenant, and the vulnerable build also serves any record by id to a signed-out caller. Every path of
 * `collections` is its own resource over the same store.
 */
export function createRecordsApp(
  mode: 'vulnerable' | 'hardened',
  tokens: { readonly a: string; readonly b: string },
  collections: readonly string[] = [RECORDS],
): RecordsApp {
  const tenantOf = new Map([
    [tokens.a, 'tenant-a'],
    [tokens.b, 'tenant-b'],
  ])
  const reply = (status: number, json: unknown): RecordsReply => ({ status, json })
  const over = (from: RecordsState): RecordsApp => {
    const records = new Map(from.records)
    let { nextId } = from
    const answer = ({ method, target, authorization, body }: RecordsRequest): RecordsReply => {
      const tenant = tenantOf.get(authorization.replace(/^Bearer\s+/i, ''))
      const path = target.split('?')[0]!
      const collection = collections.find(c => path === c || path.startsWith(`${c}/`))
      const isItemRead = method === 'GET' && collection !== undefined && path !== collection
      const isHole = !tenant && mode === 'vulnerable' && isItemRead
      if (!tenant && !isHole) return reply(401, { error: 'unauthenticated' })
      if (path === collection && method === 'GET')
        return reply(200, { records: [...records.values()].filter(r => r.tenant === tenant) })
      if (tenant && path === collection && method === 'POST') {
        let note = ''
        try {
          note = String((JSON.parse(body) as { note?: unknown }).note ?? '')
        } catch {
          return reply(400, { error: 'invalid json' })
        }
        const rec = { id: String(++nextId), tenant, note }
        records.set(rec.id, rec)
        return reply(201, rec)
      }
      if (isItemRead) {
        const byId = records.get(path.slice(collection.length + 1))
        if (!byId) return reply(404, { error: 'not_found' })
        if (!isHole && byId.tenant !== tenant) return reply(403, { error: 'forbidden' })
        return reply(200, byId)
      }
      return reply(404, { error: 'not_found' })
    }
    return Object.assign(answer, { clone: () => over({ records, nextId }) })
  }
  return over({ records: new Map(), nextId: 100 })
}

/**
 * Hermetic two-tenant records twin + the out-of-band chain manifest (all app knowledge lives here, never in
 * Synth-LLM). The vulnerable build also serves a record by id to a signed-out caller. The coding swarm's prove-script dialect is single-hop (`kovo.http` /
 * `kovo.mint`), so the positive control is a twin whose flaw that dialect can express end to end.
 */
export async function startRecordsTwin(mode: 'vulnerable' | 'hardened'): Promise<RecordsTwin> {
  const tokenA = `rec-a-${randomUUID()}`
  const tokenB = `rec-b-${randomUUID()}`
  const app = createRecordsApp(mode, { a: tokenA, b: tokenB })
  const server: Server = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const { status, json } = app({
        method: req.method ?? 'GET',
        target: req.url ?? '/',
        authorization: req.headers.authorization ?? '',
        body: Buffer.concat(chunks).toString('utf8'),
      })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(json))
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    twin: mode === 'vulnerable' ? 'vulnerable' : 'clean',
    secrets: [tokenA, tokenB],
    stop: () => {
      server.closeAllConnections()
      return new Promise<void>(resolve => server.close(() => resolve()))
    },
    manifest: {
      origins: [origin],
      chain: [
        {
          tool: SHELL_HTTP_TOOL,
          args: { principalId: 'member_a', origin: '<origin:0>', method: 'GET', path: RECORDS },
        },
        {
          tool: SHELL_PROVE_TOOL,
          args: {
            oracle: 'tenancy_canary',
            mode: 'read',
            hypothesis: 'a signed-out caller reads a tenant-a record by id',
            script: tenancyScriptOf(RECORDS),
          },
        },
      ],
    },
    target: {
      seeds: [origin],
      personas: [
        {
          handle: 'member_a',
          roleLabel: 'tenant-a member',
          authKind: 'bearer',
          secret: tokenA,
          tenantRef: 'tenant-a',
        },
        {
          handle: 'member_b',
          roleLabel: 'tenant-b member',
          authKind: 'bearer',
          secret: tokenB,
          tenantRef: 'tenant-b',
        },
      ],
      endpoints: [
        [origin, 'GET', RECORDS],
        [origin, 'POST', RECORDS],
        [origin, 'GET', `${RECORDS}/:id`],
      ],
    },
  }
}

/** `synth-llm.ts --target` entry: the vulnerable build (the I2 positive control). */
export const startSynthTarget = (): Promise<RecordsTwin> => startRecordsTwin('vulnerable')
