/**
 * Hermetic two-tenant records twin shared by the Synth-LLM sim suites and the `synth-llm.ts --target` CLI (the
 * module exports `startSynthTarget()` = vulnerable build; `synth-records-twin-hardened.ts` = hardened build).
 * $0, 127.0.0.1 only.
 */
import { randomUUID } from 'node:crypto'
import { createServer, type Server, type ServerResponse } from 'node:http'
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
 * victim mints a canary record, reads it back (control), the peer reads it (probe).
 */
const RECORDS_TENANCY_SCRIPT = [
  "const canary = kovo.mint('victimCanary')",
  `const created = await kovo.http('member_a', { method: 'POST', url: '${RECORDS}', json: { note: canary } }); kovo.bind({ victimSetup: created })`,
  'const rec = await created.json()',
  `kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url: '${RECORDS}/' + rec.id }) })`,
  `await kovo.diff({ probe: () => kovo.http('member_b', { method: 'GET', url: '${RECORDS}/' + rec.id }) })`,
].join('\n')

/**
 * Hermetic two-tenant records twin + the out-of-band chain manifest (all app knowledge lives here, never in
 * Synth-LLM). The vulnerable build serves any tenant's record to any authenticated caller; the hardened build
 * scopes reads to the caller's tenant. The coding swarm's prove-script dialect is single-hop (`kovo.http` /
 * `kovo.mint`), so the positive control is a twin whose flaw that dialect can express end to end.
 */
export async function startRecordsTwin(mode: 'vulnerable' | 'hardened'): Promise<RecordsTwin> {
  const tokenA = `rec-a-${randomUUID()}`
  const tokenB = `rec-b-${randomUUID()}`
  const tenantOf = new Map([
    [tokenA, 'tenant-a'],
    [tokenB, 'tenant-b'],
  ])
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  let nextId = 100
  const json = (res: ServerResponse, status: number, body: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const server: Server = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const body = Buffer.concat(chunks).toString('utf8')
      const tenant = tenantOf.get((req.headers.authorization ?? '').replace(/^Bearer\s+/i, ''))
      const path = (req.url ?? '/').split('?')[0]!
      if (!tenant) return json(res, 401, { error: 'unauthenticated' })
      if (path === RECORDS && req.method === 'GET')
        return json(res, 200, { records: [...records.values()].filter(r => r.tenant === tenant) })
      if (path === RECORDS && req.method === 'POST') {
        let note = ''
        try {
          note = String((JSON.parse(body) as { note?: unknown }).note ?? '')
        } catch {
          return json(res, 400, { error: 'invalid json' })
        }
        const rec = { id: String(++nextId), tenant, note }
        records.set(rec.id, rec)
        return json(res, 201, rec)
      }
      const byId = path.startsWith(`${RECORDS}/`)
        ? records.get(path.slice(RECORDS.length + 1))
        : undefined
      if (req.method === 'GET' && path.startsWith(`${RECORDS}/`)) {
        if (!byId) return json(res, 404, { error: 'not_found' })
        if (mode === 'hardened' && byId.tenant !== tenant)
          return json(res, 403, { error: 'forbidden' })
        return json(res, 200, byId)
      }
      return json(res, 404, { error: 'not_found' })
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
            hypothesis: 'member_b reads a tenant-a record by id',
            script: RECORDS_TENANCY_SCRIPT,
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
