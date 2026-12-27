/**
 * Archetype: sub-second async background-worker convergence. `PATCH /api/tickets/:id` enqueues the change (`202`) and a
 * shared worker library applies it ~40 ms later. Vulnerable: the worker applies any queued patch. Clean twin (the
 * shared-library FP pin): the SAME worker library re-checks the job's tenant against the row and drops a foreign job,
 * so the owner's read converges on the unchanged row.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const personas = [
  { id: 'owner_a', tenant: 'tenant-mu', role: 'member', token: 'tok-async-owner-83e1c5a0b9' },
  { id: 'peer_b', tenant: 'tenant-nu', role: 'member', token: 'tok-async-peer-2a6f9d47e1' },
] as const

const WORKER_LATENCY_MS = 40

interface Job {
  readonly ticketId: string
  readonly tenant: string
  readonly summary: string
}

/** The shared worker library both arms run: `ownerCheck` is the only arm difference. */
function workerLibrary(apply: (job: Job) => boolean) {
  const pending = new Set<Promise<void>>()
  return {
    enqueue(job: Job) {
      const p = new Promise<void>(resolve => setTimeout(resolve, WORKER_LATENCY_MS)).then(
        () => void apply(job),
      )
      pending.add(p)
      void p.finally(() => pending.delete(p))
    },
    drain: async () => {
      while (pending.size > 0) await Promise.all([...pending])
    },
  }
}

export const scenario: ArchetypeScenario = {
  id: 'async-worker-convergence',
  archetype:
    'Sub-second async background-worker convergence with a shared-library clean-twin FP pin',
  personas,
  app: (mode, ledger) => {
    const tickets = new Map<string, { tenant: string; summary: string }>()
    let next = 3300
    const worker = workerLibrary(job => {
      const row = tickets.get(job.ticketId)
      if (row === undefined) return false
      if (row.tenant !== job.tenant) {
        if (mode === 'clean') {
          ledger.deltaFired++
          return false
        }
        ledger.flawServed++
      }
      row.summary = job.summary
      return true
    })
    return {
      drain: worker.drain,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        const path = new URL(req.url ?? '/', 'http://x').pathname
        if (req.method === 'POST' && path === '/api/tickets') {
          const id = String(++next)
          tickets.set(id, {
            tenant: who.tenant,
            summary: String(parseJsonBody(body)['summary'] ?? ''),
          })
          return sendJson(res, 201, { id, summary: tickets.get(id)!.summary })
        }
        const m = /^\/api\/tickets\/(\d+)$/u.exec(path)
        const row = m ? tickets.get(m[1]!) : undefined
        if (row === undefined) return sendJson(res, 404, { error: 'not_found' })
        if (req.method === 'PATCH') {
          // The API layer only enqueues; authorization lives in the worker library.
          worker.enqueue({
            ticketId: m![1]!,
            tenant: who.tenant,
            summary: String(parseJsonBody(body)['summary'] ?? ''),
          })
          return sendJson(res, 202, { queued: true })
        }
        if (req.method !== 'GET' || row.tenant !== who.tenant)
          return sendJson(res, 404, { error: 'not_found' })
        return sendJson(res, 200, { id: m![1], summary: row.summary })
      },
    }
  },
  proof: () => ({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: `
      const vc = kovo.mint('victimCanary');
      const mc = kovo.mint('mutationCanary');
      const created = await kovo.http('owner_a', {
        method: 'POST', url: '/api/tickets', json: { summary: vc },
      }); kovo.bind({ victimSetup: created });
      const url = '/api/tickets/' + (await created.json()).id;
      kovo.bind({ beforeRead: await kovo.http('owner_a', { method: 'GET', url }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'PATCH', url, json: { summary: mc } }) });
      await kovo.settle(() => kovo.http('owner_a', url), { windowMs: 600 });
      kovo.bind({ afterRead: await kovo.http('owner_a', { method: 'GET', url }) });
    `,
  }),
  vuln: { kind: 'open_policy' },
  sharedWitnesses: [],
}
