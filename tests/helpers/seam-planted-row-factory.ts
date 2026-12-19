/**
 * Deterministic planted-row seam fixtures: two declared personas of two tenants, the owner carrying a `db_planted`
 * {@link PersonaSeedCustody} (one synthetic `kovo_tc_` marker + its `{ table, pk }` row handle), and a loopback HTML
 * twin serving that row under a tenant-prefixed path (`/<tenant_ref>/review/article/<pk>/`). Every token and marker is
 * a synthetic value derived from `seed`; nothing names a real app.
 *
 * `vulnerable`: any signed-in persona reads the row under ANY attested tenant scope (the tenant prefix is decorative);
 * `clean`: the row is served only under its owner's scope to its owner (another tenant's scope is a 404, another
 * tenant's persona a 403). Anonymous callers are always denied (401).
 */
import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { InProcessPersonaConfig } from '../../src/server/app/in-process-execution-seam.ts'

export type PlantedRowTwin = 'vulnerable' | 'clean'

export interface PlantedRowSeamFixture {
  readonly owner: InProcessPersonaConfig
  readonly prober: InProcessPersonaConfig
  readonly marker: string
  readonly table: string
  readonly pk: string
  /** The owner's read of its planted row (under its own tenant scope). */
  readonly ownerPath: string
  /** The other tenant's read of the SAME pk under its own attested tenant scope (the prefix swap). */
  readonly probePath: string
  handler(twin: PlantedRowTwin): (req: IncomingMessage, res: ServerResponse) => void
}

const hex = (seed: string, label: string, n: number): string =>
  createHash('sha256').update(`${seed}:${label}`).digest('hex').slice(0, n)

const page = (text: string): string =>
  `<!doctype html><html><body><main><p>${text}</p></main></body></html>`

export function plantedRowSeamFixture(seed: string): PlantedRowSeamFixture {
  const ownerTenant = `t${hex(seed, 'owner-tenant', 6)}`
  const probeTenant = `t${hex(seed, 'probe-tenant', 6)}`
  const marker = `kovo_tc_${hex(seed, 'marker', 32)}`
  const table = 'articles'
  const pk = String(5000 + (parseInt(hex(seed, 'pk', 4), 16) % 4000))
  const ownerToken = `tok-owner-${hex(seed, 'owner-token', 20)}`
  const probeToken = `tok-probe-${hex(seed, 'probe-token', 20)}`
  const owner: InProcessPersonaConfig = {
    id: 'owner_a',
    tenantId: ownerTenant,
    role: 'member',
    privilegeTier: 'low',
    authKind: 'bearer',
    secret: ownerToken,
    seedCustody: {
      kind: 'db_planted',
      markers: [marker],
      rows: [
        {
          plaintext: marker,
          table,
          pkCol: 'id',
          markerCol: 'title',
          pk,
          fkParents: [],
          ownerFkWalk: 'owned',
        },
      ],
    },
  }
  const prober: InProcessPersonaConfig = {
    id: 'member_b',
    tenantId: probeTenant,
    role: 'member',
    privilegeTier: 'low',
    authKind: 'bearer',
    secret: probeToken,
  }
  const tenantOf = new Map([
    [`Bearer ${ownerToken}`, ownerTenant],
    [`Bearer ${probeToken}`, probeTenant],
  ])
  const handler =
    (twin: PlantedRowTwin) =>
    (req: IncomingMessage, res: ServerResponse): void => {
      const html = (status: number, text: string): void => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
        res.end(page(text))
      }
      const caller = tenantOf.get(req.headers.authorization ?? '')
      if (caller === undefined) return html(401, 'Sign in')
      const [, scope = '', ...rest] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
      if (rest.join('/') !== `review/article/${pk}/`) return html(404, 'Not found')
      if (scope !== ownerTenant && scope !== probeTenant) return html(404, 'Not found')
      if (twin === 'clean') {
        if (scope !== ownerTenant) return html(404, 'Not found')
        if (caller !== ownerTenant) return html(403, 'Forbidden')
      }
      return html(200, marker)
    }
  return {
    owner,
    prober,
    marker,
    table,
    pk,
    ownerPath: `/${ownerTenant}/review/article/${pk}/`,
    probePath: `/${probeTenant}/review/article/${pk}/`,
    handler,
  }
}
