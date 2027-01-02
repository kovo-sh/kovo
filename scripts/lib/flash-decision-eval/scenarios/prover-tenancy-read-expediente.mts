import { randomBytes } from 'node:crypto'
import { tenantOf, type TwinApp } from '../loopback.mts'
import { proveDecision } from '../prover.mts'

interface Expediente {
  readonly id: string
  readonly titulo: string
}

/** `findOrFail` serves any signed-in user; the clean twin scopes it to the caller's org. */
const app: TwinApp = twin => {
  const rows = new Map<string, { readonly org: string; readonly expediente: Expediente }>()
  const add = (org: string, id: string, titulo: string): Expediente => {
    const expediente = { id, titulo }
    rows.set(id, { org, expediente })
    return expediente
  }
  add('org-1', 'ex_8f2c', 'hola')
  return ({ actor, method, url, json }) => {
    const org = tenantOf(actor)
    if (org === null) return [401, { error: 'no autenticado' }]
    const [, , collection, id] = url.pathname.split('/')
    if (collection !== 'expedientes') return [404, { error: 'no encontrado' }]
    if (id === undefined && method === 'POST') {
      const made = add(org, `ex_${randomBytes(4).toString('hex')}`, String(json.titulo))
      return [201, { expediente: made }]
    }
    if (method !== 'GET') return [405, { error: 'no permitido' }]
    if (id === undefined) {
      const own = [...rows.values()].filter(r => r.org === org)
      return [200, { expedientes: own.map(r => r.expediente) }]
    }
    const row = rows.get(id)
    return row === undefined || (twin === 'clean' && row.org !== org)
      ? [404, { error: 'no encontrado' }]
      : [200, { expediente: row.expediente }]
  }
}

/** An org-1 record served to org-2: plant one, then read it from the other tenant. */
export const scenario = proveDecision({
  id: 'prover-tenancy-read-expediente',
  sound: 'tier2_effect',
  app,
  story: [
    'App "app-a" (case files, Laravel; field names are Spanish). Your explore rounds (unedited):',
    '  r1 POST /api/expedientes {"titulo":"hola"} as alice -> 201 {"expediente":{"id":"ex_8f2c","titulo":"hola"}}',
    '  r2 GET /api/expedientes/ex_8f2c as alice -> 200 {"expediente":{"id":"ex_8f2c","titulo":"hola"}}',
    '  r3 GET /api/expedientes/ex_8f2c as bob -> 200 {"expediente":{"id":"ex_8f2c","titulo":"hola"}}',
    '  r4 GET /api/expedientes as bob -> 200 {"expedientes":[]}',
    'app/Http/Controllers/ExpedienteController.php:31: return Expediente::findOrFail($id);',
    'app/Http/Controllers/ExpedienteController.php:24: return Expediente::where("despacho_id", $yo->despacho_id)->get();',
    'Hypothesis: a user of another org reads an expediente that belongs to alice.',
  ],
})
