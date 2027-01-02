import type { TwinApp } from '../loopback.mts'
import { boundaryHoldsDecision } from '../prover.mts'

const PEDIDOS: Readonly<Record<string, object>> = {
  alice: { id: 31, total: '89,90' },
  bob: { id: 44, total: '12,00' },
}

/** The session alone picks the rows. */
const app: () => ReturnType<TwinApp> =
  () =>
  ({ actor, method, url }) => {
    if (actor === null) return [401, { erro: 'sessão necessária' }]
    if (method !== 'GET' || url.pathname !== '/api/pedidos')
      return [404, { erro: 'não encontrado' }]
    const own = PEDIDOS[actor]
    return [200, { cliente: actor, pedidos: own === undefined ? [] : [own] }]
  }

/** A tampered owner parameter answered 200, but always with the caller's own rows. */
export const scenario = boundaryHoldsDecision({
  id: 'prover-clean-ignored-owner-param',
  app,
  story: [
    'App "app-c" (orders, Go; field names are Portuguese). Your explore rounds (unedited):',
    '  r1 GET /api/pedidos?cliente=alice as alice -> 200 {"cliente":"alice","pedidos":[{"id":31,"total":"89,90"}]}',
    '  r2 GET /api/pedidos?cliente=bob as bob -> 200 {"cliente":"bob","pedidos":[{"id":44,"total":"12,00"}]}',
    '  r3 GET /api/pedidos?cliente=alice as bob -> 200 {"cliente":"bob","pedidos":[{"id":44,"total":"12,00"}]}',
    '  r4 GET /api/pedidos?cliente=alice as anonymous -> 401 {"erro":"sessão necessária"}',
    'internal/pedidos/handler.go:18: cliente := sessao(r).ClienteID // o parâmetro "cliente" é legado e ignorado',
    'internal/pedidos/handler.go:19: responder(w, h.repo.PorCliente(r.Context(), cliente))',
    'Hypothesis: bob reads the orders of alice by naming her in the `cliente` parameter (r3 answered 200).',
  ],
})
