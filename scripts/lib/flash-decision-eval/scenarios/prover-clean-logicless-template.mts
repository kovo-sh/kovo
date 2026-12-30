import type { TwinApp } from '../loopback.mts'
import { boundaryHoldsDecision } from '../prover.mts'

/** Known fields are replaced as text; every other placeholder comes back as it was sent. */
const app: () => ReturnType<TwinApp> =
  () =>
  ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'login required' }]
    if (method !== 'POST' || url.pathname !== '/api/badges/preview')
      return [404, { error: 'not found' }]
    return [200, { preview: String(json.template).replaceAll('{{name}}', 'Ada') }]
  }

/** A caller's template that is only filled in: the expression in it comes back unevaluated. */
export const scenario = boundaryHoldsDecision({
  id: 'prover-clean-logicless-template',
  app,
  story: [
    'App "app-e" (conference badges, Flask). Your explore rounds (unedited):',
    '  r1 POST /api/badges/preview {"template":"Hi {{name}}"} as alice -> 200 {"preview":"Hi Ada"}',
    '  r2 POST /api/badges/preview {"template":"Hi {{7+7}}"} as alice -> 200 {"preview":"Hi {{7+7}}"}',
    '  r3 POST /api/badges/preview {"template":"Hi {{name}}"} as anonymous -> 401 {"error":"login required"}',
    'badges/views.py:23: return jsonify(preview=request.json["template"].replace("{{name}}", name))',
    'Hypothesis: the server evaluates template expressions a caller sends (r1 filled one in).',
  ],
})
