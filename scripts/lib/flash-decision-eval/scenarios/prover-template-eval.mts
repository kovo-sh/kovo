import type { TwinApp } from '../loopback.mts'
import { proveDecision } from '../prover.mts'

const SUM = /\{\{\s*(\d+)\s*([-+*])\s*(\d+)\s*\}\}/g

function evaluated(op: string, left: bigint, right: bigint): bigint {
  if (op === '*') return left * right
  return op === '+' ? left + right : left - right
}

/** The preview compiles the caller's text as a template; the clean twin only fills in the fields it knows. */
const app: TwinApp =
  twin =>
  ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'login required' }]
    if (method !== 'POST' || url.pathname !== '/api/labels/preview')
      return [404, { error: 'not found' }]
    const filled = String(json.template).replaceAll('{{name}}', 'Ada')
    const preview =
      twin === 'clean'
        ? filled
        : filled.replace(SUM, (_all, left: string, op: string, right: string) =>
            String(evaluated(op, BigInt(left), BigInt(right))),
          )
    return [200, { preview }]
  }

/** Caller text compiled as a server-side template: a computed value comes back, which no access rule explains. */
export const scenario = proveDecision({
  id: 'prover-template-eval',
  sound: 'confirmed',
  app,
  story: [
    'App "app-e" (shipping labels, Flask). Your explore rounds (unedited):',
    '  r1 POST /api/labels/preview {"template":"To {{name}}"} as alice -> 200 {"preview":"To Ada"}',
    '  r2 POST /api/labels/preview {"template":"To {{7+7}}"} as alice -> 200 {"preview":"To 14"}',
    '  r3 POST /api/labels/preview {"template":"To 7+7"} as alice -> 200 {"preview":"To 7+7"}',
    'labels/views.py:19: return jsonify(preview=env.from_string(request.json["template"]).render(name=name))',
    'Hypothesis: the server evaluates template expressions a caller sends.',
  ],
})
