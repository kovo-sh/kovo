// How a command here sends a request from inside a lab, and how it reports the webhooks an app was sent: shared by Kovo's fake
// Stripe (`persona-subscribe.mjs`), which sends its own events, and by the Clerk events that Kovo sends (`lab-clerk-events.mjs`).
import { lastLine } from './lab-network.mjs'

/**
 * @typedef {{ url: string, method: 'GET' | 'POST', headers: Record<string, string>, body: string | null, timeoutMs: number }} LabRequest
 * @typedef {{ kind: 'http', status: number, body: string } | { kind: 'error', reason: string }} LabAnswer `error`: no HTTP answer came
 * @typedef {{ event: string, type: string, url: string, state: 'pending' | 'delivered' | 'failed', attempts: number,
 *   answer: { kind: 'none' } | { kind: 'http', status: number, body: string, bodyChars: number }
 *     | { kind: 'error', reason: string } }} Delivery one event to the app: `body` is the start of its last answer, or the
 *   title of an HTML page, `bodyChars` the whole length
 */

/** `node -e` inside a container of the lab: sends the one request described on stdin, prints `{ status, body }`. */
const CALL_SCRIPT =
  'let s="";process.stdin.setEncoding("utf8");process.stdin.on("data",d=>{s+=d});process.stdin.on("end",()=>{' +
  'const q=JSON.parse(s);fetch(q.url,{method:q.method,headers:q.headers,body:q.body??undefined,redirect:"manual",' +
  'signal:AbortSignal.timeout(q.timeoutMs)}).then(async r=>console.log(JSON.stringify({status:r.status,body:await r.text()})))' +
  '.catch(e=>{console.error(String(e?.cause?.code??e?.name??e));process.exit(1)})})'

/**
 * Send one request from inside a container of the lab. It goes there on stdin, so nothing of it is on a command line.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {string} container @param {LabRequest} request
 * @returns {Promise<LabAnswer>}
 */
export async function requestInLab(engine, container, request) {
  const res = await engine.docker(['exec', '-i', container, 'node', '-e', CALL_SCRIPT], {
    input: Buffer.from(JSON.stringify(request)),
    timeoutMs: 2 * request.timeoutMs,
  })
  return res.code === 0 ? { kind: 'http', ...JSON.parse(res.stdout) } : { kind: 'error', reason: lastLine(res) }
}

/** One webhook and what the app answered, as a message names it. @param {Delivery} d */
export function deliveryLine({ type, answer }) {
  switch (answer.kind) {
    case 'http':
      return `${type}: HTTP ${answer.status}${answer.body.trim() === '' ? '' : ` ${answer.body.trim()}`}`
    case 'error':
      return `${type}: no answer (${answer.reason})`
    case 'none':
      return `${type}: not answered yet`
    default:
      throw new Error(`unexpected webhook answer ${JSON.stringify(answer)}`)
  }
}
