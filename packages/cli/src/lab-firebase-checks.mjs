// Proof, at every boot and restart, that the lab's Firebase sign-in service (`lab-firebase.mjs`) lets an account in and refuses
// everything it has to. The questions are in `assets/lab-firebase/check.mjs`, which runs in the service's own container, so no key and
// no token leaves it; here is what a boot makes of the answers. One bad credential that is taken fails the boot, and so does one
// answer that is not clear.
import { EGRESS_SERVICE, GATE_PORT, LAB_CA_PATH } from './lab-egress.mjs'
import { CHECK_COMMAND } from './lab-firebase.mjs'
import { FIREBASE_SERVICE } from './lab-firebase-names.mjs'
import { lastLine, LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, serviceContainer } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-emulate.mjs').CredentialCheck} CredentialCheck
 * @typedef {import('../assets/lab-sign-in/boot-check.mjs').Report} Report
 * @typedef {{ kind: 'proven', checks: CredentialCheck[] } | { kind: 'failed', checks: CredentialCheck[], hint: string }} FirebaseProof
 */

const SERVICE = 'Firebase sign-in'

/** Whether asking again may tell more: the service gave no answer, or one of a server in trouble. @param {Report} report */
function mayTellMore(report) {
  switch (report.kind) {
    case 'asked':
      return report.checks.every(c => c.result !== 'accepted') && report.checks.some(c => !c.answered)
    case 'not_working':
      return !report.answered
    case 'account_left':
      return true
    default:
      throw new Error(`unexpected report ${JSON.stringify(report)}`)
  }
}

/**
 * Asks once, and again until `deadline` while an answer is missing.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, deadline: number }} lab @returns {Promise<FirebaseProof>}
 */
export async function probeLabFirebase(ctx, engine, { project, deadline }) {
  const failed = (hint, checks = []) => ({ kind: /** @type {const} */ ('failed'), checks, hint })
  const unread = why => failed(`Kovo could not check that the lab's Firebase sign-in service refuses forged credentials: ${why}.`)
  const container = await serviceContainer(engine, project, FIREBASE_SERVICE)
  if (container.kind === 'failed') return unread(container.reason)
  const way = { gate: { host: EGRESS_SERVICE, port: GATE_PORT }, caFile: LAB_CA_PATH, timeoutMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS }
  /** @type {Report} */
  let report
  for (;;) {
    const res = await engine.docker(['exec', '-i', container.id, ...CHECK_COMMAND], { input: Buffer.from(JSON.stringify(way)) })
    if (res.code !== 0) return unread(lastLine(res))
    try {
      report = JSON.parse(res.stdout)
    } catch {
      return unread('the check printed no result')
    }
    if (!mayTellMore(report) || deadline - ctx.now() <= 0) break
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
  if (report.kind === 'not_working')
    return failed(
      `The lab's Firebase sign-in service does not work, so its refusals would prove nothing: ${report.tried} ${report.said}.`,
      [{ service: SERVICE, tried: report.tried, result: 'unproven' }],
    )
  if (report.kind === 'account_left')
    return failed(`Kovo could not remove the account it made to check the lab's Firebase sign-in service: ${report.said}.`)
  const checks = report.checks.map(({ tried, result }) => ({ service: SERVICE, tried, result }))
  const bad = report.checks.find(c => c.result === 'accepted') ?? report.checks.find(c => c.result !== 'refused')
  if (bad === undefined && checks.length > 0) return { kind: 'proven', checks }
  if (bad === undefined) return unread('the check asked nothing')
  return failed(
    `The lab's Firebase sign-in service did not refuse ${bad.tried}: it ${bad.said}. Kovo stops here, because findings against a ` +
      'sign-in service that accepts forged credentials would be fabricated.',
    checks,
  )
}
