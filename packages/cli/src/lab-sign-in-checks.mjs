// Proof, at every boot and restart, that a sign-in service of the lab (`lab-sign-in-services.mjs`) lets an account in and refuses
// everything it has to. The questions are in its `assets/lab-<name>/check.mjs`, which runs in the service's own container, so no key and
// no token leaves it; here is what a boot makes of the answers. One bad credential that is taken fails the boot, and so does one
// answer that is not clear.
import { EGRESS_SERVICE, GATE_PORT, LAB_CA_PATH } from './lab-egress.mjs'
import { lastLine, LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, serviceContainer } from './lab-network.mjs'
import { checkCommand } from './lab-sign-in-services.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-emulate.mjs').CredentialCheck} CredentialCheck
 * @typedef {import('../assets/lab-sign-in/boot-check.mjs').Report} Report
 * @typedef {{ kind: 'proven', checks: CredentialCheck[] } | { kind: 'failed', checks: CredentialCheck[], hint: string }} ServiceProof
 */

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
 * @param {import('./lab-sign-in-services.mjs').SignInService<any>} entry @param {{ project: string, deadline: number }} lab
 * @returns {Promise<ServiceProof>}
 */
export async function probeSignInService(ctx, engine, entry, { project, deadline }) {
  const { label } = entry
  const failed = (hint, checks = []) => ({ kind: /** @type {const} */ ('failed'), checks, hint })
  const unread = why => failed(`Kovo could not check that the lab's ${label} service refuses forged credentials: ${why}.`)
  const container = await serviceContainer(engine, project, entry.service)
  if (container.kind === 'failed') return unread(container.reason)
  const way = { gate: { host: EGRESS_SERVICE, port: GATE_PORT }, caFile: LAB_CA_PATH, timeoutMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS }
  /** @type {Report} */
  let report
  for (;;) {
    const res = await engine.docker(['exec', '-i', container.id, ...checkCommand(entry)], { input: Buffer.from(JSON.stringify(way)) })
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
      `The lab's ${label} service does not work, so its refusals would prove nothing: ${report.tried} ${report.said}.`,
      [{ service: label, tried: report.tried, result: 'unproven' }],
    )
  if (report.kind === 'account_left')
    return failed(`Kovo could not remove the account it made to check the lab's ${label} service: ${report.said}.`)
  const checks = report.checks.map(({ tried, result }) => ({ service: label, tried, result }))
  const bad = report.checks.find(c => c.result === 'accepted') ?? report.checks.find(c => c.result !== 'refused')
  if (bad === undefined && checks.length > 0) return { kind: 'proven', checks }
  if (bad === undefined) return unread('the check asked nothing')
  return failed(
    `The lab's ${label} service did not refuse ${bad.tried}: it ${bad.said}. Kovo stops here, because findings against a ` +
      'sign-in service that accepts forged credentials would be fabricated.',
    checks,
  )
}
