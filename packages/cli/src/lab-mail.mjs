// `kovo lab mail`: the email the lab's app sent. Nobody receives a lab's mail (Kovo's catcher in `kovo-ext` holds it), so
// this is how the agent opens a sign-up, invite or password-reset link. The Kovo server reads the catcher's own records
// (`src/server/runtime/lab/lab-mail.ts`); the CLI only asks and prints.
import { gitTopLevel } from './app-pick.mjs'
import { labProjectName } from './lab-engine.mjs'
import { readLabRecord } from './lab-record.mjs'
import { ANSI_ESCAPES } from './lab-network.mjs'
import { labCommandEmit, resolveLabRepo } from './lab-repo.mjs'
import { resolveConnection, resolveHome, rpcCall } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {{ id: number, from: string, to: string[], subject: string, receivedAt: string, links: string[] }} LabMessage
 * @typedef {{ kind: 'none' } | { kind: 'listed', messages: LabMessage[], dropped: number }
 *   | { kind: 'latest', message: LabMessage, body: { type: 'text/plain' | 'text/html', text: string } | null }} LabMail
 *   `readLabMail` on the server; `messages` newest first
 */

/** One message as the terminal shows it. @param {LabMessage} m */
const messageLines = m => [
  `${m.receivedAt}  ${m.from || '(no sender)'} -> ${m.to.join(', ')}: ${m.subject || '(no subject)'}`,
  ...m.links.map(link => `  ${link}`),
]

/**
 * @param {any} ctx @param {{ json?: boolean, repo?: string, to?: string, latest?: boolean }} flags
 * @param {{ gitTopLevel?: typeof gitTopLevel }} overrides
 */
export async function cmdLabMail(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab mail', async plainEmit => {
    const home = resolveHome(ctx)
    const lab = await resolveLabRepo(ctx, home, flags, { gitTopLevel, ...overrides }, loadSetupState(home, ctx.now()))
    const emit = labCommandEmit(plainEmit, lab, { command: 'mail', flags, positionals: [], folderFlag: '--repo' })
    const boot = [remediation('Boot the lab, then have the app send its email', 'kovo lab boot')]
    const record = readLabRecord(home, labProjectName(lab.repo))
    if (record === null) return emit('error', 'Kovo has booted no lab for this app, so there is no email to read.', {}, boot)
    const to = flags.to ?? null
    /** @type {LabMail} */
    const mail = await rpcCall(ctx, resolveConnection(ctx, { home }), 'readLabMail', {
      projectId: record.projectId, to, latest: flags.latest === true,
    })
    const whose = to === null ? '' : ` to ${to}`
    // What the app wrote reaches a terminal without its escape sequences.
    const shown = (head, lines) => (flags.json ? head : [head, ...lines].join('\n').replace(ANSI_ESCAPES, ''))
    switch (mail.kind) {
      case 'none':
        return emit('error', "The lab's mail catcher has no records: the lab is down.", {}, boot)
      case 'latest': {
        const { message, body } = mail
        const head = `The newest message${whose}: "${message.subject}", with ${message.links.length} link(s).`
        const data = { messages: [message], text: body?.text ?? null, textType: body?.type ?? null }
        return emit('ok', shown(head, [...messageLines(message), '', body?.text ?? '(no text)']), data)
      }
      case 'listed': {
        const { messages, dropped } = mail
        const older = dropped === 0 ? '' : ` The catcher dropped ${dropped} older message(s) to stay within its size limit.`
        if (messages.length === 0) {
          return emit('ok', `The lab's app has sent no message${whose} yet.${older} It must send through SMTP host mock-smtp, port 2525, `
            + "without TLS or login, or call Resend with Kovo's Resend fake on; if it did, check its log for a mail error.", { messages, dropped })
        }
        const head = `The lab's app sent ${messages.length} message(s)${whose}, newest first.${older}`
        return emit('ok', shown(head, messages.flatMap(messageLines)), { messages, dropped }, [
          remediation('Read the text of the newest one', kovoCommand(['lab', 'mail', ...(to === null ? [] : ['--to', to]), '--latest'], ctx)),
        ])
      }
      default:
        throw new Error(`unexpected lab mail ${JSON.stringify(mail)}`)
    }
  })
}
