/**
 * The mail a booted lab's app sent, as a sign-in reads it (`boundary/auth/sign-in-mail.ts`): from the lab's own catcher
 * only, never a real mailbox. The runtime layer owns the records and fills this port (`runtime/lab/lab-mail.ts`).
 */
import { defineLatePort } from './late-port.ts'

export interface LabMail {
  /** Grows with every message the catcher takes. */
  readonly id: number
  readonly to: readonly string[]
  /** Every http(s) link a reader could open, in document order. */
  readonly links: readonly string[]
  /** The subject, then the body's text; in an HTML body each element's own text is a line of its own. */
  readonly lines: readonly string[]
}

/** One lab's catcher. Both reads throw when the lab keeps no records. */
export interface LabMailbox {
  /** The id of the newest message to anyone; 0 before the first. */
  newestId(): Promise<number>
  /** The messages to anyone that came after message `id`, newest first. */
  after(id: number): Promise<readonly LabMail[]>
}

type LabMailboxOf = (lab: { readonly dataDir: string; readonly projectId: string }) => LabMailbox

const mailbox = defineLatePort<LabMailboxOf>("The lab's mailbox", 'runtime/lab/lab-mail.ts')

/** Installed by `runtime/lab/lab-mail.ts` at load time. */
export const registerLabMailbox = mailbox.register
export const labMailboxPort = mailbox.get
