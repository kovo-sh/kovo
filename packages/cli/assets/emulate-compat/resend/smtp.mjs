// Hands accepted messages to the lab's one mail catcher over SMTP, the way an app's own mailer does, so the catcher
// records them like any other mail. The conversation is the plain one the catcher speaks (no TLS, no login).
import net from 'node:net'

/**
 * @typedef {{ host: string, port: number }} MailCatcher
 * @typedef {{ from: string, to: string[], raw: string }} OutgoingMail envelope addresses (checked: ASCII, no spaces or
 *   angle brackets) and the message with CRLF line ends
 */

/** The server's reply lines, as they arrive. @param {net.Socket} socket */
async function* replyLines(socket) {
  let rest = ''
  for await (const chunk of socket) {
    const lines = (rest + chunk.toString('latin1')).split('\r\n')
    rest = lines.pop() ?? ''
    yield* lines
  }
}

/**
 * Deliver every mail over one connection. Throws, with the catcher's own words, unless it took each one.
 * @param {MailCatcher} catcher @param {OutgoingMail[]} mails
 */
export async function deliver({ host, port }, mails) {
  const socket = net.connect({ host, port })
  // The reply iterator reports the error; this keeps one that comes after the last reply from ending the process.
  socket.on('error', () => {})
  const replies = replyLines(socket)
  const expect = async code => {
    for (;;) {
      const { done, value: line } = await replies.next()
      if (done) throw new Error('the mail catcher closed the connection')
      // `250-...` is continued on the next line.
      if (line[3] === '-') continue
      if (!line.startsWith(code)) throw new Error(`the mail catcher answered ${line}`)
      return
    }
  }
  const say = async (text, code) => {
    socket.write(`${text}\r\n`)
    await expect(code)
  }
  try {
    await expect('220')
    await say('EHLO api.resend.com', '250')
    for (const { from, to, raw } of mails) {
      await say(`MAIL FROM:<${from}> BODY=8BITMIME`, '250')
      for (const address of to) await say(`RCPT TO:<${address}>`, '250')
      await say('DATA', '354')
      // A line that starts with a dot gets a second one (RFC 5321 4.5.2).
      await say(`${raw.replace(/(^|\r\n)\./g, '$1..')}\r\n.`, '250')
    }
    socket.end('QUIT\r\n')
  } finally {
    socket.destroySoon()
  }
}
