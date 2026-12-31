// The whole body of a request or an answer, for whoever has decided that it is worth reading.

/** @param {import('node:http').IncomingMessage} message @returns {Promise<Buffer>} */
export async function readMessageBody(message) {
  const chunks = []
  for await (const chunk of message) chunks.push(chunk)
  return Buffer.concat(chunks)
}
