import type { Role } from './accounts.ts'
import { at, textAt } from './events.ts'

/** The fields these apps keep of the user in a Clerk `user.created` or `user.updated` event. */
export function clerkUser(data: unknown): { id: string; name: string; email: string; role: Role } {
  const primary = textAt(data, 'primary_email_address_id')
  const addresses = at(data, 'email_addresses')
  const address = Array.isArray(addresses)
    ? addresses.find(entry => at(entry, 'id') === primary)
    : undefined
  return {
    id: textAt(data, 'id'),
    name: `${textAt(data, 'first_name')} ${textAt(data, 'last_name')}`,
    email: textAt(address, 'email_address'),
    role: at(data, 'public_metadata', 'role') === 'admin' ? 'admin' : 'member',
  }
}
