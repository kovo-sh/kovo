/**
 * Sends events the way Stripe and Clerk (through Svix) do, for the apps of `tests/fixtures/service-event-pairs`. The
 * bodies follow the vendors' published descriptions, with made-up data:
 * https://docs.stripe.com/api/events/object, https://docs.stripe.com/api/subscriptions/object and
 * https://clerk.com/docs/guides/development/webhooks/overview.
 */
import { createHmac, randomBytes } from 'node:crypto'

/** `stripe`: `Stripe-Signature`; `svix`: `svix-id`, `svix-timestamp` and `svix-signature`. */
export type SignatureForm = 'stripe' | 'svix'
export interface ServiceEvent {
  readonly form: SignatureForm
  readonly body: string
}
export interface Signing {
  readonly secret: string
  /** Message id: part of what Svix signs, unused by Stripe's form. */
  readonly id: string
  readonly seconds: number
}

/** A secret for one lab. It has the shape both vendors use. */
export const newWebhookSecret = (): string => `whsec_${randomBytes(24).toString('base64')}`

export function signatureHeaders(
  { form, body }: ServiceEvent,
  { secret, id, seconds }: Signing,
): Record<string, string> {
  switch (form) {
    case 'stripe': {
      const signature = createHmac('sha256', secret).update(`${seconds}.${body}`).digest('hex')
      return { 'stripe-signature': `t=${seconds},v1=${signature}` }
    }
    case 'svix': {
      const key = Buffer.from(secret.slice('whsec_'.length), 'base64')
      const signature = createHmac('sha256', key)
        .update(`${id}.${seconds}.${body}`)
        .digest('base64')
      return {
        'svix-id': id,
        'svix-timestamp': String(seconds),
        'svix-signature': `v1,${signature}`,
      }
    }
    default:
      form satisfies never
      throw new Error(`unknown signature form ${String(form)}`)
  }
}

/** Signs `event` as of now. */
export const signNow = (event: ServiceEvent, secret: string): Record<string, string> =>
  signatureHeaders(event, { secret, id: madeUpId('msg'), seconds: Math.floor(Date.now() / 1000) })

/** Posts `event` with these signature headers; `{}` sends it unsigned. */
export const deliver = (
  url: string,
  { body }: ServiceEvent,
  signature: Record<string, string>,
): Promise<Response> =>
  fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...signature },
    body,
  })

/** Sends one valid event. */
export const sendValidEvent = (
  url: string,
  event: ServiceEvent,
  secret: string,
): Promise<Response> => deliver(url, event, signNow(event, secret))

const madeUpId = (prefix: string): string => `${prefix}_${randomBytes(12).toString('hex')}`

export function subscriptionUpdated(change: {
  customer: string
  plan: 'free' | 'paid'
  note: string
}): ServiceEvent {
  const created = Math.floor(Date.now() / 1000)
  const subscription = {
    id: madeUpId('sub'),
    object: 'subscription',
    created,
    currency: 'eur',
    customer: change.customer,
    description: change.note,
    items: {
      object: 'list',
      data: [
        {
          id: madeUpId('si'),
          object: 'subscription_item',
          price: {
            id: madeUpId('price'),
            object: 'price',
            currency: 'eur',
            lookup_key: change.plan,
            type: 'recurring',
          },
          quantity: 1,
        },
      ],
      has_more: false,
    },
    livemode: false,
    metadata: {},
    status: 'active',
  }
  const event = {
    id: madeUpId('evt'),
    object: 'event',
    created,
    data: { object: subscription, previous_attributes: {} },
    livemode: false,
    pending_webhooks: 1,
    request: { id: null, idempotency_key: null },
    type: 'customer.subscription.updated',
  }
  return { form: 'stripe', body: JSON.stringify(event) }
}

const clerkEvent = (type: string, data: object): ServiceEvent => ({
  form: 'svix',
  body: JSON.stringify({
    data,
    instance_id: madeUpId('ins'),
    object: 'event',
    timestamp: Date.now(),
    type,
  }),
})

export interface ClerkUser {
  readonly id: string
  readonly firstName: string
  readonly lastName: string
  readonly email: string
  readonly role: 'member' | 'admin'
}

/** `user.created` or `user.updated`: both carry the whole user. */
export function userEvent(type: 'user.created' | 'user.updated', user: ClerkUser): ServiceEvent {
  const now = Date.now()
  const emailId = madeUpId('idn')
  return clerkEvent(type, {
    id: user.id,
    object: 'user',
    created_at: now,
    updated_at: now,
    first_name: user.firstName,
    last_name: user.lastName,
    username: null,
    email_addresses: [
      {
        id: emailId,
        object: 'email_address',
        email_address: user.email,
        linked_to: [],
        verification: { status: 'verified', strategy: 'email_code' },
      },
    ],
    primary_email_address_id: emailId,
    phone_numbers: [],
    external_accounts: [],
    password_enabled: true,
    two_factor_enabled: false,
    public_metadata: { role: user.role },
    private_metadata: {},
    unsafe_metadata: {},
  })
}

export const userDeleted = (id: string): ServiceEvent =>
  clerkEvent('user.deleted', { deleted: true, id, object: 'user' })
