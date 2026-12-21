// AWS, driven by the official AWS SDK v3 clients (S3, SQS, STS, KMS, Cognito) pointed at Emulate's endpoints.
import {
  CognitoIdentityProviderClient,
  InitiateAuthCommand,
} from '@aws-sdk/client-cognito-identity-provider'
import { DecryptCommand, EncryptCommand, KMSClient } from '@aws-sdk/client-kms'
import {
  GetObjectCommand,
  ListBucketsCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3'
import {
  ReceiveMessageCommand,
  SendMessageCommand,
  SQSClient,
  GetQueueUrlCommand,
} from '@aws-sdk/client-sqs'
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts'
import { bogus, differs, emulateUrl, expectOk, expectRefused, probe, works } from '../lib.js'

export const service = 'aws'

// Emulate's default seed credential is AWS's public documentation example pair (not a real key, and not
// exposed by the seed). It is composed at run time so no provider-shaped literal is committed.
const DEFAULT_KEY = {
  accessKeyId: ['AK', 'IA', 'IOSFODNN7', 'EXAMPLE'].join(''),
  secretAccessKey: ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/'),
}

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const base = emulateUrl(seed.port)
  const region = seed.region
  const s3 = credentials =>
    new S3Client({ endpoint: base, region, forcePathStyle: true, credentials, maxAttempts: 1 })
  const p = (call, fn) => probe(service, call, fn)
  const bucket = seed.s3.buckets[0].name
  const out = []
  out.push(
    await p('auth: made-up access key refused (S3 ListBuckets)', () =>
      expectRefused('S3 ListBuckets', () =>
        s3({
          accessKeyId: bogus('AKIA').slice(0, 20).toUpperCase(),
          secretAccessKey: bogus(),
        }).send(new ListBucketsCommand({})),
      ),
    ),
  )
  out.push(
    await p('auth: SigV4 signed with the wrong secret refused', () =>
      expectRefused('S3 ListBuckets', () =>
        s3({ accessKeyId: DEFAULT_KEY.accessKeyId, secretAccessKey: bogus() }).send(
          new ListBucketsCommand({}),
        ),
      ),
    ),
  )
  out.push(
    await p('S3 PutObject + GetObject', () =>
      expectOk(
        'PUT/GET /:bucket/:key',
        async () => {
          await s3(DEFAULT_KEY).send(
            new PutObjectCommand({
              Bucket: bucket,
              Key: 'a/1.txt',
              Body: 'one',
              ContentType: 'text/plain',
            }),
          )
          const r = await s3(DEFAULT_KEY).send(
            new GetObjectCommand({ Bucket: bucket, Key: 'a/1.txt' }),
          )
          return r.Body.transformToString()
        },
        body =>
          body === 'one' ? works() : differs(`GetObject body=${JSON.stringify(body)}`, 'no'),
      ),
    ),
  )
  out.push(
    await p('S3 ListObjectsV2 pagination (MaxKeys + ContinuationToken)', () =>
      expectOk(
        'GET /:bucket?list-type=2&max-keys=1',
        async () => {
          await s3(DEFAULT_KEY).send(
            new PutObjectCommand({ Bucket: bucket, Key: 'a/2.txt', Body: 'two' }),
          )
          const first = await s3(DEFAULT_KEY).send(
            new ListObjectsV2Command({ Bucket: bucket, Prefix: 'a/', MaxKeys: 1 }),
          )
          const second = first.NextContinuationToken
            ? await s3(DEFAULT_KEY).send(
                new ListObjectsV2Command({
                  Bucket: bucket,
                  Prefix: 'a/',
                  MaxKeys: 1,
                  ContinuationToken: first.NextContinuationToken,
                }),
              )
            : null
          return { first, second }
        },
        ({ first, second }) =>
          first.IsTruncated &&
          second?.Contents?.[0]?.Key &&
          second.Contents[0].Key !== first.Contents[0].Key
            ? works()
            : differs(
                `MaxKeys=1: IsTruncated=${first.IsTruncated}, next page=${JSON.stringify(second?.Contents?.map(c => c.Key))}`,
                'yes',
              ),
      ),
    ),
  )
  const sqs = new SQSClient({
    endpoint: `${base}/sqs`,
    region,
    credentials: DEFAULT_KEY,
    maxAttempts: 1,
  })
  out.push(
    await p('SQS SendMessage + ReceiveMessage (JSON protocol)', () =>
      expectOk(
        'POST /sqs (AmazonSQS.SendMessage)',
        async () => {
          const { QueueUrl } = await sqs.send(
            new GetQueueUrlCommand({ QueueName: seed.sqs.queues[0].name }),
          )
          await sqs.send(new SendMessageCommand({ QueueUrl, MessageBody: 'hello' }))
          return sqs.send(new ReceiveMessageCommand({ QueueUrl, MaxNumberOfMessages: 1 }))
        },
        r =>
          r.Messages?.[0]?.Body === 'hello'
            ? works()
            : differs(`received ${JSON.stringify(r.Messages)}`, 'no'),
      ),
    ),
  )
  out.push(
    await p('STS GetCallerIdentity', () =>
      expectOk(
        'POST /sts (GetCallerIdentity)',
        () =>
          new STSClient({
            endpoint: `${base}/sts`,
            region,
            credentials: DEFAULT_KEY,
            maxAttempts: 1,
          }).send(new GetCallerIdentityCommand({})),
        r =>
          typeof r.Account === 'string' && typeof r.Arn === 'string'
            ? works()
            : differs(`identity=${JSON.stringify(r)}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('KMS Encrypt + Decrypt', () =>
      expectOk(
        'POST /kms (TrentService.Encrypt/Decrypt)',
        async () => {
          const kms = new KMSClient({
            endpoint: `${base}/kms`,
            region,
            credentials: DEFAULT_KEY,
            maxAttempts: 1,
          })
          const enc = await kms.send(
            new EncryptCommand({
              KeyId: 'alias/emulate-default',
              Plaintext: Buffer.from('secret'),
            }),
          )
          return kms.send(new DecryptCommand({ CiphertextBlob: enc.CiphertextBlob }))
        },
        r =>
          Buffer.from(r.Plaintext).toString() === 'secret'
            ? works()
            : differs('round trip mismatch', 'no'),
      ),
    ),
  )
  out.push(
    await p('Cognito InitiateAuth USER_PASSWORD_AUTH', () =>
      expectOk(
        'POST /cognito-idp (InitiateAuth)',
        () =>
          new CognitoIdentityProviderClient({
            endpoint: `${base}/cognito-idp`,
            region,
            credentials: DEFAULT_KEY,
            maxAttempts: 1,
          }).send(
            new InitiateAuthCommand({
              ClientId: 'emulateclient',
              AuthFlow: 'USER_PASSWORD_AUTH',
              AuthParameters: { USERNAME: 'developer', PASSWORD: 'LocalPass123!' },
            }),
          ),
        r => (r.AuthenticationResult?.IdToken ? works() : differs('no IdToken', 'yes')),
      ),
    ),
  )
  out.push(
    await p('Cognito wrong password refused', () =>
      expectRefused(
        'InitiateAuth',
        () =>
          new CognitoIdentityProviderClient({
            endpoint: `${base}/cognito-idp`,
            region,
            credentials: DEFAULT_KEY,
            maxAttempts: 1,
          }).send(
            new InitiateAuthCommand({
              ClientId: 'emulateclient',
              AuthFlow: 'USER_PASSWORD_AUTH',
              AuthParameters: { USERNAME: 'developer', PASSWORD: 'Wrong-Pass-9!' },
            }),
          ),
        { statuses: [400] }, // Cognito answers NotAuthorizedException with HTTP 400
      ),
    ),
  )
  return out
}
