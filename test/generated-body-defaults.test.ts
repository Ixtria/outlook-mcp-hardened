import { describe, expect, it } from 'vitest';

if (!globalThis.File) (globalThis as { File?: unknown }).File = Blob;

// HARDENED (#53): runs against the REAL generated client, not a mock. zod 4
// applies `.default()` under `.partial()`, which used to inject
// SaveToSentItems/SendResponse=false into Graph request bodies.
const { api } = await import('../src/generated/client.js');

function bodySchema(alias: string) {
  const endpoint = api.endpoints.find((e) => e.alias === alias);
  const body = endpoint?.parameters?.find((p) => p.type === 'Body');
  if (!body) throw new Error(`no body schema for ${alias}`);
  return body.schema;
}

describe('generated body schemas add no key the caller did not send', () => {
  it.each([
    ['send-mail', { Message: { subject: 's' } }],
    ['accept-calendar-event', { Comment: 'ok' }],
    ['decline-calendar-event', { Comment: 'no' }],
    ['tentatively-accept-calendar-event', { Comment: 'maybe' }],
  ])('%s', (alias, input) => {
    expect(bodySchema(alias).parse(input)).toEqual(input);
  });
});
