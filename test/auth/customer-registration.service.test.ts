import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import type { SessionService } from '../../src/auth/session.service.js';
import {
  createCustomerRegistrationService,
  type RegisterInput,
} from '../../src/auth/customer-registration.service.js';
import {
  findActiveUserByEmail,
  insertCustomerUser,
} from '../../src/auth/repositories/user.repository.js';

vi.mock('../../src/auth/repositories/user.repository.js', () => ({
  findActiveUserByEmail: vi.fn(),
  insertCustomerUser: vi.fn(),
}));

const EMAIL = 'ana@example.com';
const NEW_ID = '29573047-daaf-11f1-a915-f2a356fa560e';

const input: RegisterInput = {
  email: EMAIL,
  password: 'Str0ng!Pass#1',
  displayName: 'Ana',
  consents: { terms: true },
  locale: 'gl',
  ipHash: null,
  userAgent: null,
};

const sent: MailMessage[] = [];
const mailer: Mailer = {
  send: (message) => {
    sent.push(message);
    return Promise.resolve();
  },
};

const connection = {
  beginTransaction: vi.fn(() => Promise.resolve()),
  commit: vi.fn(() => Promise.resolve()),
  rollback: vi.fn(() => Promise.resolve()),
  release: vi.fn(),
  execute: vi.fn(() => Promise.resolve([{ affectedRows: 1 }, []])),
  query: vi.fn(() => Promise.resolve([[], []])),
};
const pool = { getConnection: vi.fn(() => Promise.resolve(connection)) } as unknown as DbPool;

const create = vi.fn(() => Promise.resolve({ sessionId: 'session-1', expiresAt: new Date() }));
const sessions = { create } as unknown as SessionService;

function service(): ReturnType<typeof createCustomerRegistrationService> {
  return createCustomerRegistrationService({
    pool,
    mailer,
    sessions,
    venueId: 'venue-1',
    customerUrl: 'https://customers.test/',
    newId: () => NEW_ID,
  });
}

beforeEach(() => {
  sent.length = 0;
  vi.clearAllMocks();
});

describe('customer registration service', () => {
  it('answers weak_password without touching the database', async () => {
    const result = await service().register({ ...input, password: 'short' });

    expect(result).toEqual({ outcome: 'weak_password', problems: ['too_short'] });
    expect(findActiveUserByEmail).not.toHaveBeenCalled();
  });

  it('mails the owner and creates nothing when the email already has an account', async () => {
    vi.mocked(findActiveUserByEmail).mockResolvedValue({
      id: 'existing',
      email: EMAIL,
      passwordHash: null,
      displayName: 'Ana',
      isLocked: false,
      kind: 'customer',
      locale: 'gl',
    });

    const result = await service().register(input);

    expect(result).toEqual({
      outcome: 'known',
      account: { id: NEW_ID, email: EMAIL, displayName: 'Ana', locale: 'gl' },
    });
    expect(sent.map((message) => message.to)).toEqual([EMAIL]);
    expect(sent[0]).toMatchObject({
      template: 'customer_account_exists',
      variables: { link: 'https://customers.test/auth/login' },
    });
    expect(create).not.toHaveBeenCalled();
  });

  it('answers the known outcome when a racing registration took the email first', async () => {
    vi.mocked(findActiveUserByEmail).mockResolvedValue(null);
    vi.mocked(insertCustomerUser).mockResolvedValue(false);

    const result = await service().register(input);

    expect(result.outcome).toBe('known');
    expect(sent).toHaveLength(1);
    expect(create).not.toHaveBeenCalled();
  });

  it('creates the account and its session when the email is free', async () => {
    vi.mocked(findActiveUserByEmail).mockResolvedValue(null);
    vi.mocked(insertCustomerUser).mockResolvedValue(true);

    const result = await service().register(input);

    expect(result).toEqual({
      outcome: 'created',
      account: { id: NEW_ID, email: EMAIL, displayName: 'Ana', locale: 'gl' },
      sessionId: 'session-1',
    });
    expect(sent).toHaveLength(0);
    const [, params] = connection.query.mock.calls[0] as unknown as [string, unknown[]];
    expect(JSON.parse(String(params[2])) as unknown).toMatchObject({
      type: 'customer.registered',
      data: { user_id: NEW_ID, venue_id: 'venue-1', email: EMAIL, consents: '{"terms":true}' },
    });
  });
});
