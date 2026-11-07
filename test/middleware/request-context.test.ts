import { describe, expect, it } from 'vitest';
import express from 'express';
import request from 'supertest';
import {
  MAX_USER_AGENT_LENGTH,
  hashIp,
  parseUserAgent,
  requestContext,
} from '../../src/middleware/request-context.js';

describe('hashIp', () => {
  it('returns a 32-byte SHA-256 digest', () => {
    const hash = hashIp('203.0.113.7');
    expect(Buffer.isBuffer(hash)).toBe(true);
    expect(hash?.length).toBe(32);
  });

  it('is deterministic for the same IP', () => {
    expect(hashIp('198.51.100.2')).toEqual(hashIp('198.51.100.2'));
  });

  it('differs for different IPs', () => {
    expect(hashIp('198.51.100.2')).not.toEqual(hashIp('198.51.100.3'));
  });

  it('hashes the trimmed IP', () => {
    expect(hashIp('  203.0.113.7  ')).toEqual(hashIp('203.0.113.7'));
  });

  it('does not embed the raw IP in the output', () => {
    const hash = hashIp('203.0.113.7');
    expect(hash?.toString('utf8')).not.toContain('203.0.113.7');
  });

  it('returns null for undefined, empty, and whitespace-only input', () => {
    expect(hashIp(undefined)).toBeNull();
    expect(hashIp('')).toBeNull();
    expect(hashIp('   \t ')).toBeNull();
  });
});

describe('parseUserAgent', () => {
  it('returns the first value when given an array', () => {
    expect(parseUserAgent(['agent-one', 'agent-two'])).toBe('agent-one');
  });

  it('trims surrounding whitespace', () => {
    expect(parseUserAgent('  Mozilla/5.0  ')).toBe('Mozilla/5.0');
  });

  it('removes control characters', () => {
    expect(parseUserAgent('Moz\x00illa\x07/5.0\r\n\x7f')).toBe('Mozilla/5.0');
  });

  it('keeps non-ASCII printable characters', () => {
    expect(parseUserAgent('Agente-ñ 😀')).toBe('Agente-ñ 😀');
  });

  it('truncates to MAX_USER_AGENT_LENGTH', () => {
    const long = 'a'.repeat(MAX_USER_AGENT_LENGTH + 100);
    const result = parseUserAgent(long);
    expect(result?.length).toBe(MAX_USER_AGENT_LENGTH);
    expect(MAX_USER_AGENT_LENGTH).toBe(512);
  });

  it('does not leave a lone high surrogate at the truncation point', () => {
    const value = 'a'.repeat(MAX_USER_AGENT_LENGTH - 1) + '😀';
    const result = parseUserAgent(value);
    expect(result).toBe('a'.repeat(MAX_USER_AGENT_LENGTH - 1));
  });

  it('returns null for undefined, empty, and control-only input', () => {
    expect(parseUserAgent(undefined)).toBeNull();
    expect(parseUserAgent('')).toBeNull();
    expect(parseUserAgent('\x00\x01  ')).toBeNull();
    expect(parseUserAgent([])).toBeNull();
  });
});

describe('requestContext middleware', () => {
  function buildApp(): express.Express {
    const app = express();
    app.set('trust proxy', 1);
    app.use(requestContext());
    app.get('/ctx', (req, res) => {
      const ctx = req.context;
      res.json({
        ipHashLength: ctx?.ipHash?.length ?? null,
        userAgent: ctx?.userAgent ?? null,
      });
    });
    return app;
  }

  it('sets a 32-byte ipHash and the user agent from the header', async () => {
    const response = await request(buildApp()).get('/ctx').set('User-Agent', 'TestAgent/1.0');

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ ipHashLength: 32, userAgent: 'TestAgent/1.0' });
  });

  it('sets userAgent to null when the header is missing', async () => {
    const app = express();
    app.use(requestContext());
    app.get('/ctx', (req, res) => {
      res.json({ present: req.context !== undefined, userAgent: req.context?.userAgent ?? null });
    });

    const response = await request(app).get('/ctx').unset('User-Agent');
    expect(response.body).toEqual({ present: true, userAgent: null });
  });

  it('attaches ipHash computed from req.ip', async () => {
    const app = express();
    app.set('trust proxy', 1);
    app.use(requestContext());
    app.get('/ctx', (req, res) => {
      res.json({ ipHash: req.context?.ipHash?.toString('hex') ?? null });
    });

    const response = await request(app).get('/ctx').set('X-Forwarded-For', '203.0.113.9');
    const expected = hashIp('203.0.113.9')?.toString('hex');
    expect(response.body).toEqual({ ipHash: expected });
  });
});
