import { describe, expect, it } from 'vitest';
import { renderStaffMagicLink } from '../../src/mail/templates/staff-magic-link.js';

const CODE = '482917';

/** The six digits in the order they appear in the HTML code cells. */
function digitsInHtml(html: string): string {
  return [...html.matchAll(/class="code-digit"[^>]*>(\d)</g)].map((m) => m[1]).join('');
}

describe('staff magic-link email, Spanish', () => {
  const mail = renderStaffMagicLink('es', CODE);

  it('uses the design subject', () => {
    expect(mail.subject).toBe('Tu código para entrar a Bar Praza');
  });

  it('shows the heading, the expiry and the internal-use footer', () => {
    expect(mail.html).toContain('Tu código de acceso');
    expect(mail.html).toContain(
      'Introduce este código en la pantalla de acceso. Caduca en 15 minutos.',
    );
    expect(mail.html).toContain('Uso interno. Si no tienes acceso, pide ayuda a tu responsable.');
    expect(mail.html).toContain('Si no has pedido este código, ignora este correo.');
  });

  it('puts each digit of the code in its own cell, in order', () => {
    expect(digitsInHtml(mail.html)).toBe(CODE);
    expect([...mail.html.matchAll(/class="code-digit"/g)]).toHaveLength(6);
  });

  it('carries no link and no button, in either part', () => {
    expect(mail.html).not.toMatch(/<a\b/i);
    expect(mail.html).not.toContain('http');
    expect(mail.text).not.toContain('http');
    expect(mail.html).not.toContain('Entrar en Bar Praza');
  });

  it('keeps the code in the plain-text part', () => {
    expect(mail.text).toContain('Tu código: 482 917');
  });

  it('shows the logo from the inline attachment only, never from a URL', () => {
    const sources = [...mail.html.matchAll(/<img\b[^>]*\bsrc="([^"]*)"/gi)].map((m) => m[1]);
    expect(sources).toEqual(['cid:praza-logo']);
  });

  it('attaches the logo inline as a PNG under the content id it references', () => {
    expect(mail.attachments).toHaveLength(1);
    const [logo] = mail.attachments;
    expect(logo).toMatchObject({ cid: 'praza-logo', contentType: 'image/png' });
    expect(logo?.content.subarray(0, 8)).toEqual(
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    );
  });
});

describe('staff magic-link email, Galician', () => {
  const mail = renderStaffMagicLink('gl', CODE);

  it('uses the Galician subject', () => {
    expect(mail.subject).toBe('O teu código para entrar en Bar Praza');
  });

  it('shows the Galician heading and footer', () => {
    expect(mail.html).toContain('O teu código de acceso');
    expect(mail.html).toContain('Uso interno. Se non tes acceso, pide axuda ao teu responsable.');
  });

  it('puts each digit of the code in its own cell, in order', () => {
    expect(digitsInHtml(mail.html)).toBe(CODE);
  });

  it('carries no link in either part', () => {
    expect(mail.html).not.toMatch(/<a\b/i);
    expect(mail.text).not.toContain('http');
  });

  it('attaches the same logo', () => {
    expect(mail.attachments.map((a) => a.cid)).toEqual(['praza-logo']);
  });

  it('keeps the code in the plain-text part', () => {
    expect(mail.text).toContain('O teu código: 482 917');
  });
});
