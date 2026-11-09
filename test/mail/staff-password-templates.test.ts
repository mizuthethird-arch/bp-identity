import { describe, expect, it } from 'vitest';
import { renderStaffPasswordChanged } from '../../src/mail/templates/staff-password-changed.js';
import { renderStaffPasswordReset } from '../../src/mail/templates/staff-password-reset.js';

const LINK = 'http://127.0.0.1:5283/auth/reset#token=abc_DEF-123';

describe('staff password reset email', () => {
  it('uses the Spanish subject, button and expiry copy', () => {
    const mail = renderStaffPasswordReset('es', LINK);
    expect(mail.subject).toBe('Restablece tu contraseña de Bar Praza');
    expect(mail.html).toContain('Crear contraseña nueva');
    expect(mail.html).toContain('Caduca en 30 minutos. Si no lo pediste, ignora este correo.');
  });

  it('points the button and the plain-text part at the reset link', () => {
    const mail = renderStaffPasswordReset('es', LINK);
    expect(mail.html).toContain(`href="${LINK}"`);
    expect(mail.text).toContain(LINK);
  });

  it('uses Galician copy when asked', () => {
    const mail = renderStaffPasswordReset('gl', LINK);
    expect(mail.subject).toBe('Restablece o teu contrasinal de Bar Praza');
    expect(mail.html).toContain('Crear contrasinal novo');
  });

  it('escapes the link in the HTML attribute', () => {
    const mail = renderStaffPasswordReset('es', 'https://x.test/?a="b"&c=<d>');
    expect(mail.html).toContain('href="https://x.test/?a=&quot;b&quot;&amp;c=&lt;d&gt;"');
  });

  it('attaches the logo inline', () => {
    expect(renderStaffPasswordReset('es', LINK).attachments.map((a) => a.cid)).toEqual([
      'praza-logo',
    ]);
  });
});

describe('staff password changed notice', () => {
  it('states the change and asks to tell the person in charge, with no link', () => {
    const mail = renderStaffPasswordChanged('es');
    expect(mail.subject).toBe('Tu contraseña de Bar Praza se ha cambiado');
    expect(mail.text).toContain(
      'Tu contraseña del panel se ha cambiado. Si no fuiste tú, avisa al encargado.',
    );
    expect(mail.html).not.toMatch(/<a\b/i);
    expect(mail.text).not.toContain('http');
  });

  it('uses Galician copy when asked', () => {
    const mail = renderStaffPasswordChanged('gl');
    expect(mail.subject).toBe('O teu contrasinal de Bar Praza cambiou');
    expect(mail.text).toContain('avisa ao encargado');
  });
});
