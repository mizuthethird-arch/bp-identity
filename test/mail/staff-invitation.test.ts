import { describe, expect, it } from 'vitest';
import { renderStaffInvitation } from '../../src/mail/templates/staff-invitation.js';

const LINK = 'http://127.0.0.1:5283/auth/invite#token=abc_DEF-123';

describe('staff invitation email', () => {
  it('uses the Spanish subject, button and expiry copy', () => {
    const mail = renderStaffInvitation('es', LINK);
    expect(mail.subject).toBe('Te han invitado al equipo de Bar Praza');
    expect(mail.html).toContain('Crear mi acceso');
    expect(mail.html).toContain('Caduca en 48 horas y solo se puede usar una vez.');
  });

  it('points the button and the plain-text part at the invitation link', () => {
    const mail = renderStaffInvitation('es', LINK);
    expect(mail.html).toContain(`href="${LINK}"`);
    expect(mail.text).toContain(LINK);
  });

  it('uses Galician copy when asked', () => {
    const mail = renderStaffInvitation('gl', LINK);
    expect(mail.subject).toBe('Convidáronte ao equipo de Bar Praza');
    expect(mail.html).toContain('Crear o meu acceso');
  });

  it('attaches the logo inline', () => {
    expect(renderStaffInvitation('es', LINK).attachments.map((a) => a.cid)).toEqual(['praza-logo']);
  });
});
