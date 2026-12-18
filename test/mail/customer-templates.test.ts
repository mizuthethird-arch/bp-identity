import { describe, expect, it } from 'vitest';
import { renderCustomerAccountExists } from '../../src/mail/templates/customer-account-exists.js';
import { renderCustomerPasswordReset } from '../../src/mail/templates/customer-password-reset.js';

const LINK = 'https://customers.test/restablecer#token=abc';

describe('customer password reset mail', () => {
  it('writes the Spanish copy and carries the link once in the text body', () => {
    const mail = renderCustomerPasswordReset('es', LINK);

    expect(mail.subject).toBe('Restablece tu contraseña de Bar Praza');
    expect(mail.text.split(LINK)).toHaveLength(2);
    expect(mail.html).toContain(LINK);
    expect(mail.attachments).toHaveLength(1);
  });

  it('writes the Galician copy with the same link', () => {
    const mail = renderCustomerPasswordReset('gl', LINK);

    expect(mail.subject).toBe('Restablece o teu contrasinal de Bar Praza');
    expect(mail.text).toContain(LINK);
  });
});

describe('customer account exists mail', () => {
  it('tells the owner of the address that an account exists, in Spanish', () => {
    const mail = renderCustomerAccountExists('es', 'https://customers.test/auth/login');

    expect(mail.subject).toBe('Ya tienes una cuenta en Bar Praza');
    expect(mail.text).toContain('https://customers.test/auth/login');
  });

  it('tells the owner of the address that an account exists, in Galician', () => {
    const mail = renderCustomerAccountExists('gl', 'https://customers.test/auth/login');

    expect(mail.subject).toBe('Xa tes unha conta en Bar Praza');
    expect(mail.html).toContain('https://customers.test/auth/login');
  });
});
