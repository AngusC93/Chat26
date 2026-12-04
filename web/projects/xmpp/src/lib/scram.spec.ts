import { describe, expect, it } from 'vitest';
import { ScramClient } from './scram';

describe('ScramClient', () => {
  // RFC 7677 §3.
  const serverFirst =
    'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096';

  it('matches the RFC 7677 SCRAM-SHA-256 example', async () => {
    const c = new ScramClient('SHA-256', 'user', 'pencil', 'rOprNGfwEbeRWgbNEkqO');
    expect(c.start()).toBe('n,,n=user,r=rOprNGfwEbeRWgbNEkqO');
    expect(await c.answer(serverFirst)).toBe(
      'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=',
    );
    expect(() => c.verify('v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=')).not.toThrow();
  });

  it('rejects a server that does not know the password', async () => {
    const c = new ScramClient('SHA-256', 'user', 'pencil', 'rOprNGfwEbeRWgbNEkqO');
    c.start();
    await c.answer(serverFirst);
    expect(() => c.verify('v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')).toThrow(/signature/);
    expect(() => c.verify('e=invalid-proof')).toThrow(/invalid-proof/);
  });

  it('rejects unsafe server-first messages', async () => {
    const answer = (sf: string) => {
      const c = new ScramClient('SHA-256', 'user', 'pencil', 'abc');
      c.start();
      return c.answer(sf);
    };
    await expect(answer('r=xyz,s=QUJD,i=4096')).rejects.toThrow(/nonce/); // not our nonce
    await expect(answer('r=abc,s=QUJD,i=4096')).rejects.toThrow(/nonce/); // server added nothing
    await expect(answer('r=abcd,s=QUJD,i=1')).rejects.toThrow(/iterations/); // downgrade
    await expect(answer('m=x,r=abcd,s=QUJD,i=4096')).rejects.toThrow(/extension/);
  });

  it('escapes = and , in the username', () => {
    expect(new ScramClient('SHA-1', 'a=b,c', 'p', 'n').start()).toBe('n,,n=a=3Db=2Cc,r=n');
  });
});
