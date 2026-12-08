import { describe, expect, it } from 'vitest';
import { ScramClient, ssdpHash } from './scram';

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

  it('computes the XEP-0474 example hash', async () => {
    expect(
      await ssdpHash('SHA-1', {
        mechanisms: ['SCRAM-SHA-1-PLUS', 'SCRAM-SHA-1'],
        channelBindings: ['tls-server-end-point', 'tls-exporter'],
      }),
    ).toBe('G6k/rBLDqgOhRRaCuuatSDFkJ08=');
  });

  it('refuses a server-first whose downgrade hash does not match what was offered', async () => {
    const offered = { mechanisms: ['SCRAM-SHA-256'] };
    const good = await ssdpHash('SHA-256', offered);
    const ok = new ScramClient('SHA-256', 'user', 'pencil', 'rOprNGfwEbeRWgbNEkqO', offered);
    ok.start();
    await expect(ok.answer(`${serverFirst},h=${good}`)).resolves.toMatch(/^c=/);
    // A man in the middle removed SCRAM-SHA-512 from the list the client saw.
    const real = await ssdpHash('SHA-256', { mechanisms: ['SCRAM-SHA-256', 'SCRAM-SHA-512'] });
    const bad = new ScramClient('SHA-256', 'user', 'pencil', 'rOprNGfwEbeRWgbNEkqO', offered);
    bad.start();
    await expect(bad.answer(`${serverFirst},h=${real}`)).rejects.toThrow(/XEP-0474/);
  });
});
