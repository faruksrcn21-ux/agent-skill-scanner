// T-D3: only public addresses may be connected to.
import { describe, expect, it } from 'vitest';
import { isPublicAddress } from '../../src/fetch/address.ts';

describe('isPublicAddress', () => {
  it.each([
    '0.0.0.0',
    '10.1.2.3',
    '100.64.0.1',
    '127.0.0.1',
    '127.255.255.254',
    '169.254.169.254',
    '172.16.0.1',
    '172.31.255.255',
    '192.0.0.8',
    '192.0.2.1',
    '192.168.1.1',
    '198.18.0.1',
    '198.51.100.7',
    '203.0.113.9',
    '224.0.0.1',
    '255.255.255.255',
    '::',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:10.0.0.1',
    '64:ff9b::a00:1',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    'fec0::1',
    'ff02::1',
    '2001:db8::1',
    '2001:0:4136:e378::1',
    '2002:a00:1::1',
    '3fff::1',
    'localhost',
    'registry.npmjs.org',
    '',
  ])('refuses %s', (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it.each(['104.16.1.1', '151.101.0.223', '8.8.8.8', '172.32.0.1', '100.128.0.1', '2606:4700::6810:1', '2a04:4e42::223'])(
    'accepts public address %s (negative)',
    (address) => {
      expect(isPublicAddress(address)).toBe(true);
    },
  );
});
