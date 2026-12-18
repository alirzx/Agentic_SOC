import { describe, expect, it } from 'vitest';

import { mitreCatalogTechniqueName } from './mitreCatalog';

describe('mitreCatalogTechniqueName', () => {
  it('uses the canonical database/catalog name first', () => {
    expect(mitreCatalogTechniqueName('T1558.003', [
      {
        domain: 'enterprise-attack',
        external_id: 'T1558.003',
        stix_id: 'attack-pattern--kerb',
        name: 'Kerberoasting',
        is_subtechnique: true,
        platforms: ['Windows'],
        data_sources: [],
        deprecated: false,
        revoked: false,
        tactics: [],
      },
    ])).toBe('Kerberoasting');
  });

  it('falls back to the curated name or ID while database data loads', () => {
    expect(mitreCatalogTechniqueName('T1003.001', [])).toBe('LSASS Memory');
    expect(mitreCatalogTechniqueName('T9999.999', [])).toBe('T9999.999');
  });
});
