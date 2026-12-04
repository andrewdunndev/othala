// Invariant: consent.api_keys is only for a dedicated confidential client: a client secret, no redirect_uris, an oidc: block.

import { describe, it, expect } from 'vitest';
import { parseManifest, validateClients } from './manifests';

const yaml = (oidc: string, extra = '') =>
  `presentation:\n  access: [keys-access]\noidc:\n  client_id: keysvc\n  audience: ['https://keys.example.test']\n  scope: groups\n${oidc}consent:\n  api_keys: true\n${extra}`;
const errors = (text: string) => validateClients([parseManifest(text, 'keysvc.yaml')]).filter((e) => e.includes('api_keys'));

describe('consent.api_keys lint', () => {
  it('accepts a confidential client with no redirect_uris', () => {
    expect(errors(yaml('  grant_types: [client_credentials]\n  token_endpoint_auth_method: client_secret_basic\n'))).toEqual([]);
  });
  it('rejects a public client, a user-facing client with redirect_uris, and a presentation-only tile', () => {
    expect(errors(yaml('  token_endpoint_auth_method: none\n'))).toHaveLength(1);
    expect(errors(yaml('  redirect_uris: [\'https://keys.example.test/cb\']\n'))).toHaveLength(1);
    expect(errors('presentation:\n  access: [keys-access]\nconsent:\n  api_keys: true\n')).toHaveLength(1);
  });
  it('rejects a key client that declares any grant but client_credentials', () => {
    const base = '  token_endpoint_auth_method: client_secret_basic\n';
    expect(errors(yaml(`  grant_types: [authorization_code]\n${base}`))).toHaveLength(1);
    expect(errors(yaml(`  grant_types: [client_credentials, refresh_token]\n${base}`))).toHaveLength(1);
    expect(errors(yaml(base))).toEqual([]);
  });
  it('rejects api_keys together with skip_access_check, which binds no group', () => {
    const ok = 'presentation:\n  access: [keys-access]\noidc:\n  client_id: keysvc\n  audience: [\'https://keys.example.test\']\n  scope: groups\n  grant_types: [client_credentials]\n  token_endpoint_auth_method: client_secret_basic\nconsent:\n  api_keys: true\n  skip_access_check: true\n';
    expect(errors(ok)).toHaveLength(1);
  });
  it('is off unless set', () => {
    expect(parseManifest(yaml('').replace('  api_keys: true\n', '  skip_step_up: false\n'), 'keysvc.yaml').apiKeys).toBe(false);
  });
});
