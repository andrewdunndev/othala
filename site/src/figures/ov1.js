/* ov1: Othala at a glance, one whole sheet with no steps. */
import { sheet } from '@dunn.dev/reference/folio/sheet.js';

export default (mount, kit) => {
  const alt = 'Admins manage people over the internal network, through the portal admin listener, and the portal is the only caller of the admin APIs. Members reach every app through the edge. An app that speaks OIDC redirects them to Hydra, which hands login and consent to the portal; the portal checks the session with Kratos, and Hydra returns an id_token with claims. For an app without OIDC the edge asks the portal to allow or deny, and proxies only if allowed. The portal, Kratos and Hydra share one trust domain.';
  const f = sheet(kit.svg(mount, 'Othala at a glance', alt));
  f.zone(344, 24, 352, 232, 'one trust domain', { bound: true });
  f.part(24, 72, 136, 48, 'admins');
  f.part(24, 232, 136, 48, 'members');
  f.part(208, 232, 112, 48, 'edge');
  f.part(368, 120, 128, 64, 'portal', null, { hot: true });
  f.part(544, 56, 128, 48, 'Kratos');
  f.part(544, 176, 128, 48, 'Hydra');
  f.part(376, 368, 136, 48, 'OIDC apps');
  f.part(536, 368, 160, 48, 'forward-auth apps');
  f.flow([[160, 96], [336, 96], [336, 136], [368, 136]]); f.note(176, 88, 'admin listener');
  f.note(376, 92, 'the only caller of');
  f.note(376, 108, 'the admin APIs');
  f.flow([[160, 256], [208, 256]]);
  f.flow([[304, 232], [304, 152], [368, 152]]); f.note(296, 208, 'allow or deny?', { anchor: 'end' });
  f.flow([[496, 136], [520, 136], [520, 80], [544, 80]]);
  f.flow([[544, 200], [432, 200], [432, 184]]);
  f.flow([[264, 280], [264, 392], [376, 392]]);
  f.flow([[232, 280], [232, 464], [616, 464], [616, 416]]); f.note(424, 456, 'if allowed', { anchor: 'middle' });
  f.flow([[424, 368], [424, 296], [584, 296], [584, 224]]); f.note(432, 288, 'redirect');
  f.flow([[632, 224], [632, 328], [488, 328], [488, 368]], { faint: true }); f.note(496, 348, 'id_token, claims');
  return { n: 0, update: f.update, alt: alt };
};
