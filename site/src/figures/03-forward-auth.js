/* 03 forward-auth: one sub-request decides the request before the app sees it. */
export default (mount, kit) => {
  const alts = [
    'A browser\'s request, carrying the session cookie, reaches the edge, which runs forward_auth first; the app, which speaks no OIDC, is dashed because nothing has been proxied.',
    'The edge sends a sub-request down to the portal, with the required group set by the edge\'s own config.',
    'The portal asks Kratos twice, whoami for the session and the admin API for the groups, then applies one gate: active, every group canonical, a member.',
    'The portal\'s answer returns to the edge as a status: 200 proxies the request to the app with the identity id and username headers set, 401 sends the browser to sign in, 403 shows a denial and 503 says sign-in is unavailable.',
  ];
  const f = kit.sheet(kit.svg(mount, 'The request path for an app with no OIDC', alts[3]), 4);
  f.part(24, 48, 112, 64, 'browser', null, { at: [0, 0.4] });
  f.part(248, 48, 176, 64, 'edge', 'forward_auth', { at: [0, 0.4] });
  f.part(544, 48, 152, 64, 'app', 'no OIDC', { ghost: true, until: 4 });
  f.part(248, 200, 176, 64, 'portal', null, { at: [1, 1.4] });
  f.part(584, 200, 112, 64, 'Kratos', null, { at: [2, 2.4] });
  f.part(544, 48, 152, 64, 'app', 'id + username headers', { from: 4 });
  f.part(24, 304, 176, 48, '401 sign in', null, { ghost: true, at: [3, 3.4] });
  f.part(24, 368, 176, 48, '403 denied', null, { ghost: true, at: [3, 3.4] });
  f.part(24, 432, 176, 48, '503 unavailable', null, { ghost: true, at: [3, 3.4] });
  f.flow([[136, 80], [248, 80]], { at: [0.3, 0.75] });
  f.note(192, 72, 'cookie', { anchor: 'middle', at: [0.65, 1], until: 4 });
  f.flow([[304, 112], [304, 200]], { at: [1.3, 1.75] });
  f.note(312, 160, '?group= set by edge config', { at: [1.65, 2], until: 4 });
  f.flow([[424, 216], [584, 216]], { at: [2.3, 2.75] });
  f.note(504, 210, 'whoami: session', { anchor: 'middle', at: [2.65, 3], until: 4 });
  f.flow([[424, 248], [584, 248]], { at: [2.3, 2.75] });
  f.note(504, 242, 'admin API: groups', { anchor: 'middle', at: [2.65, 3], until: 4 });
  f.flow([[336, 264], [336, 288]], { at: [2.3, 2.75], until: 4 });
  f.decide(336, 304, { r: 16, k: 3, at: [2.65, 3], until: 4 });
  f.note(360, 309, 'active, canonical, member', { at: [2.65, 3], until: 4 });
  f.flow([[368, 200], [368, 112]], { at: [3.3, 3.75], faint: true });
  f.flow([[424, 80], [544, 80]], { at: [3.3, 3.75] });
  f.note(484, 72, '200', { anchor: 'middle', at: [3.65, 4] });
  f.flow([[264, 112], [264, 144], [112, 144], [112, 304]], { at: [3.3, 3.75], faint: true });
  const h = kit.motion.handoff([f.s.lastElementChild]);
  return { n: 4, update: f.update, alts: alts, enter: h.enter, exit: h.exit };
};
