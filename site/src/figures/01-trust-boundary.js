/* 01 trust boundary: the edge is all the network reaches; the admin listener has no route from it. */
export default (mount, kit) => {
  const alts = [
    'A browser reaches the edge on one hostname, where TLS ends, and the edge routes to three ports inside one trust domain: Kratos for self-service, Hydra for OAuth2 and OIDC, and the portal for everything else.',
    'The portal gains a second, admin listener that no edge route reaches, and from the portal alone two wires reach the admin APIs of Kratos and Hydra.',
    'A browser reaches only the edge, which routes to Kratos, the portal and Hydra inside one trust domain; the portal\'s admin listener has no route from the edge, the portal alone calls both admin APIs, and Kratos and Hydra each keep their own Postgres.',
  ];
  const f = kit.sheet(kit.svg(mount, 'What the network can reach', alts[2]), 3);
  f.zone(24, 120, 672, 376, 'one trust domain', { bound: true, at: [0, 0.4] });
  f.part(24, 32, 120, 48, 'browser', null, { at: [0, 0.4] });
  f.part(272, 32, 176, 48, 'edge', null, { at: [0, 0.4] });
  f.part(40, 200, 176, 64, 'Kratos', null, { at: [0, 0.4] });
  f.part(264, 200, 192, 64, 'portal', null, { at: [0, 0.4] });
  f.part(504, 200, 176, 64, 'Hydra', null, { at: [0, 0.4] });
  f.part(264, 264, 192, 64, 'admin listener', 'no route from the edge', { hot: true, at: [1, 1.4], apart: [0, 24] });
  f.part(40, 416, 176, 48, 'Kratos Postgres', null, { at: [2, 2.4] });
  f.part(504, 416, 176, 48, 'Hydra Postgres', null, { at: [2, 2.4] });
  f.flow([[144, 56], [272, 56]], { at: [0.3, 0.75] });
  f.flow([[360, 80], [360, 200]], { at: [0.3, 0.75] });
  f.flow([[304, 80], [304, 104], [200, 104], [200, 200]], { at: [0.3, 0.75] });
  f.flow([[416, 80], [416, 104], [520, 104], [520, 200]], { at: [0.3, 0.75] });
  f.flow([[264, 232], [240, 232], [240, 296], [128, 296], [128, 264]], { at: [1.3, 1.75] });
  f.flow([[456, 232], [480, 232], [480, 296], [592, 296], [592, 264]], { at: [1.3, 1.75] });
  f.flow([[72, 264], [72, 416]], { at: [2.3, 2.75] });
  f.flow([[648, 264], [648, 416]], { at: [2.3, 2.75] });
  f.note(464, 61, 'one hostname, TLS', { at: [0.65, 1], until: 3 });
  f.note(252, 98, 'self-service', { anchor: 'middle', at: [0.65, 1], until: 2 });
  f.note(468, 98, 'OAuth2, OIDC', { anchor: 'middle', at: [0.65, 1], until: 2 });
  f.note(368, 164, 'everything else', { at: [0.65, 1], until: 2 });
  f.note(184, 288, 'admin API', { anchor: 'middle', at: [1.65, 2] });
  f.note(536, 288, 'admin API', { anchor: 'middle', at: [1.65, 2] });
  const h = kit.motion.handoff([f.s.lastElementChild]);
  return { n: 3, update: f.update, alts: alts, enter: h.enter, exit: h.exit };
};
