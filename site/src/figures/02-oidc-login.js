/* 02 oidc login: four lifelines, one message per arrow; messages live two steps so the step before stays in view. */
export default (mount, kit) => {
  const alts = [
    'Four lifelines stand: browser, Hydra, portal and Kratos. Sent by Grafana, the browser asks Hydra to authorize.',
    'Hydra opens a login challenge on the portal, the portal finds no session and sends the browser to sign in, and the browser runs the passkey ceremony with Kratos.',
    'Kratos returns a session cookie, the browser comes back to the same challenge, and the portal gates the identity and accepts the login at Hydra.',
    'Hydra opens a consent challenge, the portal gates again, and it accepts with the person\'s groups mapped to claims.',
    'Hydra sends the browser back with a code for Grafana, and Grafana trades the code for tokens, server to server, below the consent exchange of the step before.',
  ];
  const f = kit.sheet(kit.svg(mount, 'How a login becomes a token', alts[4]), 5);
  f.part(24, 24, 144, 40, 'browser', null, { at: [0, 0.4] });
  f.line(96, 64, 96, 496, 'centerline', { at: [0, 0.4] });
  f.part(200, 24, 144, 40, 'Hydra', null, { at: [0, 0.4] });
  f.line(272, 64, 272, 496, 'centerline', { at: [0, 0.4] });
  f.part(376, 24, 144, 40, 'portal', null, { at: [0, 0.4] });
  f.line(448, 64, 448, 496, 'centerline', { at: [0, 0.4] });
  f.part(552, 24, 144, 40, 'Kratos', null, { at: [0, 0.4] });
  f.line(624, 64, 624, 496, 'centerline', { at: [0, 0.4] });
  f.flow([[96, 96], [272, 96]], { at: [0.3, 0.75], until: 3 }); f.note(184, 88, 'Grafana: authorize', { anchor: 'middle', at: [0.65, 1], until: 3 });
  f.flow([[272, 128], [448, 128]], { at: [1.3, 1.75], until: 4 }); f.note(360, 120, 'login challenge', { anchor: 'middle', at: [1.65, 2], until: 4 });
  f.flow([[448, 160], [96, 160]], { at: [1.3, 1.75], until: 4, faint: true }); f.note(360, 152, 'no session: sign in', { anchor: 'middle', at: [1.65, 2], until: 4 });
  f.flow([[96, 192], [624, 192]], { at: [1.3, 1.75], until: 4 }); f.note(536, 184, 'passkey ceremony', { anchor: 'middle', at: [1.65, 2], until: 4 });
  f.flow([[624, 224], [96, 224]], { at: [2.3, 2.75], until: 5, faint: true }); f.note(536, 216, 'session cookie', { anchor: 'middle', at: [2.65, 3], until: 5 });
  f.flow([[96, 256], [448, 256]], { at: [2.3, 2.75], until: 5 }); f.note(360, 248, 'challenge, again', { anchor: 'middle', at: [2.65, 3], until: 5 });
  f.decide(448, 280, { r: 12, k: 3, at: [2.65, 3], until: 5 }); f.note(468, 285, 'gate', { at: [2.65, 3], until: 5 });
  f.flow([[448, 304], [272, 304]], { at: [2.3, 2.75], until: 5 }); f.note(360, 296, 'accept login', { anchor: 'middle', at: [2.65, 3], until: 5 });
  f.flow([[272, 336], [448, 336]], { at: [3.3, 3.75] }); f.note(360, 328, 'consent challenge', { anchor: 'middle', at: [3.65, 4] });
  f.decide(448, 360, { r: 12, k: 4, at: [3.65, 4] }); f.note(468, 365, 'gate again', { at: [3.65, 4] });
  f.flow([[448, 384], [272, 384]], { at: [3.3, 3.75] }); f.note(360, 376, 'groups → claims', { anchor: 'middle', at: [3.65, 4] });
  f.flow([[272, 416], [96, 416]], { at: [4.3, 4.75], faint: true }); f.note(184, 408, 'code for Grafana', { anchor: 'middle', at: [4.65, 5] });
  f.part(168, 440, 208, 40, 'Grafana: code → tokens', null, { hot: true, at: [4, 4.4] });
  const h = kit.motion.handoff([f.s.lastElementChild]);
  return { n: 5, update: f.update, alts: alts, enter: h.enter, exit: h.exit };
};
