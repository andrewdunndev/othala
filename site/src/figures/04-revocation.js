/* 04 revocation: one fan-out cuts Kratos and Hydra sessions in a fixed order, never credentials. */
export default (mount, kit) => {
  const alts = [
    'Hydra tells the login handler it remembers the subject, and the handler asks Kratos for a live session with the same identity: a match honours the skip, no session means signing in, and someone else\'s session makes Hydra forget.',
    'The login handler gives way to revokeSubject, and three triggers feed it: admin force-logout, sign out everywhere and deactivate.',
    'revokeSubject cuts in a fixed order: Kratos sessions first, then Hydra\'s login sessions, then its consent sessions; a deactivation marks the identity inactive before any of them.',
    'Three triggers feed revokeSubject, which cuts Kratos sessions, Hydra login sessions and Hydra consent sessions in order, while the credentials held in Kratos are not touched.',
  ];
  const f = kit.sheet(kit.svg(mount, 'Hydra remembers, Kratos authenticates', alts[3]), 4);
  f.part(504, 64, 192, 64, 'Kratos', null, { at: [0, 0.4] });
  f.part(504, 360, 192, 64, 'Hydra', null, { at: [0, 0.4] });
  f.part(504, 128, 192, 64, 'credentials', 'not touched', { at: [3, 3.4] });
  f.part(264, 208, 192, 64, 'login handler', null, { from: 1, until: 2 });
  f.part(264, 208, 192, 64, 'revokeSubject', null, { hot: true, from: 2 });
  f.part(24, 152, 208, 48, 'match: skip honoured', null, { from: 1, until: 2 });
  f.part(24, 216, 208, 48, 'no session: sign in', null, { ghost: true, from: 1, until: 2 });
  f.part(24, 280, 208, 48, 'someone else: forget', null, { ghost: true, from: 1, until: 2 });
  f.part(24, 152, 208, 48, 'admin force-logout', null, { from: 2 });
  f.part(24, 216, 208, 48, 'sign out everywhere', null, { from: 2 });
  f.part(24, 280, 208, 48, 'deactivate', null, { from: 2 });
  f.flow([[504, 392], [360, 392], [360, 272]], { at: [0.3, 0.75], until: 2 });
  f.note(368, 336, 'skip: Hydra remembers', { at: [0.65, 1], until: 2 });
  f.flow([[360, 208], [360, 96], [504, 96]], { at: [0.3, 0.75], until: 2 });
  f.note(368, 160, 'live session, same id?', { at: [0.65, 1], until: 2 });
  f.flow([[264, 224], [248, 224], [248, 176], [232, 176]], { at: [0.3, 0.75], until: 2 });
  f.flow([[264, 240], [232, 240]], { at: [0.3, 0.75], until: 2 });
  f.flow([[264, 256], [248, 256], [248, 304], [232, 304]], { at: [0.3, 0.75], until: 2 });
  f.flow([[232, 176], [248, 176], [248, 224], [264, 224]], { at: [1.3, 1.75] });
  f.flow([[232, 240], [264, 240]], { at: [1.3, 1.75] });
  f.flow([[232, 304], [248, 304], [248, 256], [264, 256]], { at: [1.3, 1.75] });
  f.flow([[360, 208], [360, 96], [504, 96]], { at: [2.3, 2.75] });
  f.note(432, 88, '1 sessions', { anchor: 'middle', at: [2.65, 3] });
  f.flow([[392, 272], [392, 376], [504, 376]], { at: [2.3, 2.75] });
  f.note(400, 328, '2 login sessions', { at: [2.65, 3] });
  f.flow([[328, 272], [328, 408], [504, 408]], { at: [2.3, 2.75] });
  f.note(336, 432, '3 consent sessions', { at: [2.65, 3] });
  f.note(24, 360, 'deactivate: inactive first', { at: [2.65, 3] });
  const h = kit.motion.handoff([f.s.lastElementChild]);
  return { n: 4, update: f.update, alts: alts, enter: h.enter, exit: h.exit };
};
