/* 05 first credential: created empty, minted with a link and code, set in the person's own browser. */
export default (mount, kit) => {
  const alts = [
    'An admin, through the portal, has Kratos create an identity, and the identity holds no credentials.',
    'Kratos returns a link and a code from one request, and the admin hands both to the person\'s own browser in a conversation.',
    'A check sits under the portal: when the target is an admin the request is refused, and Kratos is never asked.',
    'The person redeems the code from their own browser, and the identity in Kratos now holds a password and a passkey; the admin created it empty and handed over a link and code minted together, and an admin target is refused.',
  ];
  const f = kit.sheet(kit.svg(mount, 'How the first credential arrives', alts[3]), 4);
  f.part(24, 48, 144, 64, 'admin', null, { at: [0, 0.4] });
  f.part(288, 48, 144, 64, 'portal', null, { at: [0, 0.4] });
  f.part(536, 48, 160, 64, 'Kratos', null, { at: [0, 0.4] });
  f.part(536, 160, 160, 64, 'identity', 'no credentials', { from: 1, until: 4 });
  f.part(536, 160, 160, 64, 'identity', 'password, passkey', { hot: true, from: 4 });
  f.part(24, 360, 192, 64, 'their own browser', null, { at: [1, 1.4] });
  f.part(264, 208, 192, 64, 'admin target: refused', 'Kratos never asked', { ghost: true, at: [2, 2.4] });
  f.flow([[168, 80], [288, 80]], { at: [0.3, 0.75] });
  f.flow([[432, 64], [536, 64]], { at: [0.3, 0.75] });
  f.note(484, 56, 'create', { anchor: 'middle', at: [0.65, 1] });
  f.flow([[664, 112], [664, 160]], { at: [0.3, 0.75] });
  f.flow([[536, 96], [432, 96]], { at: [1.3, 1.75], faint: true });
  f.note(440, 136, 'link + code, one request', { at: [1.65, 2] });
  f.flow([[96, 112], [96, 360]], { at: [1.3, 1.75] });
  f.note(104, 304, 'handed over in conversation', { at: [1.65, 2] });
  f.flow([[360, 112], [360, 144]], { at: [2.3, 2.75] });
  f.decide(360, 160, { r: 16, k: 3, at: [2.65, 3] });
  f.flow([[360, 176], [360, 208]], { at: [2.3, 2.75] });
  f.flow([[216, 392], [616, 392], [616, 224]], { at: [3.3, 3.75] });
  f.note(416, 384, 'redeems the code', { anchor: 'middle', at: [3.65, 4] });
  const h = kit.motion.handoff([f.s.lastElementChild]);
  return { n: 4, update: f.update, alts: alts, enter: h.enter, exit: h.exit };
};
