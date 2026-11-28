/* 06 group binding: the identity holds, the manifest binds, the code decides. */
export default (mount, kit) => {
  const alts = [
    'The identity holds two groups, audiobookshelf-access and audiobookshelf-admin, in metadata_admin.groups.',
    'The manifest binds them: the access group reaches both the entry binding, presentation.access, and the role binding, consent.group_role_map, and the admin group reaches the role binding only.',
    'The identity holds two groups, the manifest binds one to entry and both to role, and the code decides: the entry binding admits, the role resolves to admin, and the admin group alone gives no entry.',
  ];
  const f = kit.sheet(kit.svg(mount, 'What a group does', alts[2]), 3);
  f.zone(24, 40, 208, 440, 'identity holds', { at: [0, 0.4] });
  f.zone(256, 40, 208, 440, 'manifest binds', { at: [1, 1.4] });
  f.zone(488, 40, 208, 440, 'code decides', { at: [2, 2.4] });
  f.part(32, 112, 192, 48, 'audiobookshelf-access', null, { at: [0, 0.4] });
  f.part(32, 272, 192, 48, 'audiobookshelf-admin', null, { at: [0, 0.4] });
  f.part(264, 104, 192, 64, 'entry', 'presentation.access', { at: [1, 1.4] });
  f.part(264, 264, 192, 64, 'role', 'consent.group_role_map', { at: [1, 1.4] });
  f.part(496, 112, 192, 48, 'entry: admitted', null, { at: [2, 2.4] });
  f.part(496, 272, 192, 48, 'role: admin', null, { at: [2, 2.4] });
  f.part(496, 392, 192, 48, 'admin alone: no entry', null, { ghost: true, at: [2, 2.4] });
  f.flow([[224, 128], [264, 128]], { at: [1.3, 1.75] });
  f.flow([[224, 152], [240, 152], [240, 280], [264, 280]], { at: [1.3, 1.75] });
  f.flow([[224, 296], [264, 296]], { at: [1.3, 1.75] });
  f.flow([[456, 136], [496, 136]], { at: [2.3, 2.75] });
  f.flow([[456, 296], [496, 296]], { at: [2.3, 2.75] });
  f.flow([[360, 328], [360, 416], [496, 416]], { at: [2.3, 2.75], faint: true });
  f.note(40, 448, 'metadata_admin.groups', { at: [0.65, 1], until: 3 });
  const h = kit.motion.handoff([f.s.lastElementChild]);
  return { n: 3, update: f.update, alts: alts, enter: h.enter, exit: h.exit };
};
