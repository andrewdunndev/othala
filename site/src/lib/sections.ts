export interface SectionPage {
  href: string;
  label: string;
  file: string;
}

export const guides: SectionPage[] = [
  { href: '/guides/per-app-oidc/', label: 'Per-app OIDC', file: 'guides/per-app-oidc.md' },
  { href: '/guides/hardening/', label: 'Hardening', file: 'guides/hardening.md' },
];

export const lede = 'The integration commitments that keep an Ory deployment durable across upgrades, how applications are connected over OIDC, and how the substrate is hardened.';

export const repo = 'https://gitlab.com/dunn.dev/othala';

export const site = {
  name: 'othala.dunn.dev',
  nav: [
    { label: 'Architecture', href: '/architecture/' },
    { label: 'Guides', href: '/guides/' },
  ],
};

/** Basename to site URL, so intra-repo `.md` links rewrite to site links. */
export function docLinkMap(): Record<string, string> {
  return Object.fromEntries(guides.map(p => [p.file.split('/').pop()!, p.href]));
}
