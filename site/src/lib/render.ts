import { Marked } from 'marked';

/** Heading slugs: the same ids the old site gave h2s, so deep links keep resolving. */
function slugger() {
  const seen = new Set<string>();
  return (inner: string) => {
    const text = inner.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&#39;/g, "'").replace(/&quot;/g, '"').trim();
    let slug = text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'section';
    for (let n = 2; seen.has(slug); n++) slug = `${slug.replace(/-\d+$/, '')}-${n}`;
    seen.add(slug);
    return slug;
  };
}

/** Render a doc's markdown, dropping frontmatter and the scaffold TODO comment, and rewriting intra-repo `.md` links to site URLs. */
export function renderMarkdown(raw: string, linkMap: Record<string, string>): string {
  const body = raw
    .replace(/^\s*<!--\s*TODO\(site-rewrite\)[\s\S]*?-->\s*/, '')
    .replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '');
  const slug2 = slugger();
  const slug3 = slugger();
  const md = new Marked({
    renderer: {
      heading({ tokens, depth }) {
        const inner = this.parser.parseInline(tokens);
        const id = depth === 2 ? slug2(inner) : depth === 3 ? slug3(inner) : '';
        return `<h${depth}${id ? ` id="${id}"` : ''}>${inner}</h${depth}>\n`;
      },
    },
  });
  const html = md.parse(body, { async: false }) as string;
  return html.replace(/href="([^"]*?\.md)(#[^"]*)?"/g, (m, path, anchor) => {
    const target = linkMap[path.split('/').pop()];
    return target ? `href="${target}${anchor || ''}"` : m;
  });
}
