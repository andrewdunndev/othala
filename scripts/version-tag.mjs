// The version tag of a release image, given only after the checks (CI.md, "No version tag before the checks").
//   check    fails when a version tag already exists (one tag pipeline publishes, once), or when a pipeline, project or
//            group variable sets VERSION or AUTH_VERSION, which would outrank the candidate name in the build and e2e jobs.
//   publish  puts the candidate this pipeline built, tested, scanned and signed under the version tag, byte for byte.
// Tag pipelines only. No dependencies: it runs before any install. portal/scripts/version-tag.test.mjs runs it on a fake registry.
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const TYPES = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

export function registry({ origin, user, password }) {
  const token = async (repo, actions) => {
    const challenge = (await fetch(`${origin}/v2/`)).headers.get('www-authenticate') ?? '';
    const [realm, service] = ['realm', 'service'].map((k) => challenge.match(new RegExp(`${k}="([^"]+)"`))?.[1]);
    if (!realm || !service) throw new Error('the registry sent no token challenge');
    const url = new URL(realm);
    url.searchParams.set('service', service);
    url.searchParams.set('scope', `repository:${repo}:${actions}`);
    const res = await fetch(url, { headers: { authorization: `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}` } });
    if (!res.ok) throw new Error(`the registry token endpoint answered ${res.status}`);
    return (await res.json()).token;
  };
  return {
    // the manifest under a tag, or null when the registry says 404; any other answer is not a "no"
    async read(repo, tag) {
      const res = await fetch(`${origin}/v2/${repo}/manifests/${tag}`, {
        headers: { accept: TYPES, authorization: `Bearer ${await token(repo, 'pull')}` },
      });
      if (res.status === 404) return null;
      if (res.status !== 200) throw new Error(`the registry answered ${res.status} for ${repo}:${tag}`);
      const bytes = Buffer.from(await res.arrayBuffer());
      return { bytes, type: res.headers.get('content-type'), digest: `sha256:${createHash('sha256').update(bytes).digest('hex')}` };
    },
    async write(repo, tag, { bytes, type }) {
      const res = await fetch(`${origin}/v2/${repo}/manifests/${tag}`, {
        method: 'PUT',
        headers: { 'content-type': type, authorization: `Bearer ${await token(repo, 'pull,push')}` },
        body: bytes,
      });
      if (res.status !== 201) throw new Error(`the registry answered ${res.status} to the push of ${repo}:${tag}`);
    },
  };
}

export async function check(reg, { repos, version }) {
  for (const repo of repos) {
    const found = await reg.read(repo, version);
    if (found) throw new Error(`${repo}:${version} already exists as ${found.digest}; a version is published once`);
  }
}

// `digests` holds what a build job reported for a repo; its candidate tag must still name that digest
export async function publish(reg, { repos, version, candidate, digests }) {
  const images = [];
  for (const repo of repos) {
    const image = await reg.read(repo, candidate);
    if (!image) throw new Error(`${repo}:${candidate} is not in the registry`);
    if (repo in digests && image.digest !== digests[repo]) {
      throw new Error(`${repo}:${candidate} is ${image.digest}, but the build reported ${digests[repo] || 'no digest'}`);
    }
    const there = await reg.read(repo, version);
    if (there && there.digest !== image.digest) throw new Error(`${repo}:${version} already exists as ${there.digest}, not ${image.digest}`);
    images.push({ repo, image, there });
  }
  // nothing is written until every image has passed
  for (const { repo, image, there } of images) {
    if (!there) await reg.write(repo, version, image);
    const now = await reg.read(repo, version);
    if (now?.digest !== image.digest) throw new Error(`${repo}:${version} is ${now?.digest} after the push, not ${image.digest}`);
    console.log(`version-tag: ${repo}:${version} is ${image.digest}${there ? ' (already there)' : ''}`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const env = (name) => {
    if (!process.env[name]) throw new Error(`${name} is not set`);
    return process.env[name];
  };
  try {
    const version = env('CI_COMMIT_TAG');
    const root = env('CI_REGISTRY_IMAGE').slice(env('CI_REGISTRY').length + 1);
    // the release image last, so its version tag appears only once everything else is in place
    const repos = [`${root}/e2e-tester`, root];
    const reg = registry({ origin: `https://${env('CI_REGISTRY')}`, user: env('CI_REGISTRY_USER'), password: env('CI_REGISTRY_PASSWORD') });
    const mode = process.argv[2];
    if (mode === 'check') {
      for (const name of ['VERSION', 'AUTH_VERSION']) {
        if (process.env[name] !== undefined) throw new Error(`${name} is set from outside the pipeline file; a release takes no override`);
      }
      await check(reg, { repos, version });
      console.log(`version-tag: ${version} is not published yet`);
    } else if (mode === 'publish') {
      await publish(reg, { repos, version, candidate: env('CANDIDATE'), digests: { [root]: env('CONTAINER_IMAGE_DIGEST') } });
    } else throw new Error('usage: version-tag.mjs check|publish');
  } catch (e) {
    console.error(`version-tag: FAIL ${e.message}`);
    process.exit(1);
  }
}
