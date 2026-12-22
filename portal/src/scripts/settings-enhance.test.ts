// @vitest-environment jsdom
// Invariant: a card says a change was made only on the page that shows this attempt landed. The pages below follow Kratos
// v26.2.0: a save succeeds in the flow its form posted to, and the saved page's own forms carry the next flow.

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FLASH, LOST_KEYS } from '../lib/settings-flash';

const ID = 'ab12';
type PageOf = { flow: string; next?: string; saved?: boolean; confirm?: boolean; name?: string };

/** The parts of the settings page the script reads; `next` is the flow its forms post to. */
const html = ({ flow, next = flow, saved = false, confirm = false, name = 'Old' }: PageOf) => `
  <div data-flow="${flow}">
    ${saved ? '<div data-flow-success>Saved.</div>' : ''}
    <section data-card id="sign-in"><div data-flash tabindex="-1"></div>
      <form id="kratos" action="/self-service/settings?flow=${next}"><input name="action" />
        <button type="button" onclick="void 0" name="passkey_register_trigger"></button>
        <button type="button" onclick="void 0" name="webauthn_register_trigger"></button>
      </form>
      <ul><li data-credential-id="${ID}"><input form="rename" name="name" value="${name}" />
        <button form="rename" data-flash-key="passkey_rename"></button></li></ul>
      <form id="rename" action="/auth/passkey-name"><input name="credential_id" value="${ID}" /></form>
    </section>
    <section data-card id="recovery"><div data-flash tabindex="-1"></div>${confirm ? '<button name="lookup_secret_confirm"></button>' : ''}</section>
  </div>`;

/** The browser's prompt, as the page's script finds it: it makes a key, or the person closes it. */
let prompt: () => Promise<Credential | null>;
const made = () => Promise.resolve({ id: 'made' } as Credential);
const closed = () => Promise.reject(new DOMException('closed', 'NotAllowedError'));

/** A fresh document, as after a navigation or a reload: only sessionStorage carries over. */
async function load(page: PageOf): Promise<void> {
  Object.defineProperty(navigator, 'credentials', { configurable: true, value: { create: () => prompt() } });
  document.body.innerHTML = html(page);
  vi.resetModules();
  await import('./settings-enhance');
}

const form = (id: string) => document.getElementById(id) as HTMLFormElement;
const claims = () => [...document.querySelectorAll('.notice-success')].map((n) => n.textContent);
const savedLine = () => document.querySelector('[data-flow-success]');

/** Take the action the FLASH key names, the way the page offers it: a trigger's click and its prompt, or a submit. */
async function act(key: string): Promise<void> {
  if (key.endsWith('_trigger')) {
    document.querySelector<HTMLButtonElement>(`[name="${key}"]`)!.click();
    await navigator.credentials.create().catch(() => null);
    return;
  }
  if (key === 'passkey_rename') return submit(form('rename'), document.querySelector<HTMLButtonElement>('[data-flash-key]')!);
  const button = document.createElement('button');
  if (key.startsWith('method:')) [button.name, button.value] = ['method', key.slice('method:'.length)];
  else if (key === 'totp_replace') [button.name, button.dataset.flashKey] = ['totp_unlink', key];
  else button.name = key;
  form('kratos').append(button);
  submit(form('kratos'), button);
}
function submit(target: HTMLFormElement, submitter: HTMLElement): void {
  target.dispatchEvent(new SubmitEvent('submit', { submitter, bubbles: true, cancelable: true }));
}

beforeEach(() => {
  sessionStorage.clear();
  Element.prototype.scrollIntoView = vi.fn();
  prompt = made;
});

const SAVES = Object.keys(FLASH).filter((k) => k !== 'passkey_rename' && k !== 'lookup_secret_regenerate');

describe.each(SAVES)('%s', (key) => {
  const sentence = FLASH[key] + (LOST_KEYS.has(key) ? ' Lost it? Also sign out everywhere' : '');

  it('is confirmed once, on the page of the flow that saved it, also straight after another save', async () => {
    await load({ flow: 'a' });
    await act(key);
    await load({ flow: 'a', next: 'b', saved: true });
    expect(claims()).toEqual([sentence]);
    expect(savedLine()).toBeNull();

    await act(key);
    await load({ flow: 'b', next: 'c', saved: true });
    expect(claims()).toEqual([sentence]);

    await load({ flow: 'b', next: 'c', saved: true });
    expect(claims(), 'a reload repeats no claim').toEqual([]);
    expect(savedLine(), 'the flow still reports its own save').not.toBeNull();
  });

  it('is not confirmed after a refused save: neither by the form, nor by an earlier save, nor by another flow', async () => {
    for (const next of [{ flow: 'b' }, { flow: 'a', next: 'b', saved: true }, { flow: 'z', next: 'y', saved: true }]) {
      await load({ flow: 'a', next: 'b', saved: true });
      await act(key);
      await load(next);
      expect(claims(), JSON.stringify(next)).toEqual([]);
      expect(savedLine(), 'an earlier save does not answer for this attempt').toBeNull();
    }
  });
});

it.each(['passkey_register_trigger', 'webauthn_register_trigger'])('%s: a closed browser prompt claims nothing on a reload, nor on a page reached by Back and Forward', async (key) => {
  prompt = closed;
  // After a second save, Back shows the first saved page, whose forms post to the flow the second one already saved in.
  for (const next of [{ flow: 'a', next: 'b', saved: true }, { flow: 'b', next: 'c', saved: true }]) {
    await load({ flow: 'a', next: 'b', saved: true });
    await act(key);
    expect(document.querySelector('.notice-danger')?.textContent).toMatch(/^Nothing was added/);
    await load(next);
    expect(claims(), JSON.stringify(next)).toEqual([]);
  }
});

it('new backup codes are announced where Kratos shows them unconfirmed, not after a refusal', async () => {
  const key = 'lookup_secret_regenerate';
  await load({ flow: 'a', next: 'b', saved: true });
  await act(key);
  await load({ flow: 'b', confirm: true });
  expect(claims()).toEqual([FLASH[key]]);
  for (const page of [{ flow: 'b' }, { flow: 'a', next: 'b', saved: true }, { flow: 'z', confirm: true }]) {
    await load({ flow: 'a', next: 'b', saved: true });
    await act(key);
    await load(page);
    expect(claims(), JSON.stringify(page)).toEqual([]);
  }
});

it('a rename is confirmed when the row shows the name that was sent, not when it shows another', async () => {
  const rename = async (sent: string, shown: string) => {
    await load({ flow: 'a' });
    document.querySelector<HTMLInputElement>('input[name="name"]')!.value = sent;
    await act('passkey_rename');
    await load({ flow: 'z', name: shown });
    return claims();
  };
  expect(await rename(' Work  laptop ', 'Work laptop')).toEqual([FLASH.passkey_rename]);
  expect(await rename('Work laptop', 'Old')).toEqual([]);
  expect(await rename(' ', '')).toEqual([]);
});
