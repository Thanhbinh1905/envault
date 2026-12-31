// Holds nothing: the values of a login go from the envault window into the page and are dropped.
const HOST = 'io.github.thanhbinh1905.envault';
const waiting = new Set();

chrome.action.onClicked.addListener(async (tab) => {
  if (waiting.has(tab.id)) {
    // The window can be behind the browser, where the User does not see it. It can also hold the
    // focus, without which the browser opens no popup.
    await chrome.windows.update(tab.windowId, { focused: true });
    await show(tab.id, 'Answer in the envault window. Alt+Tab switches to it.', 'envault is waiting');
    return;
  }
  waiting.add(tab.id);
  try {
    const url = tab.url ?? '';
    const login = await ask(url);
    if (login.username === undefined && login.password === undefined) return;
    // A tab that left for another site takes the access away.
    const [{ result }] = await chrome.scripting
      .executeScript({ target: { tabId: tab.id }, func: fill, args: [new URL(url).host, login] })
      .catch(() => [{ result: 'moved' }]);
    if (result === 'moved') await show(tab.id, 'The page changed while you were choosing.');
    if (result === 'no field') await show(tab.id, 'This page shows no login field.');
  } catch (error) {
    await show(tab.id, explain(error.message));
  } finally {
    waiting.delete(tab.id);
  }
});

// One message to the envault window and its one answer. An open port keeps this worker alive
// while the User decides.
function ask(url) {
  return new Promise((resolve, reject) => {
    const port = chrome.runtime.connectNative(HOST);
    port.onMessage.addListener((message) => {
      resolve(message);
      port.disconnect();
    });
    port.onDisconnect.addListener(() => {
      reject(new Error(chrome.runtime.lastError?.message ?? 'envault gave no answer.'));
    });
    port.postMessage({ url });
  });
}

function explain(message) {
  if (/host not found|forbidden/.test(message)) {
    return 'envault isn’t connected to this browser. Install or update the envault app.';
  }
  if (/host has exited/.test(message)) return 'The envault app closed without an answer.';
  return message;
}

async function show(tabId, message, title = 'Nothing was filled') {
  await chrome.action.setPopup({ tabId, popup: `error.html#${new URLSearchParams({ title, message })}` });
  try {
    await chrome.action.openPopup();
    await chrome.action.setPopup({ tabId, popup: '' });
  } catch {
    // Another window is in front, so the next click opens the message.
    await chrome.action.setBadgeText({ tabId, text: '!' });
  }
}

// Runs in the page. It fills only the page that the User allowed.
function fill(host, { username, password }) {
  if (location.protocol !== 'https:' || location.host !== host) return 'moved';
  const inputs = [...document.querySelectorAll('input')].filter(
    (input) =>
      !input.disabled &&
      !input.readOnly &&
      input.checkVisibility({ opacityProperty: true, visibilityProperty: true }),
  );
  const secret = inputs.find(
    (input) => input.type === 'password' && input.autocomplete !== 'new-password',
  );
  const names = inputs.filter((input) => ['text', 'email', 'tel'].includes(input.type));
  // Another form, such as a newsletter box, is not the sign-in form.
  const near = secret ? names.filter((input) => input.form === secret.form) : names;
  let name;
  if (secret) {
    // The name stands before the password in the same form.
    name =
      near.find((input) => /\b(username|email)\b/.test(input.autocomplete)) ??
      near.findLast((input) => input.compareDocumentPosition(secret) & Node.DOCUMENT_POSITION_FOLLOWING);
  } else {
    // Without a password nothing tells the sign-in form apart, so never pick between two.
    const guesses = names.filter((input) =>
      /user|email|login/i.test(`${input.type} ${input.name} ${input.id} ${input.autocomplete}`),
    );
    name =
      names.find((input) => /\busername\b/.test(input.autocomplete)) ??
      (guesses.length === 1 ? guesses[0] : undefined);
  }
  let filled = false;
  for (const [input, value] of [[name, username], [secret, password]]) {
    if (!input || !value) continue;
    input.focus();
    // Frameworks that track the value see only the setter of the element.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    filled = true;
  }
  return filled ? 'filled' : 'no field';
}
