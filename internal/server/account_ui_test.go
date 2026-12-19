package server

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPasswordDialogUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	path, err := filepath.Abs("../../web/static/account.js")
	if err != nil {
		t.Fatal(err)
	}
	// Run the real dialog code against a minimal DOM and API.
	script := `
const assert = require('node:assert/strict');
const fs = require('node:fs');
const source = fs.readFileSync(process.argv[1], 'utf8').replace(/^import .*;\r?$/gm, '');
assert.ok(!source.includes('innerHTML'));
const node = (extra = {}) => ({ value: '', textContent: '', disabled: false, listeners: {}, classList: { add() {} },
  addEventListener(type, cb) { this.listeners[type] = cb; }, focus() { focused = this; }, prepend() {}, ...extra });
let focused = null, open = false;
const fields = { user: node(), current: node(), new: node(), confirm: node() };
const buttons = [node(), node()];
const form = node({ elements: fields, querySelectorAll: () => buttons,
  reset() { for (const f of Object.values(fields)) f.value = ''; } });
const dialog = node({ showModal() { open = true; }, close() { open = false; } });
const dom = { '#password-dialog': dialog, '#password-form': form, '#password-error': node(), '#password-done': node(),
  '#change-password': node(), '#password-cancel': node(), '#who': node({ textContent: 'admin' }), '#shell-error': node() };
const $ = sel => { assert.ok(dom[sel], sel); return dom[sel]; };
const calls = [];
let reply = async () => ({ user: 'admin', relogin: false });
const api = async (path, opts) => { calls.push({ path, opts }); return reply(); };
let loginShown = 0;
const showLogin = () => { loginShown++; };
new Function('$', 'api', 'showLogin', 'icon', source)($, api, showLogin, () => node());
const submit = () => form.listeners.submit({ preventDefault() {} });
const fill = (cur, next, confirm) => { fields.current.value = cur; fields.new.value = next; fields.confirm.value = confirm; };
(async () => {
  dom['#change-password'].listeners.click();
  assert.ok(open);
  assert.equal(fields.user.value, 'admin', 'user name for password managers');
  assert.equal(focused, fields.current);

  // Mismatch: no request.
  fill('old-password', 'new-password-123', 'new-password-124');
  await submit();
  assert.equal(calls.length, 0);
  assert.match(dom['#password-error'].textContent, /do not match/);

  // Wrong current password: server message, current field cleared.
  reply = async () => { throw new Error('incorrect password'); };
  fill('bad', 'new-password-123', 'new-password-123');
  await submit();
  assert.deepEqual(calls.at(-1), { path: '/api/me/password', opts: { method: 'POST', body: { current: 'bad', new: 'new-password-123' } } });
  assert.equal(dom['#password-error'].textContent, 'incorrect password');
  assert.equal(fields.current.value, '');
  assert.ok(buttons.every(b => !b.disabled));
  assert.ok(open);

  // Success: fields cleared, confirmation shown, dialog stays open.
  reply = async () => ({ user: 'admin', relogin: false });
  fill('old-password', 'new-password-123', 'new-password-123');
  await submit();
  assert.equal(dom['#password-error'].textContent, '');
  assert.match(dom['#password-done'].textContent, /Password changed/);
  assert.equal(fields.new.value, '');
  assert.equal(fields.current.value, '');
  assert.equal(fields.user.value, 'admin');
  assert.ok(open);
  dom['#password-cancel'].listeners.click();
  assert.ok(!open);
  assert.equal(dom['#password-done'].textContent, '');

  // Server could not keep the session: back to the login screen.
  dom['#change-password'].listeners.click();
  reply = async () => ({ user: 'admin', relogin: true });
  fill('old-password', 'new-password-123', 'new-password-123');
  await submit();
  assert.equal(loginShown, 1);
  assert.ok(!open);
})().catch(e => { console.error(e); process.exitCode = 1; });
`
	if out, err := exec.Command(node, "-e", script, path).CombinedOutput(); err != nil {
		t.Fatalf("password dialog UI: %v\n%s", err, out)
	}
}
