import test from 'node:test';
import assert from 'node:assert/strict';
import {
  App,
  PostMessageTransport,
  SEP1865_PROTOCOL_VERSION,
} from '../src/ui/sep1865-client.mjs';

function createMockHostHarness() {
  const listeners = new Set();
  const hostSent = [];
  const hostWindow = {
    postMessage(msg, targetOrigin) {
      hostSent.push({ msg, targetOrigin });
      if (typeof harness.onAppMessage === 'function') {
        harness.onAppMessage(msg);
      }
    },
  };
  const appWindow = {
    parent: hostWindow,
    addEventListener(type, fn) {
      if (type === 'message') listeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === 'message') listeners.delete(fn);
    },
  };
  const harness = {
    hostSent,
    hostWindow,
    appWindow,
    onAppMessage: null,
    deliverFromHost(data, source = hostWindow) {
      for (const fn of listeners) fn({ data, source });
    },
  };
  return harness;
}

test('SEP-1865 zero-dep client completes ui/initialize handshake, tools/call, openLink, sendMessage, updateModelContext, and host notifications', async () => {
  const h = createMockHostHarness();
  const transport = new PostMessageTransport(h.hostWindow, h.hostWindow, h.appWindow);
  const app = new App({ name: 'Cue Office Inspector', version: '1.14.2' }, {}, { autoResize: false });

  const received = {
    toolInput: null,
    toolResult: null,
    toolCancelled: 0,
    hostContext: null,
    teardown: 0,
  };
  app.ontoolinput = (p) => { received.toolInput = p; };
  app.ontoolresult = (p) => { received.toolResult = p; };
  app.ontoolcancelled = () => { received.toolCancelled += 1; };
  app.onhostcontextchanged = (p) => { received.hostContext = p; };
  app.onteardown = () => { received.teardown += 1; return { cleaned: true }; };

  h.onAppMessage = (msg) => {
    if (msg.method === 'ui/initialize') {
      assert.equal(msg.params.protocolVersion, SEP1865_PROTOCOL_VERSION);
      h.deliverFromHost({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: SEP1865_PROTOCOL_VERSION,
          hostInfo: { name: 'mock-host', version: '1.0.0' },
          hostCapabilities: { serverTools: {}, openLinks: {} },
          hostContext: { theme: 'dark' },
        },
      });
    } else if (msg.method === 'tools/call') {
      h.deliverFromHost({
        jsonrpc: '2.0',
        id: msg.id,
        result: { content: [{ type: 'text', text: '{"ok":true}' }], structuredContent: { ok: true, tool: msg.params.name } },
      });
    } else if (msg.method === 'ui/open-link' || msg.method === 'ui/message' || msg.method === 'ui/update-model-context') {
      h.deliverFromHost({ jsonrpc: '2.0', id: msg.id, result: {} });
    }
  };

  await app.connect(transport, { timeoutMs: 2000 });
  assert.deepEqual(app.getHostCapabilities(), { serverTools: {}, openLinks: {} });
  assert.deepEqual(app.getHostContext(), { theme: 'dark' });
  assert.ok(h.hostSent.some((e) => e.msg.method === 'ui/notifications/initialized'));

  // Outgoing RPCs
  const toolRes = await app.callServerTool({ name: 'scan_invisible_unicode', arguments: { text: 'hello' } });
  assert.equal(toolRes.structuredContent.ok, true);
  assert.equal(toolRes.structuredContent.tool, 'scan_invisible_unicode');
  await app.openLink({ url: 'https://cueoffice.ai/' });
  await app.sendMessage({ role: 'user', content: [{ type: 'text', text: 'hi' }] });
  await app.updateModelContext({ content: [{ type: 'text', text: 'ctx' }] });

  // Reject messages from unknown window sources
  h.deliverFromHost(
    { jsonrpc: '2.0', method: 'ui/notifications/tool-input', params: { arguments: { evil: true } } },
    { evilSource: true }
  );
  assert.equal(received.toolInput, null, 'messages from non-parent window.source must be ignored');

  // Deliver legitimate host notifications (including partial styles delta deep-merge)
  h.deliverFromHost({ jsonrpc: '2.0', method: 'ui/notifications/tool-input', params: { arguments: { file_path: 'a.docx' } } });
  h.deliverFromHost({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: { risk_level: 'clean' } } });
  h.deliverFromHost({ jsonrpc: '2.0', method: 'ui/notifications/tool-cancelled', params: {} });
  h.deliverFromHost({
    jsonrpc: '2.0',
    method: 'ui/notifications/host-context-changed',
    params: { theme: 'light', styles: { variables: { '--a': '1', '--b': '2' }, css: { fonts: '@font-face{}' } } },
  });
  h.deliverFromHost({
    jsonrpc: '2.0',
    method: 'ui/notifications/host-context-changed',
    params: { styles: { variables: { '--a': '3' } } },
  });

  assert.deepEqual(received.toolInput, { arguments: { file_path: 'a.docx' } });
  assert.deepEqual(received.toolResult, { structuredContent: { risk_level: 'clean' } });
  assert.equal(received.toolCancelled, 1);
  assert.equal(app.getHostContext().theme, 'light');
  assert.deepEqual(app.getHostContext().styles.variables, { '--a': '3', '--b': '2' });
  assert.deepEqual(app.getHostContext().styles.css, { fonts: '@font-face{}' });

  // Host ping + resource-teardown requests receive JSON-RPC responses
  h.deliverFromHost({ jsonrpc: '2.0', id: 'p1', method: 'ping', params: {} });
  h.deliverFromHost({ jsonrpc: '2.0', id: 't1', method: 'ui/resource-teardown', params: {} });
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(h.hostSent.some((e) => e.msg.id === 'p1' && e.msg.result));
  assert.ok(h.hostSent.some((e) => e.msg.id === 't1' && e.msg.result && e.msg.result.cleaned === true));
  assert.equal(received.teardown, 1);

  await app.close();

  // Verify connect() timeout cleans up listeners and allows clean reconnect
  const h2 = createMockHostHarness();
  const app2 = new App({ name: 'Cue Office Inspector', version: '1.14.2' }, {}, { autoResize: false });
  await assert.rejects(
    app2.connect(new PostMessageTransport(h2.hostWindow, h2.hostWindow, h2.appWindow), { timeoutMs: 25 }),
    /timed out/i
  );
  assert.equal(app2.getHostContext(), undefined);
});
