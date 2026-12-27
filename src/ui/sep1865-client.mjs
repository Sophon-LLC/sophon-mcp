/**
 * Zero-dependency SEP-1865 (MCP Apps `2026-01-26`) postMessage JSON-RPC 2.0 client.
 *
 * Implements the exact wire protocol expected by SEP-1865 MCP App hosts (Claude,
 * Google Antigravity, ChatGPT Apps SDK dual hosts, and compliant MCP Apps sandboxes)
 * without bundling Zod v4 or third-party runtime dependencies into the single-file UI.
 */

export const SEP1865_PROTOCOL_VERSION = '2026-01-26';

export function applyDocumentTheme(theme) {
  if (typeof document === 'undefined' || !document.documentElement) return;
  const val = String(theme || '');
  if (val !== 'light' && val !== 'dark') return;
  document.documentElement.setAttribute('data-theme', val);
  document.documentElement.style.colorScheme = val;
}

export function applyHostStyleVariables(variables, target) {
  const el = target || (typeof document !== 'undefined' ? document.documentElement : null);
  if (!el || !el.style || !variables || typeof variables !== 'object') return;
  for (const [k, v] of Object.entries(variables)) {
    if (typeof k === 'string' && k.startsWith('--') && v !== undefined && v !== null) {
      el.style.setProperty(k, String(v));
    }
  }
}

export function applyHostFonts(fontsCss) {
  if (typeof document === 'undefined' || !document.head || typeof fontsCss !== 'string' || !fontsCss.trim()) return;
  const existing = document.getElementById('__mcp-host-fonts');
  if (existing) {
    existing.textContent = fontsCss;
    return;
  }
  const style = document.createElement('style');
  style.id = '__mcp-host-fonts';
  style.textContent = fontsCss;
  document.head.appendChild(style);
}

export class PostMessageTransport {
  constructor(eventTarget, eventSource, win) {
    const g = win || (typeof window !== 'undefined' ? window : null);
    this._win = g;
    this.eventTarget = eventTarget || (g ? g.parent : null);
    this.eventSource = eventSource !== undefined ? eventSource : this.eventTarget;
    this.onmessage = null;
    this.onerror = null;
    this.onclose = null;
    this._started = false;
    this._listener = (ev) => {
      if (this.eventSource && ev.source !== this.eventSource) return;
      const data = ev && ev.data;
      if (!data || typeof data !== 'object' || data.jsonrpc !== '2.0') return;
      if (typeof this.onmessage === 'function') {
        this.onmessage(data);
      }
    };
  }

  async start() {
    if (this._started) return;
    if (!this._win || typeof this._win.addEventListener !== 'function') {
      throw new Error('PostMessageTransport requires a browser Window environment.');
    }
    this._started = true;
    this._win.addEventListener('message', this._listener);
  }

  async send(message) {
    if (!this.eventTarget || typeof this.eventTarget.postMessage !== 'function') {
      throw new Error('PostMessageTransport has no valid postMessage target.');
    }
    this.eventTarget.postMessage(message, '*');
  }

  async close() {
    if (this._started && this._win && typeof this._win.removeEventListener === 'function') {
      this._win.removeEventListener('message', this._listener);
    }
    this._started = false;
    if (typeof this.onclose === 'function') this.onclose();
  }
}

export class App {
  constructor(appInfo, appCapabilities = {}, options = { autoResize: true }) {
    this._appInfo = appInfo;
    this._appCapabilities = appCapabilities || {};
    this._options = { autoResize: true, ...(options || {}) };
    this._transport = null;
    this._nextId = 1;
    this._pending = new Map();
    this._hostCapabilities = undefined;
    this._hostInfo = undefined;
    this._hostContext = undefined;
    this._initializedSent = false;
    this._stopResize = null;

    this.ontoolinput = undefined;
    this.ontoolinputpartial = undefined;
    this.ontoolresult = undefined;
    this.ontoolcancelled = undefined;
    this.onhostcontextchanged = undefined;
    this.onteardown = undefined;
  }

  getHostCapabilities() {
    return this._hostCapabilities;
  }

  getHostVersion() {
    return this._hostInfo;
  }

  getHostContext() {
    return this._hostContext;
  }

  _sendResponse(id, result) {
    if (!this._transport) return;
    this._transport.send({ jsonrpc: '2.0', id, result }).catch(() => {});
  }

  _sendError(id, code, message) {
    if (!this._transport) return;
    this._transport.send({ jsonrpc: '2.0', id, error: { code, message } }).catch(() => {});
  }

  _handleMessage(msg) {
    if (!msg || msg.jsonrpc !== '2.0') return;

    // 1. Response to one of our outgoing JSON-RPC requests
    if (msg.id !== undefined && msg.method === undefined) {
      const entry = this._pending.get(msg.id);
      if (!entry) return;
      this._pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        const err = new Error(String((msg.error && msg.error.message) || 'JSON-RPC error'));
        err.code = msg.error.code;
        err.data = msg.error.data;
        entry.reject(err);
      } else {
        entry.resolve(msg.result);
      }
      return;
    }

    // 2. Incoming request from host (expects response)
    if (msg.id !== undefined && typeof msg.method === 'string') {
      if (msg.method === 'ping') {
        this._sendResponse(msg.id, {});
        return;
      }
      if (msg.method === 'ui/resource-teardown') {
        Promise.resolve()
          .then(() => (typeof this.onteardown === 'function' ? this.onteardown(msg.params || {}) : {}))
          .then((res) => this._sendResponse(msg.id, res && typeof res === 'object' ? res : {}))
          .catch((err) => this._sendError(msg.id, -32603, String((err && err.message) || err)));
        return;
      }
      this._sendError(msg.id, -32601, `Method not found: ${msg.method}`);
      return;
    }

    // 3. Incoming notification from host
    if (typeof msg.method === 'string') {
      const params = msg.params || {};
      if (msg.method === 'ui/notifications/tool-input') {
        if (typeof this.ontoolinput === 'function') this.ontoolinput(params);
      } else if (msg.method === 'ui/notifications/tool-input-partial') {
        if (typeof this.ontoolinputpartial === 'function') this.ontoolinputpartial(params);
      } else if (msg.method === 'ui/notifications/tool-result') {
        if (typeof this.ontoolresult === 'function') this.ontoolresult(params);
      } else if (msg.method === 'ui/notifications/tool-cancelled') {
        if (typeof this.ontoolcancelled === 'function') this.ontoolcancelled(params);
      } else if (msg.method === 'ui/notifications/host-context-changed') {
        const prev = this._hostContext || {};
        const nextStyles = params.styles
          ? {
              ...(prev.styles || {}),
              ...params.styles,
              ...(prev.styles?.variables || params.styles.variables
                ? { variables: { ...(prev.styles?.variables || {}), ...(params.styles.variables || {}) } }
                : {}),
              ...(prev.styles?.css || params.styles.css
                ? { css: { ...(prev.styles?.css || {}), ...(params.styles.css || {}) } }
                : {}),
            }
          : prev.styles;
        this._hostContext = {
          ...prev,
          ...params,
          ...(nextStyles !== undefined ? { styles: nextStyles } : {}),
        };
        if (typeof this.onhostcontextchanged === 'function') this.onhostcontextchanged(params);
      }
    }
  }

  _request(method, params, timeoutMs = 60000) {
    if (!this._transport) {
      return Promise.reject(new Error(`App is not connected (${method}).`));
    }
    const id = this._nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(id);
        reject(new Error(`SEP-1865 request timed out: ${method}`));
      }, timeoutMs);
      this._pending.set(id, { resolve, reject, timer });
      const payload = params === undefined ? { jsonrpc: '2.0', id, method } : { jsonrpc: '2.0', id, method, params };
      this._transport.send(payload).catch((err) => {
        clearTimeout(timer);
        this._pending.delete(id);
        reject(err);
      });
    });
  }

  _notification(method, params) {
    if (!this._transport) return Promise.resolve();
    const payload = params === undefined ? { jsonrpc: '2.0', method } : { jsonrpc: '2.0', method, params };
    return this._transport.send(payload);
  }

  sendSizeChanged(params) {
    return this._notification('ui/notifications/size-changed', params);
  }

  setupSizeChangedNotifications() {
    if (typeof window === 'undefined' || typeof document === 'undefined' || typeof ResizeObserver === 'undefined') {
      return () => {};
    }
    let scheduled = false;
    let lastW = 0;
    let lastH = 0;
    const measure = () => {
      if (scheduled) return;
      scheduled = true;
      const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : (fn) => setTimeout(fn, 16);
      raf(() => {
        scheduled = false;
        const rootEl = document.documentElement;
        if (!rootEl) return;
        const prevH = rootEl.style.height;
        rootEl.style.height = 'max-content';
        const h = Math.ceil(rootEl.getBoundingClientRect().height);
        rootEl.style.height = prevH;
        const w = Math.ceil(window.innerWidth || 0);
        if (w !== lastW || h !== lastH) {
          lastW = w;
          lastH = h;
          this.sendSizeChanged({ width: w, height: h }).catch(() => {});
        }
      });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(document.documentElement);
    if (document.body) observer.observe(document.body);
    return () => observer.disconnect();
  }

  async connect(transport, opts) {
    if (this._transport) {
      throw new Error('App is already connected. Call close() before connecting again.');
    }
    const t = transport || new PostMessageTransport();
    this._transport = t;
    this._initializedSent = false;
    t.onmessage = (msg) => this._handleMessage(msg);
    t.onclose = () => {
      for (const [, entry] of this._pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error('SEP-1865 transport closed.'));
      }
      this._pending.clear();
    };
    try {
      await t.start();
      const timeoutMs = (opts && opts.timeoutMs) || 15000;
      const result = await this._request(
        'ui/initialize',
        {
          appCapabilities: this._appCapabilities,
          appInfo: this._appInfo,
          protocolVersion: SEP1865_PROTOCOL_VERSION,
        },
        timeoutMs
      );
      if (!result || typeof result !== 'object') {
        throw new Error('Host returned invalid ui/initialize result.');
      }
      this._hostCapabilities = result.hostCapabilities;
      this._hostInfo = result.hostInfo;
      this._hostContext = result.hostContext;
      await this._notification('ui/notifications/initialized');
      this._initializedSent = true;
      if (this._options.autoResize) {
        this._stopResize = this.setupSizeChangedNotifications();
      }
      return result;
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  async close() {
    if (typeof this._stopResize === 'function') {
      try {
        this._stopResize();
      } catch {
        // ignore
      }
      this._stopResize = null;
    }
    const t = this._transport;
    this._transport = null;
    this._initializedSent = false;
    if (t) await t.close();
  }

  callServerTool(params, opts) {
    if (typeof params === 'string') {
      return Promise.reject(
        new Error(`callServerTool() expects an object, received string ("${params}").`)
      );
    }
    return this._request('tools/call', params, (opts && opts.timeoutMs) || 60000);
  }

  updateModelContext(params, opts) {
    return this._request('ui/update-model-context', params, (opts && opts.timeoutMs) || 15000);
  }

  openLink(params, opts) {
    return this._request('ui/open-link', params, (opts && opts.timeoutMs) || 15000);
  }

  sendMessage(params, opts) {
    return this._request('ui/message', params, (opts && opts.timeoutMs) || 15000);
  }
}
