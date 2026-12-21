// Compatibility adapter only. Native browser origins provide isolation in Express.
const adapt = value => {
  const url = new URL(String(value), location.href);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  const publicHmr = url.hostname === location.hostname && url.port && mappings.some(m => m.port === url.port);
  if (!local && !publicHmr) return String(value);
  const port = url.port || (['https:', 'wss:'].includes(url.protocol) ? '443' : '80');
  const mapping = mappings.find(m => (publicHmr || m.host === url.hostname) && m.port === port);
  if (!mapping) throw new Error('Portside: this localhost service has not been approved for sharing.');
  if (mapping.prefix && !mapping.strip && url.pathname !== mapping.prefix && !url.pathname.startsWith(mapping.prefix + '/')) {
    throw new Error('Portside: this URL needs a strip-prefix route or framework-native base path configuration.');
  }
  const path = (mapping.strip ? mapping.prefix : '') + url.pathname + url.search + url.hash;
  const scheme = ['ws:', 'wss:'].includes(url.protocol) ? (location.protocol === 'https:' ? 'wss:' : 'ws:') : location.protocol;
  return scheme + '//' + location.host + path;
};
const nativeFetch = window.fetch;
window.fetch = function(input, init) {
  if (input instanceof Request) {
    const url = adapt(input.url);
    return nativeFetch.call(this, url === input.url ? input : new Request(url, input), init);
  }
  return nativeFetch.call(this, adapt(input), init);
};
const nativeOpen = XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open = function(method, url, ...args) { return nativeOpen.call(this, method, adapt(url), ...args); };
const NativeWebSocket = window.WebSocket;
window.WebSocket = class extends NativeWebSocket {
  constructor(url, protocols) { super(adapt(url), ...(protocols === undefined ? [] : [protocols])); }
};
for (const method of ['pushState', 'replaceState']) {
  const native = history[method];
  history[method] = function(state, unused, url) { return native.call(this, state, unused, url == null ? url : adapt(url)); };
}
