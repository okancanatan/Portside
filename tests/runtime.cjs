const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const captured = [];
class FakeSocket { constructor(url, protocols) { this.url = url; this.protocols = protocols; } }
class FakeXHR { open(...args) { this.args = args; } }
const context = {
  URL, Request, location: { href: 'https://demo.trycloudflare.com/', protocol: 'https:', host: 'demo.trycloudflare.com', hostname: 'demo.trycloudflare.com' },
  window: { fetch: (...args) => { captured.push(args); return Promise.resolve(); }, WebSocket: FakeSocket },
  XMLHttpRequest: FakeXHR, history: { pushState: (...args) => captured.push(args), replaceState: (...args) => captured.push(args) },
};
const mappings = [
  {host:'localhost',port:'3000',prefix:'',strip:false},
  {host:'localhost',port:'5000',prefix:'/api',strip:true},
];
vm.runInNewContext(`(()=>{const mappings=${JSON.stringify(mappings)};${fs.readFileSync('src/runtime.js','utf8')}})()`, context);
(async () => {
  await context.window.fetch('http://localhost:5000/status?x=1');
  assert.equal(captured.pop()[0], 'https://demo.trycloudflare.com/api/status?x=1');
  const request = new Request('http://localhost:5000/data', { method: 'POST', body: 'payload', headers: {'x-app':'kept'} });
  await context.window.fetch(request);
  const forwarded = captured.pop()[0];
  assert.equal(forwarded.url, 'https://demo.trycloudflare.com/api/data');
  assert.equal(forwarded.method, 'POST'); assert.equal(await forwarded.text(), 'payload'); assert.equal(forwarded.headers.get('x-app'), 'kept');
  assert.throws(() => context.window.fetch('http://localhost:5432/'), /not been approved/);
  const xhr = new context.XMLHttpRequest(); xhr.open('GET','http://localhost:5000/data',true);
  assert.equal(xhr.args[1], 'https://demo.trycloudflare.com/api/data');
  assert.equal(new context.window.WebSocket('ws://localhost:5000/ws').url, 'wss://demo.trycloudflare.com/api/ws');
  assert.equal(new context.window.WebSocket('ws://demo.trycloudflare.com:3000/hmr').url, 'wss://demo.trycloudflare.com/hmr');
  context.history.pushState({},'', 'http://localhost:3000/nested');
  assert.equal(captured.pop()[2], 'https://demo.trycloudflare.com/nested');
  await context.window.fetch('https://example.com/'); assert.equal(captured.pop()[0], 'https://example.com/');
  console.log('PASS browser adapter fetch/Request, XHR, WebSocket/HMR, history, and unapproved localhost rejection');
})().catch(error => { console.error(error); process.exitCode = 1; });
