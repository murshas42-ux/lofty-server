import test from 'node:test';
import assert from 'node:assert/strict';
import {createApp, MemoryStore} from '../server.js';

test('auth, shared state, orders and security boundaries', async (t)=>{
  const app=await createApp({store:new MemoryStore(),owner:{email:'owner@lofty.demo',password:'Lofty@12345'},allowedOrigins:['https://lofty-donut-demo.pages.dev']});
  await new Promise(r=>app.listen(0,r)); t.after(()=>app.close());
  const base=`http://127.0.0.1:${app.address().port}`;
  const call=async(path,opts={})=>{const r=await fetch(base+path,{...opts,headers:{'content-type':'application/json',...(opts.headers||{})}});return {status:r.status,data:await r.json()};};
  assert.equal((await call('/healthz')).data.ok,true);
  assert.equal((await call('/api/state/loftyStaffV1',{method:'PUT',body:JSON.stringify({value:[]})})).status,401);
  assert.equal((await call('/api/auth/login',{method:'POST',body:JSON.stringify({email:'owner@lofty.demo',password:'wrong'})})).status,401);
  const login=await call('/api/auth/login',{method:'POST',body:JSON.stringify({email:'owner@lofty.demo',password:'Lofty@12345'})});
  assert.equal(login.status,200); assert.ok(login.data.token);
  const auth={authorization:'Bearer '+login.data.token};
  // Phone A writes staff/stock/expenses/profile; phone B (same account) reads them.
  for(const [key,value] of [['loftyStaffV1',[{name:'A'}]],['loftyStockV1',[{item:'Glaze',qty:12}]],['loftyExpensesV1',[{amount:5}]],['loftyOwnerProfileV1',{name:'Owner'}],['loftyMenuV1',[{name:'Glaze'}]]]){
    const r=await call('/api/state/'+key,{method:'PUT',headers:auth,body:JSON.stringify({value})});
    assert.equal(r.status,200,key);
  }
  const shared=await call('/api/state',{headers:auth});
  assert.equal(shared.data.state.loftyStockV1.value[0].qty,12);
  assert.equal(shared.data.state.loftyStaffV1.value[0].name,'A');
  // Public visitors see menu only, not staff/stock/expenses/profile.
  const pub=await call('/api/state');
  assert.ok(pub.data.state.loftyMenuV1); assert.equal(pub.data.state.loftyStaffV1,undefined);
  // Users sync is sanitized server-side; session keys can never be synced.
  const users=await call('/api/state/loftyUsersV1',{method:'PUT',headers:auth,body:JSON.stringify({value:[{email:'a@b.c',password:'x',pinHash:'y'}],version:null})});
  assert.equal(users.status,200); assert.equal(users.data.value[0].password,undefined); assert.equal(users.data.value[0].pinHash,undefined);
  assert.equal((await call('/api/state/loftyOwnerSessionV1',{method:'PUT',headers:auth,body:JSON.stringify({value:{}})})).status,400);
  // Public order creation, owner-only order reading (sales source).
  assert.equal((await call('/api/orders',{method:'POST',body:JSON.stringify({branch:'Zallaq',total:0.8})})).status,201);
  assert.equal((await call('/api/orders')).status,401);
  const orders=await call('/api/orders',{headers:auth});
  assert.equal(orders.data.records[0].data.total,0.8);
  // Version conflict protects against one phone overwriting newer data.
  const conflict=await call('/api/state/loftyStockV1',{method:'PUT',headers:auth,body:JSON.stringify({value:[],baseVersion:999})});
  assert.equal(conflict.status,409);
});

test('CORS reflects ANY origin and handles OPTIONS preflight', async (t)=>{
  const app=await createApp({store:new MemoryStore(),allowedOrigins:['https://lofty-donut-demo.pages.dev/']});
  await new Promise(r=>app.listen(0,r)); t.after(()=>app.close());
  const base=`http://127.0.0.1:${app.address().port}`;
  const origin='https://lofty-donut-demo.pages.dev';
  const pre=await fetch(base+'/api/state',{method:'OPTIONS',headers:{origin,'access-control-request-method':'PUT','access-control-request-headers':'authorization,content-type'}});
  assert.equal(pre.status,204);
  assert.equal(pre.headers.get('access-control-allow-origin'),origin);
  assert.match(pre.headers.get('access-control-allow-methods'),/PUT/);
  assert.match(pre.headers.get('access-control-allow-headers'),/authorization/);
  // Bearer-token auth, no cookies: credentials must never be allowed.
  assert.equal(pre.headers.get('access-control-allow-credentials'),null);
  const health=await fetch(base+'/healthz',{headers:{origin}});
  assert.equal(health.headers.get('access-control-allow-origin'),origin);
  // Any other HTTPS origin (e.g. an artifact-preview subdomain) is reflected.
  const preview=await fetch(base+'/healthz',{headers:{origin:'https://some-preview.example'}});
  assert.equal(preview.headers.get('access-control-allow-origin'),'https://some-preview.example');
  const previewPre=await fetch(base+'/api/state',{method:'OPTIONS',headers:{origin:'https://some-preview.example','access-control-request-method':'PUT','access-control-request-headers':'authorization,content-type'}});
  assert.equal(previewPre.status,204);
  assert.equal(previewPre.headers.get('access-control-allow-origin'),'https://some-preview.example');
  // Sandboxed iframe (e.g. Muse app preview) sends Origin: null, the
  // serialized opaque origin. Reflect "null" exactly so its non-credentialed
  // Bearer-token requests pass CORS, on both actual and preflight requests.
  const nullHealth=await fetch(base+'/healthz',{headers:{origin:'null'}});
  assert.equal(nullHealth.status,200);
  assert.equal(nullHealth.headers.get('access-control-allow-origin'),'null');
  assert.equal(nullHealth.headers.get('access-control-allow-credentials'),null);
  const nullPre=await fetch(base+'/api/state',{method:'OPTIONS',headers:{origin:'null','access-control-request-method':'PUT','access-control-request-headers':'authorization,content-type'}});
  assert.equal(nullPre.status,204);
  assert.equal(nullPre.headers.get('access-control-allow-origin'),'null');
  assert.match(nullPre.headers.get('access-control-allow-methods'),/PUT/);
  assert.match(nullPre.headers.get('access-control-allow-headers'),/authorization/);
  assert.equal(nullPre.headers.get('access-control-allow-credentials'),null);
  // ANY other origin is echoed exactly, on actual and preflight requests,
  // and credentials are never allowed: https/http sites, localhost dev,
  // and app/WebView schemes (Capacitor/Ionic/app/muse/file).
  const anyOrigins=[
    'https://some-preview.example','https://muse.ai','https://lofty-donut-demo.pages.dev',
    'http://evil.example','http://localhost','http://localhost:5173','http://127.0.0.1:3000',
    'https://localhost','capacitor://localhost','ionic://localhost',
    'app://lofty','muse://app','muse://preview.example','file://','file://localhost','null'
  ];
  for(const o of anyOrigins){
    const actual=await fetch(base+'/healthz',{headers:{origin:o}});
    assert.equal(actual.status,200,o);
    assert.equal(actual.headers.get('access-control-allow-origin'),o,o);
    assert.equal(actual.headers.get('access-control-allow-credentials'),null,o);
    assert.equal(actual.headers.get('vary'),'Origin',o);
    const preflight=await fetch(base+'/api/state',{method:'OPTIONS',headers:{origin:o,'access-control-request-method':'PUT','access-control-request-headers':'authorization,content-type'}});
    assert.equal(preflight.status,204,o);
    assert.equal(preflight.headers.get('access-control-allow-origin'),o,o);
    assert.match(preflight.headers.get('access-control-allow-methods'),/GET,POST,PUT,DELETE,OPTIONS/,o);
    assert.match(preflight.headers.get('access-control-allow-headers'),/authorization,content-type/,o);
    assert.equal(preflight.headers.get('access-control-allow-credentials'),null,o);
  }
  // No Origin header: no CORS headers (same-origin / non-browser clients).
  const noOrigin=await fetch(base+'/healthz');
  assert.equal(noOrigin.headers.get('access-control-allow-origin'),null);
  // Values that are not shaped like a serialized origin are not echoed
  // (guards against response-header injection); browsers never send these.
  const garbage=await fetch(base+'/healthz',{headers:{origin:'not a url'}});
  assert.equal(garbage.headers.get('access-control-allow-origin'),null);
});

test('security headers on every response, CORS still works', async (t)=>{
  const app=await createApp({store:new MemoryStore()});
  await new Promise(r=>app.listen(0,r)); t.after(()=>app.close());
  const base=`http://127.0.0.1:${app.address().port}`;
  const origin='https://lofty-donut-demo.pages.dev';
  const expected={
    'strict-transport-security':'max-age=31536000; includeSubDomains',
    'x-content-type-options':'nosniff',
    'x-frame-options':'DENY',
    'referrer-policy':'no-referrer',
    'cross-origin-opener-policy':'same-origin',
    'cross-origin-resource-policy':'cross-origin',
    'x-permitted-cross-domain-policies':'none'
  };
  const check=(res,label)=>{
    for(const [k,v] of Object.entries(expected)) assert.equal(res.headers.get(k),v,`${label} ${k}`);
    assert.match(res.headers.get('permissions-policy')||'',/camera=\(\)/,label);
    assert.match(res.headers.get('permissions-policy')||'',/microphone=\(\)/,label);
    assert.match(res.headers.get('permissions-policy')||'',/geolocation=\(\)/,label);
    assert.match(res.headers.get('content-security-policy')||'',/default-src 'none'/,label);
    assert.match(res.headers.get('content-security-policy')||'',/frame-ancestors 'none'/,label);
  };
  // 200 health, 404, 401 and OPTIONS preflight all carry the headers.
  const health=await fetch(base+'/healthz',{headers:{origin}});
  assert.equal(health.status,200); check(health,'healthz');
  assert.equal(health.headers.get('access-control-allow-origin'),origin);
  const notFound=await fetch(base+'/nope',{headers:{origin}});
  assert.equal(notFound.status,404); check(notFound,'404');
  const unauth=await fetch(base+'/api/orders',{headers:{origin}});
  assert.equal(unauth.status,401); check(unauth,'401');
  const pre=await fetch(base+'/api/state',{method:'OPTIONS',headers:{origin,'access-control-request-method':'PUT'}});
  assert.equal(pre.status,204); check(pre,'OPTIONS');
  assert.equal(pre.headers.get('access-control-allow-origin'),origin);
  assert.equal(pre.headers.get('access-control-allow-credentials'),null);
});
