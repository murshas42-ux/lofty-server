import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const PUBLIC_KEYS = new Set([
  'loftyMenuV1','loftyBranchesV1','loftyBranchesDeletedV1','loftyBranchInfoV1',
  'loftyBranchCodesV1','loftyBranchHoursV1','loftyOffersV1','loftyPromoCodesV1',
  'loftyBabyCtlV1','loftyDrawerCtlV1','loftySectionTextV1','loftySiteCtlV1',
  'loftyShareUrlV1','loftyManagerContactV1','loftyJoinSettingsV1'
]);
// Authenticated shared owner data. Password/session keys are deliberately excluded:
// credentials live only in the users/sessions tables, never in synced state.
export const OWNER_KEYS = new Set([
  ...PUBLIC_KEYS,
  'loftyDemoOrdersV1','loftyBranchBillSeqV1','loftyBranchPayV1','loftyBranchPrintV1',
  'loftyPayMethodsV1','loftyPayDetailsV1','loftyComplaintsV1','loftyStaffV1',
  'loftyStockV1','loftyExpensesV1','loftyOwnerProfileV1','loftyPrivacyV1',
  'loftyLoginHistoryV1','loftyLoginAlertsV1','loftyPriceVoteV1','loftyUsersV1'
]);
const MAX_BODY = 2 * 1024 * 1024;
const hash = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}
export function verifyPassword(password, stored) {
  const [kind, salt, expected] = String(stored || '').split('$');
  if (kind !== 'scrypt' || !salt || !expected) return false;
  const actual = crypto.scryptSync(String(password), salt, 64);
  const exp = Buffer.from(expected, 'hex');
  return exp.length === actual.length && crypto.timingSafeEqual(exp, actual);
}

export class MemoryStore {
  constructor() { this.users=new Map(); this.sessions=new Map(); this.state=new Map(); this.records=[]; }
  async init(owner) {
    if (owner?.email && owner?.password && !this.users.has(owner.email.toLowerCase()))
      this.users.set(owner.email.toLowerCase(), {email:owner.email.toLowerCase(), role:'owner', passwordHash:hashPassword(owner.password), profile:{}});
  }
  async getUser(email){ return this.users.get(String(email).toLowerCase()) || null; }
  async createSession(tokenHash,userEmail,expires){ this.sessions.set(tokenHash,{userEmail,expires}); }
  async getSession(tokenHash){ const s=this.sessions.get(tokenHash); if(!s||s.expires<Date.now()) return null; return this.getUser(s.userEmail); }
  async deleteSession(tokenHash){ this.sessions.delete(tokenHash); }
  async updatePassword(email,passwordHash){ const u=await this.getUser(email); if(u)u.passwordHash=passwordHash; }
  async getState(keys){ return [...this.state.values()].filter(x=>keys.has(x.key)); }
  async putState(key,value,baseVersion){
    const cur=this.state.get(key); const version=(cur?.version||0)+1;
    if(baseVersion!=null && cur && baseVersion!==cur.version) return {conflict:true,current:cur};
    const row={key,value,version,updatedAt:new Date().toISOString()}; this.state.set(key,row); return row;
  }
  async addRecord(kind,data){ const row={id:crypto.randomUUID(),kind,data,createdAt:new Date().toISOString()}; this.records.push(row); return row; }
  async listRecords(kind){ return this.records.filter(r=>r.kind===kind).slice(-1000); }
}

export class PgStore {
  constructor(url){ this.url=url; }
  async init(owner){
    const { default: pg } = await import('pg');
    this.pool = new pg.Pool({connectionString:this.url, ssl:{rejectUnauthorized:false}, max:5});
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS lofty_users(email TEXT PRIMARY KEY, role TEXT NOT NULL DEFAULT 'owner', password_hash TEXT NOT NULL, profile JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
      CREATE TABLE IF NOT EXISTS lofty_sessions(token_hash TEXT PRIMARY KEY, user_email TEXT NOT NULL REFERENCES lofty_users(email) ON DELETE CASCADE, expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
      CREATE TABLE IF NOT EXISTS lofty_state(key TEXT PRIMARY KEY, value JSONB NOT NULL, version BIGINT NOT NULL DEFAULT 1, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
      CREATE TABLE IF NOT EXISTS lofty_records(id UUID PRIMARY KEY, kind TEXT NOT NULL, data JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
      CREATE INDEX IF NOT EXISTS lofty_records_kind_created ON lofty_records(kind, created_at DESC);
    `);
    if(owner?.email && owner?.password)
      await this.pool.query(`INSERT INTO lofty_users(email,password_hash) VALUES($1,$2) ON CONFLICT(email) DO NOTHING`,
        [owner.email.toLowerCase(), hashPassword(owner.password)]);
  }
  async getUser(email){ const r=await this.pool.query('SELECT email,role,password_hash AS "passwordHash",profile FROM lofty_users WHERE email=$1',[String(email).toLowerCase()]); return r.rows[0]||null; }
  async createSession(t,email,expires){ await this.pool.query('INSERT INTO lofty_sessions(token_hash,user_email,expires_at) VALUES($1,$2,$3)',[t,email,new Date(expires)]); }
  async getSession(t){ const r=await this.pool.query(`SELECT u.email,u.role,u.password_hash AS "passwordHash",u.profile FROM lofty_sessions s JOIN lofty_users u ON u.email=s.user_email WHERE s.token_hash=$1 AND s.expires_at>now()`,[t]); return r.rows[0]||null; }
  async deleteSession(t){ await this.pool.query('DELETE FROM lofty_sessions WHERE token_hash=$1',[t]); }
  async updatePassword(email,h){ await this.pool.query('UPDATE lofty_users SET password_hash=$2 WHERE email=$1',[email,h]); await this.pool.query('DELETE FROM lofty_sessions WHERE user_email=$1',[email]); }
  async getState(keys){ const r=await this.pool.query('SELECT key,value,version,updated_at AS "updatedAt" FROM lofty_state WHERE key=ANY($1)',[[...keys]]); return r.rows.map(x=>({...x,version:Number(x.version)})); }
  async putState(key,value,baseVersion){
    const cur=(await this.pool.query('SELECT key,value,version,updated_at AS "updatedAt" FROM lofty_state WHERE key=$1',[key])).rows[0];
    if(baseVersion!=null && cur && Number(baseVersion)!==Number(cur.version)) return {conflict:true,current:{...cur,version:Number(cur.version)}};
    const r=await this.pool.query(`INSERT INTO lofty_state(key,value,version) VALUES($1,$2,1)
      ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,version=lofty_state.version+1,updated_at=now()
      RETURNING key,value,version,updated_at AS "updatedAt"`,[key,JSON.stringify(value)]);
    return {...r.rows[0],version:Number(r.rows[0].version)};
  }
  async addRecord(kind,data){ const id=crypto.randomUUID(); const r=await this.pool.query('INSERT INTO lofty_records(id,kind,data) VALUES($1,$2,$3) RETURNING id,kind,data,created_at AS "createdAt"',[id,kind,JSON.stringify(data)]); return r.rows[0]; }
  async listRecords(kind){ const r=await this.pool.query('SELECT id,kind,data,created_at AS "createdAt" FROM lofty_records WHERE kind=$1 ORDER BY created_at DESC LIMIT 1000',[kind]); return r.rows.reverse(); }
}

// Security headers on EVERY response (JSON, errors and OPTIONS preflight).
// This is a JSON API, never an HTML document, so the CSP denies everything:
// nothing may load, embed or frame these responses. CORP is deliberately
// "cross-origin" (not same-origin/same-site) so the Lofty website on
// lofty-donut-demo.pages.dev can still fetch the API cross-origin; access
// stays controlled by CORS + the Bearer token, not by CORP.
export const SECURITY_HEADERS = {
  'strict-transport-security':'max-age=31536000; includeSubDomains',
  'x-content-type-options':'nosniff',
  'x-frame-options':'DENY',
  'referrer-policy':'no-referrer',
  'permissions-policy':'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()',
  'content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'cross-origin-opener-policy':'same-origin',
  'cross-origin-resource-policy':'cross-origin',
  'x-permitted-cross-domain-policies':'none'
};
function send(res,status,obj,headers={}){ const body=JSON.stringify(obj); res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...SECURITY_HEADERS,...headers}); res.end(body); }
async function body(req){ let n=0; const chunks=[]; for await(const c of req){n+=c.length; if(n>MAX_BODY) throw Object.assign(new Error('Body too large'),{status:413}); chunks.push(c);} if(!chunks.length)return {}; try{return JSON.parse(Buffer.concat(chunks).toString());}catch{throw Object.assign(new Error('Invalid JSON'),{status:400});} }
function sanitizeUsers(value){
  const strip=(o)=>{ if(Array.isArray(o))return o.map(strip); if(o&&typeof o==='object'){const out={};for(const[k,v]of Object.entries(o)){if(/pass|pin|salt|hash|secret|passkey|twofa|2fa|recovery/i.test(k))continue;out[k]=strip(v);}return out;} return o; };
  return strip(value);
}
function token(req){ const a=req.headers.authorization||''; return a.startsWith('Bearer ')?a.slice(7):null; }

export async function createApp({store, owner, allowedOrigins=[]}={}) {
  // allowedOrigins is accepted for backward compatibility but no longer
  // restricts CORS (see below).
  void allowedOrigins;
  await store.init(owner);
  const attempts=new Map();
  return http.createServer(async(req,res)=>{
    const origin=req.headers.origin;
    // CORS: reflect ANY Origin back exactly (ACAO echo) — https/http sites,
    // http://localhost / 127.0.0.1 dev servers, and app/WebView schemes such
    // as capacitor://localhost, ionic://localhost, app://…, muse://…,
    // file://, plus the serialized opaque origin "null" sent by a sandboxed
    // iframe (e.g. the Muse app preview, which has no allow-same-origin).
    // Safe here because auth is a Bearer token in the Authorization header —
    // no cookies/credentials are used, so no Access-Control-Allow-Credentials
    // is ever sent and a cross-origin page cannot ride an ambient session;
    // reflecting the origin grants no access without the token. Echoing the
    // exact value (not "*") is required for "null"/file/app origins to pass
    // the browser's CORS check. Only values shaped like a serialized origin
    // (a scheme, optionally followed by //host, no spaces/control chars) or
    // "null" are echoed, which also prevents response-header injection.
    const originAllowed = typeof origin==='string' && origin.length<=2048 &&
      (origin==='null' || /^[A-Za-z][A-Za-z0-9+.-]*:(\/\/[^\s\u0000-\u001f\u007f]*)?$/.test(origin));
    const cors = origin && originAllowed ? {
      'access-control-allow-origin':origin,'access-control-allow-headers':'authorization,content-type',
      'access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS',
      'access-control-max-age':'86400','vary':'Origin'}:{};
    if(req.method==='OPTIONS'){res.writeHead(204,{'cache-control':'no-store',...SECURITY_HEADERS,...cors});return res.end();}
    const url=new URL(req.url,'http://localhost');
    const json=(s,o)=>send(res,s,o,cors);
    try{
      if(url.pathname==='/healthz') return json(200,{ok:true,service:'lofty-donuts-server',database:store instanceof PgStore?'neon-postgres':'memory-test'});
      if(url.pathname==='/'&&req.method==='GET') return json(200,{ok:true,service:'Lofty Donuts Server',health:'/healthz'});
      const authUser=async()=>{const t=token(req); return t?store.getSession(hash(t)):null;};
      if(url.pathname==='/api/auth/login'&&req.method==='POST'){
        const ip=req.socket.remoteAddress||'unknown'; const now=Date.now();
        const recent=(attempts.get(ip)||[]).filter(x=>now-x<15*60e3);
        if(recent.length>=10) return json(429,{error:'Too many login attempts. Try again later.'});
        const {email,password}=await body(req); const user=email?await store.getUser(email):null;
        if(!user||!verifyPassword(password||'',user.passwordHash)){recent.push(now);attempts.set(ip,recent);return json(401,{error:'Invalid email or password'});}
        const t=crypto.randomBytes(32).toString('base64url');
        await store.createSession(hash(t),user.email,now+7*24*60*60e3);
        return json(200,{token:t,user:{email:user.email,role:user.role,profile:user.profile||{}}});
      }
      if(url.pathname==='/api/auth/me'&&req.method==='GET'){const u=await authUser();return u?json(200,{user:{email:u.email,role:u.role,profile:u.profile||{}}}):json(401,{error:'Login required'});}
      if(url.pathname==='/api/auth/logout'&&req.method==='POST'){const t=token(req);if(t)await store.deleteSession(hash(t));return json(200,{ok:true});}
      if(url.pathname==='/api/auth/change-password'&&req.method==='POST'){
        const u=await authUser(); if(!u)return json(401,{error:'Login required'});
        const {currentPassword,newPassword}=await body(req);
        if(!verifyPassword(currentPassword||'',u.passwordHash))return json(401,{error:'Current password is wrong'});
        if(String(newPassword||'').length<10)return json(400,{error:'New password must be at least 10 characters'});
        await store.updatePassword(u.email,hashPassword(newPassword)); return json(200,{ok:true,loginAgain:true});
      }
      if(url.pathname==='/api/state'&&req.method==='GET'){
        const u=await authUser(); const rows=await store.getState(u?OWNER_KEYS:PUBLIC_KEYS);
        return json(200,{authenticated:!!u,state:Object.fromEntries(rows.map(r=>[r.key,{value:r.value,version:r.version,updatedAt:r.updatedAt}]))});
      }
      const stateMatch=url.pathname.match(/^\/api\/state\/([A-Za-z0-9_-]+)$/);
      if(stateMatch&&req.method==='PUT'){
        const u=await authUser(); if(!u)return json(401,{error:'Login required'});
        const key=decodeURIComponent(stateMatch[1]); if(!OWNER_KEYS.has(key))return json(400,{error:'State key not allowed'});
        let {value,baseVersion,version}=await body(req); if(value===undefined)return json(400,{error:'value required'});
        if(key==='loftyUsersV1') value=sanitizeUsers(value);
        const row=await store.putState(key,value,baseVersion??version);
        return row.conflict?json(409,{error:'Newer data exists on server',current:row.current}):json(200,row);
      }
      if((url.pathname==='/api/orders'||url.pathname==='/api/complaints')&&req.method==='POST'){
        const kind=url.pathname.endsWith('orders')?'order':'complaint'; const data=await body(req);
        if(!data||typeof data!=='object'||Array.isArray(data))return json(400,{error:'Object required'});
        const row=await store.addRecord(kind,data); return json(201,row);
      }
      if((url.pathname==='/api/orders'||url.pathname==='/api/complaints')&&req.method==='GET'){
        const u=await authUser(); if(!u)return json(401,{error:'Login required'});
        return json(200,{records:await store.listRecords(url.pathname.endsWith('orders')?'order':'complaint')});
      }
      return json(404,{error:'Not found'});
    }catch(e){ return json(e.status||500,{error:e.status?e.message:'Server error'}); }
  });
}

if(import.meta.url===pathToFileURL(process.argv[1]).href){
  const databaseUrl=process.env.DATABASE_URL;
  if(process.env.NODE_ENV==='production'&&!databaseUrl){console.error('DATABASE_URL is required in production');process.exit(1);}
  const store=databaseUrl?new PgStore(databaseUrl):new MemoryStore();
  const origins=[...new Set(['https://lofty-donut-demo.pages.dev','https://muse.ai',
    ...(process.env.ALLOWED_ORIGINS||'').split(',').map(s=>s.trim().replace(/\/+$/,'')).filter(Boolean)])];
  const app=await createApp({store,owner:{email:process.env.OWNER_EMAIL,password:process.env.OWNER_PASSWORD},allowedOrigins:origins});
  const port=Number(process.env.PORT||3000);
  app.listen(port,()=>console.log(`Lofty Donuts server listening on ${port}`));
}
