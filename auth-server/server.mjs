// RHF identity-only, synthetic-data prototype. Do not use for company records.
import {createServer} from 'node:http';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createRemoteJWKSet,jwtVerify} from 'jose';
const env=process.env;
const client=env.OPENAI_OAUTH_CLIENT_ID;
const method=env.OPENAI_OAUTH_TOKEN_AUTH_METHOD;
const secret=env.OPENAI_OAUTH_CLIENT_SECRET;
const allowed=(env.RHF_ALLOWED_EMAIL||'').trim().toLowerCase();
const pinnedSubject=env.RHF_ALLOWED_SUBJECT||'';
const origin='https://cavemanfocus.com';
const callback=origin+'/auth/openai/callback';
if(!client?.startsWith('oaiapp_')||!allowed.includes('@')||
 !['none','client_secret_basic','client_secret_post'].includes(method)||
 (method!=='none'&&!secret)) throw Error('Missing registered OpenAI OAuth configuration or authorized account');
const issuer='https://auth.openai.com';
const jwks=createRemoteJWKSet(new URL(issuer+'/.well-known/jwks.json'));
const transactions=new Map(), sessions=new Map();
const rand=()=>randomBytes(32).toString('base64url');
const equals=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const cookie=(name,value,age)=>name+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age;
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(s=>s.trim().split('=')).filter(a=>a.length===2));
const txnCookie='__Host-rhf-txn', sessionCookie='__Host-rhf-session';
const pendingMarkup="<p><strong>ChatGPT sign-in — activation pending.</strong> OpenAI OAuth client approval and a private application server are required.</p><button type=\"button\" disabled style=\"display:block;width:100%;border:1px solid #68717d;border-radius:9px;padding:13px;background:#272d35;color:#e4e8ed;font:inherit;font-weight:700\">Continue with ChatGPT (not active)</button>";
const portal=readFileSync(new URL('../index.html',import.meta.url),'utf8').replace(pendingMarkup,'<p>Private test workspace. Sign in using your authorized ChatGPT account.</p><a class="action" data-oai-siwc-button href="/auth/openai/start">Continue with ChatGPT</a>');
const assessment=readFileSync(new URL('../rhf-demo/index.html',import.meta.url),'utf8');
function base(res){res.setHeader('Cache-Control','no-store');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Strict-Transport-Security','max-age=31536000');}
function send(res,status,body,html=false){res.writeHead(status,{'Content-Type':html?'text/html; charset=utf-8':'text/plain; charset=utf-8'});res.end(body)}
function redirect(res,location){res.writeHead(303,{Location:location});res.end()}
function cleanup(){const now=Date.now();for(const [k,v] of transactions)if(v.exp<=now)transactions.delete(k);for(const [k,v] of sessions)if(v.exp<=now||v.idle<=now)sessions.delete(k)}
let boundSubject=pinnedSubject;
const app=createServer(async(req,res)=>{
 base(res);cleanup();
 const u=new URL(req.url,origin), c=cookies(req);
 if(req.headers.host!=='cavemanfocus.com')return send(res,400,'Invalid host');
 if(u.pathname==='/'&&req.method==='GET')return send(res,200,portal,true);
 if(u.pathname==='/rhf-demo/'&&req.method==='GET')return send(res,200,assessment,true);
 if(u.pathname==='/auth/openai/start'&&req.method==='GET'){
   if(transactions.size>=512)return send(res,429,'Try again later.');
   transactions.delete(c[txnCookie]);
   const key=rand(), verifier=rand(), state=rand(), nonce=rand();
   transactions.set(key,{verifier,state,nonce,exp:Date.now()+600000});
   res.setHeader('Set-Cookie',cookie(txnCookie,key,600));
   const target=new URL(issuer+'/api/accounts/authorize');
   target.search=new URLSearchParams({client_id:client,redirect_uri:callback,response_type:'code',scope:'openid profile email',state,nonce,code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'}).toString();
   return redirect(res,target.href);
 }
 if(u.pathname==='/auth/openai/callback'&&req.method==='GET'){
   const tx=transactions.get(c[txnCookie]);transactions.delete(c[txnCookie]);
   res.setHeader('Set-Cookie',cookie(txnCookie,'',0));
   if(!tx||!equals(u.searchParams.get('state'),tx.state)||u.searchParams.has('error')||!u.searchParams.get('code'))return send(res,400,'Sign-in rejected. Return to the homepage and retry.');
   try{
     const body=new URLSearchParams({grant_type:'authorization_code',client_id:client,code:u.searchParams.get('code'),redirect_uri:callback,code_verifier:tx.verifier});
     const headers={'Content-Type':'application/x-www-form-urlencoded'};
     if(method==='client_secret_post')body.set('client_secret',secret);
     if(method==='client_secret_basic'){const enc=v=>new URLSearchParams({v}).toString().slice(2);headers.Authorization='Basic '+Buffer.from(enc(client)+':'+enc(secret)).toString('base64');}
     const result=await fetch(issuer+'/api/accounts/oauth/token',{method:'POST',headers,body,redirect:'error',signal:AbortSignal.timeout(10000)});
     if(!result.ok)throw Error('Token exchange failed');
     const tokens=await result.json();
     const {payload:p}=await jwtVerify(tokens.id_token,jwks,{issuer,audience:client,algorithms:['RS256'],requiredClaims:['sub','exp','iat','nonce'],clockTolerance:5});
     if(!equals(p.nonce,tx.nonce)||typeof p.sub!=='string'||!p.sub.trim()||p.email_verified!==true||typeof p.email!=='string'||p.email.trim().toLowerCase()!==allowed||(boundSubject&&p.sub!==boundSubject))return send(res,403,'Account not authorized.');
     if(Array.isArray(p.aud)&&p.aud.length>1&&p.azp!==client)return send(res,403,'Account not authorized.');
     boundSubject=p.sub;
     if(sessions.size>=512)return send(res,429,'Try again later.');
     sessions.delete(c[sessionCookie]);const sid=rand();
     sessions.set(sid,{sub:p.sub,exp:Date.now()+3600000,idle:Date.now()+300000});
     res.setHeader('Set-Cookie',[cookie(txnCookie,'',0),cookie(sessionCookie,sid,3600)]);
     return redirect(res,'/app');
   }catch{return send(res,401,'Sign-in verification failed. Return to the homepage to retry.');}
 }
 if(u.pathname==='/auth/logout'&&req.method==='POST'){
   if(req.headers.origin!==origin)return send(res,403,'Origin not authorized.');
   sessions.delete(c[sessionCookie]);res.setHeader('Set-Cookie',cookie(sessionCookie,'',0));return redirect(res,'/');
 }
 if(['/app','/app/assessment'].includes(u.pathname)&&req.method==='GET'){
   const s=sessions.get(c[sessionCookie]);if(!s||s.sub!==boundSubject)return redirect(res,'/');
   s.idle=Math.min(s.exp,Date.now()+300000);
   if(u.pathname==='/app/assessment')return send(res,200,assessment,true);
   return send(res,200,'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>RHF private test</title><h1>RHF — authorized test session</h1><p>Synthetic information only. No company data storage is available.</p><p><a href="/app/assessment">Open test assessment</a></p><form method="post" action="/auth/logout"><button>Sign out</button></form></html>',true);
 }
 return send(res,404,'Not found');
});
app.requestTimeout=15000;app.headersTimeout=10000;
app.listen(Number(env.PORT||8080),'127.0.0.1');
