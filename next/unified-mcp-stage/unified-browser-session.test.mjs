import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createBrowserSessionIntegration} from '../owner-on-demand-passphrase-session-stage/browser-session-integration.mjs';
import {PROPOSED_SCOPE} from '../owner-on-demand-passphrase-session-stage/core.mjs';
import {UnifiedOAuthStore,enabledUnified} from './unified-auth.mjs';
const origin='http://127.0.0.1:18817',resource='https://dummy.invalid/mcp';
function fixture(t,{oneOff=false,timeout=900000,idle=300000}={}){
 const dir=mkdtempSync(join(tmpdir(),'browser-session-fixture-'));chmodSync(dir,0o700);t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 let now=1700000000000,locked=false,online=true,revoked=false,signCount=0,sendCount=0,readCount=0,changeIdentity=false;
 const opts={manualEnabled:true,historyEnabled:true,groupEnabled:true,onDemandEnabled:true}, ownerSubject='dummy-owner',clientId='dummy-client';
 const store=new UnifiedOAuthStore(join(dir,'synthetic-grants.json'),{resource,ownerSubject,opts,clock:()=>now,endsAt:now+3600000,accessMs:3600000});
 const scope=enabledUnified(opts).join(' '),proof=store.bindFreshConsent({clientId,scope,resource,verifiedOwnerForm:true,nativeConsent:true});
 const token=store.issueAfterPkce({proof,clientId,scope,resource,verifiedPkce:true}).access_token;
 const entry={subject:ownerSubject};
 const i=createBrowserSessionIntegration({enabled:true,resource,ownerSubject:entry.subject,verifyAccessToken:x=>!revoked?store.verifyOnDemand(x):null,verifyPassphrase:async value=>{signCount++;return value==='fixture-secret-never-real'},localOrigin:origin,ledgerDirectory:dir,clock:()=>now,sessionMaxMs:timeout,idleMaxMs:idle,lockGuard:()=>!locked,connected:()=>online,blocked:()=>false,
 resolveExact:async({kind,target})=>kind==='direct'&&target==='+15550001111'?{kind,exactTarget:target,verified:true,consent:!oneOff,consentPending:oneOff,self:false,binding:changeIdentity?'changed':'binding',id:'dummy-contact',localLabel:'Dummy A +15550001111'}:null,
 readScoped:async()=>{readCount++;return {status:'no_anchor'}},sendExact:async()=>{sendCount++;return true}});
 const call=async(name,args={},auth='Bearer '+token)=>await i.remoteRpc({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}},auth);
 const data=r=>JSON.parse(r.result?.content?.[0]?.text??'null');
 const prep=async args=>data(await call('prepare_owner_on_demand',args??{kind:'direct',target:'+15550001111',intent:'send',text:'Synthetic dummy message'}));
 const request=(id,method='GET',headers={},body)=>i.handle(new Request(origin+'/review?id='+id,{method,headers:{host:'127.0.0.1:18817',...headers},...(body?{body}: {})}),{loopback:true});
 const extract=html=>({csrf:html.match(/name="csrf" value="([^"]+)"/)?.[1],challenge:html.match(/name="challenge" value="([^"]+)"/)?.[1]});
 const post=(id,cookie,fields,override={})=>request(id,'POST',{origin,'sec-fetch-site':'same-origin','sec-fetch-mode':'navigate','sec-fetch-dest':'document','content-type':'application/x-www-form-urlencoded',cookie,...override},new URLSearchParams(fields).toString());
 const login=async id=>{
  const get=await request(id),page=await get.text(),bootstrap=get.headers.getSetCookie()[0].split(';')[0],csrf=extract(page).csrf;
  assert.match(page,/Login pemilik/);assert.match(get.headers.getSetCookie()[0],/HttpOnly; Secure; SameSite=Strict/);
  const done=await post(id,bootstrap,{action:'login',csrf,passphrase:'fixture-secret-never-real'});assert.equal(done.status,303);
  return done.headers.getSetCookie()[0].split(';')[0];
 };
 const review=async(id,cookie)=>{const r=await request(id,'GET',{cookie});const text=await r.text();assert.equal(r.status,200);assert.match(text,/Target terverifikasi/);return {text,...extract(text)};};
 const approve=(id,cookie,{csrf,challenge},consent)=>post(id,cookie,{action:'approve',csrf,challenge,...(consent?{consent:'yes'}:{})});
 return {i,call,data,prep,request,post,login,review,approve,counts:()=>({signCount,sendCount,readCount}),advance:x=>{now+=x},lock:()=>{locked=true},disconnect:()=>{online=false},revoke:()=>{revoked=true},mutate:()=>{changeIdentity=true}};
}
test('actual handler local passphrase login once, two exact browser reviews, no automatic action',async t=>{
 const f=fixture(t),p=await f.prep();assert.match(p.review_url,/\/review\?id=[a-f0-9-]+$/);assert.doesNotMatch(p.review_url,/1555|Synthetic/);
 const c=await f.login(p.request_id),v=await f.review(p.request_id,c);assert.match(v.text,/Synthetic dummy message/);
 assert.equal(f.counts().signCount,1);assert.equal(f.counts().sendCount,0);
 assert.equal((await f.approve(p.request_id,c,v)).status,200);assert.equal(f.counts().sendCount,0);
 assert.equal(f.data(await f.call('execute_owner_on_demand',{request_id:p.request_id})).status,'submitted_to_whatsapp');
 assert.equal(f.counts().sendCount,1);assert.ok((await f.call('execute_owner_on_demand',{request_id:p.request_id})).error);
 const next=await f.prep({kind:'direct',target:'+15550001111',intent:'read',count:3}),w=await f.review(next.request_id,c);
 assert.match(w.text,/maksimal 3/);assert.equal(f.counts().signCount,1);
 assert.equal((await f.approve(next.request_id,c,w)).status,200);assert.equal(f.counts().readCount,0);
 assert.equal(f.data(await f.call('execute_owner_on_demand',{request_id:next.request_id})).status,'no_anchor');assert.equal(f.counts().readCount,1);
});
test('missing or wrong auth, malformed payload, remote approval and non-loopback fail',async t=>{
 const f=fixture(t);assert.ok((await f.call('prepare_owner_on_demand',{},'Bearer invalid')).error);
 assert.ok((await f.call('approve_owner_on_demand',{})).error);
 assert.ok((await f.call('prepare_owner_on_demand',{kind:'group',target:'dummy',intent:'read',count:1})).error);
 const p=await f.prep();assert.equal((await f.i.handle(new Request(p.review_url,{headers:{host:'127.0.0.1:18817'}}))).status,403);
 assert.equal((await f.request(p.request_id,'GET',{'x-forwarded-for':'1.2.3.4'})).status,403);
 assert.ok((await f.call('execute_owner_on_demand',{request_id:p.request_id})).error);
});
test('one-off consent must be attested explicitly; actual handler denies forged CSRF/origin',async t=>{
 const f=fixture(t,{oneOff:true}),p=await f.prep(),c=await f.login(p.request_id),v=await f.review(p.request_id,c);
 assert.match(v.text,/Kontak ini mengetahui/);
 assert.equal((await f.approve(p.request_id,c,v)).status,403);
 assert.equal((await f.post(p.request_id,c,{action:'approve',csrf:v.csrf,challenge:v.challenge,consent:'yes'},{origin:'null'})).status,403);
 assert.equal((await f.approve(p.request_id,c,{...v,csrf:'x'.repeat(43)},true)).status,403);
 assert.equal((await f.approve(p.request_id,c,v,true)).status,200);
 assert.equal((await f.approve(p.request_id,c,v,true)).status,403);
});
test('cancel, later same authenticated session, durable duplicate denial',async t=>{
 const f=fixture(t),p=await f.prep(),c=await f.login(p.request_id),v=await f.review(p.request_id,c);
 assert.equal((await f.post(p.request_id,c,{action:'cancel',csrf:v.csrf,challenge:v.challenge})).status,200);
 assert.ok((await f.call('execute_owner_on_demand',{request_id:p.request_id})).error);
 const next=await f.prep(),w=await f.review(next.request_id,c);assert.equal((await f.approve(next.request_id,c,w)).status,200);
 assert.equal(f.data(await f.call('execute_owner_on_demand',{request_id:next.request_id})).status,'submitted_to_whatsapp');
 const again=await f.prep(),z=await f.review(again.request_id,c);assert.equal((await f.approve(again.request_id,c,z)).status,200);
 assert.ok((await f.call('execute_owner_on_demand',{request_id:again.request_id})).error);assert.equal(f.counts().sendCount,1);assert.equal(f.counts().signCount,1);
});
test('absolute and idle limits invalidate old cookie',async t=>{
 const f=fixture(t,{timeout:30000,idle:10000}),p=await f.prep(),c=await f.login(p.request_id),v=await f.review(p.request_id,c);
 f.advance(11000);assert.equal((await f.approve(p.request_id,c,v)).status,403);
 assert.equal(f.counts().sendCount,0);
});
test('lock, disconnect, revocation, identity change invalidate approval before transport',async t=>{
 for(const event of ['lock','disconnect','revoke','mutate']){
  const f=fixture(t),p=await f.prep(),c=await f.login(p.request_id),v=await f.review(p.request_id,c);
  assert.equal((await f.approve(p.request_id,c,v)).status,200);f[event]();
  assert.ok((await f.call('execute_owner_on_demand',{request_id:p.request_id})).error,event);
  assert.equal(f.counts().sendCount,0,event);
 }
});
test('actual loopback listener rejects unrelated route and uses review security headers',async t=>{
 const f=fixture(t); await f.i.listen();t.after(()=>f.i.close());
 const p=await f.prep(),response=await fetch(p.review_url);
 assert.equal(response.status,200);assert.match(await response.text(),/Login pemilik/);
 assert.match(response.headers.get('set-cookie'),/HttpOnly; Secure; SameSite=Strict/);
 assert.equal(response.headers.get('referrer-policy'),'strict-origin');
 const denied=await fetch(origin+'/unrelated');assert.equal(denied.status,403);
});
test('absolute session expiry separated from idle expiry and explicit Stop revoke',async t=>{
 const f=fixture(t,{timeout:10000,idle:300000}),p=await f.prep(),c=await f.login(p.request_id),v=await f.review(p.request_id,c);
 f.advance(10001);assert.equal((await f.approve(p.request_id,c,v)).status,403);
 const g=fixture(t),q=await g.prep(),d=await g.login(q.request_id),w=await g.review(q.request_id,d);
 assert.equal((await g.post(q.request_id,d,{action:'stop',csrf:w.csrf,challenge:w.challenge})).status,200);
 assert.ok((await g.call('execute_owner_on_demand',{request_id:q.request_id})).error);
 const next=await g.prep();assert.match(await (await g.request(next.request_id,'GET',{cookie:d})).text(),/Login pemilik/);
});
test('wrong password cannot create session; boot challenge consumed once; no password accepted by MCP',async t=>{
 const f=fixture(t),p=await f.prep(),g=await f.request(p.request_id),html=await g.text(),boot=g.headers.getSetCookie()[0].split(';')[0];
 const csrf=html.match(/name="csrf" value="([^"]+)"/)[1];
 const wrong=await f.post(p.request_id,boot,{action:'login',csrf,passphrase:'bad-fake-passphrase'});
 assert.equal(wrong.status,403);assert.doesNotMatch(await wrong.text(),/bad-fake-passphrase/);
 assert.equal(wrong.headers.getSetCookie().length,0);
 assert.equal((await f.post(p.request_id,boot,{action:'login',csrf,passphrase:'fixture-secret-never-real'})).status,403);
 assert.ok((await f.call('owner_on_demand_status',{request_id:p.request_id,passphrase:'fixture-secret-never-real'})).error);
 assert.equal(f.counts().sendCount,0);
});
