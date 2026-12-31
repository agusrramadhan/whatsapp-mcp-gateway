// Exercise exact generated candidate HTTP handler using synthetic fixtures.
// Never import or run the actual gateway module, transport, launch agent or account.
import test from 'node:test';import assert from 'node:assert/strict';
import http from 'node:http';import vm from 'node:vm';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {UnifiedOAuthStore,enabledUnified,normalizeUnified,selectUnified,unifiedDiscovery,unifiedRequired,onDemandTool,PROPOSED_SCOPE} from './unified-auth.mjs';
import {proposedTools} from '../owner-on-demand-passphrase-session-stage/core.mjs';
import {hasScope,routeFor} from '../owner-manual-auth.mjs';
import {missingScopes,scopeChallenge,toolAuthError} from '../scope-discovery.staged.mjs';
const candidate=readFileSync(new URL('../../gateway-unified.mjs',import.meta.url),'utf8');
const handler=candidate.slice(candidate.indexOf('const server=http.createServer'),candidate.indexOf('const ownerSocketPath='));
const origin='https://fixture.invalid',resource=origin+'/mcp',redirect='https://chatgpt.com/connector_platform_oauth_redirect',ownerCode='synthetic-only';
const json=(r,s,v,h={})=>{r.writeHead(s,{'Content-Type':'application/json',...h});r.end(JSON.stringify(v))};
const html=(r,s,v)=>{r.writeHead(s,{'Content-Type':'text/html'});r.end(v)};
const body=async req=>{let out='';for await(const part of req){out+=part;if(out.length>32768)throw Error()}return out};
const token=()=>randomBytes(32).toString('base64url'),eq=(a,b)=>typeof a==='string'&&a===b,esc=s=>String(s);
async function use(t,fn,{bootstrapOnly=false}={}) {
 const dir=mkdtempSync(join(tmpdir(),'unified-http-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const scopeOpts={manualEnabled:true,historyEnabled:true,groupEnabled:true,onDemandEnabled:true},oauth=new UnifiedOAuthStore(join(dir,'new.json'),{ownerSubject:'fixture-owner',scopeOpts,opts:scopeOpts,resource,endsAt:Date.now()+3600000});
 const oldCalls=[],newCalls=[],entry=p=>({jsonrpc:'2.0',id:p.id,result:{content:[{type:'text',text:'synthetic-status'}]}});
 const bridge={connected:false,groupAuto:{subs:new Map(),rpc:async p=>entry(p)},manual:{rpc:async p=>entry(p)},history:{rpc:async p=>entry(p)},rpc:async p=>{if(p.method==='tools/list')return {result:{tools:[{name:'bridge_status',inputSchema:{type:'object'}}]}};if(p.method==='events/list')return{result:{events:[]}};oldCalls.push(p.method);return entry(p)}};
 const runtime={remoteRpc:async p=>{newCalls.push(p.params.name);return entry(p)}};
 const ctx={http,URL,URLSearchParams,createHash,token,eq,esc,json,html,body,origin,oauth,scopeOpts,enabledUnified,selectUnified,unifiedDiscovery,unifiedRequired,onDemandTool,PROPOSED_SCOPE,proposedTools,hasScope,routeFor,missingScopes,scopeChallenge,toolAuthError,legacyNormalize:s=>normalizeUnified(s,scopeOpts),auth:req=>oauth.scopeFor(req.headers.authorization?.replace(/^Bearer /,''),resource),challenge:(r,required)=>json(r,401,{error:'authentication_required'},{'WWW-Authenticate':scopeChallenge({origin,scope:null,required,enabled:enabledUnified(scopeOpts),error:'invalid_token'})}),validRedirect:v=>v===redirect,clients:new Map(),forms:new Map(),authorizations:new Map(),ownerCode,bad:0,persistVerifiedClient:()=>{},bridge,bootstrapOnly,v2Stopped:false,v2:()=>runtime,manualEnabled:true,historyEnabled:true,groupEnabled:true,dashboardMode:true,naturalTest:false,contactTest:false,ownerMode:false,extraTools:[],manualTools:[],targetedTools:[],groupAutoTools:[],groupAutoEvent:{},console:{log:()=>{}},Date};
 const server=vm.runInNewContext(handler+'\nserver;',ctx);
 await new Promise((resolve,reject)=>server.listen(0,'127.0.0.1',resolve).on('error',reject));
 t.after(()=>new Promise(r=>server.close(r)));
 const base='http://127.0.0.1:'+server.address().port,get=(p,init)=>fetch(base+p,{...init,redirect:'manual'}),post=(p,params)=>get(p,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(params)});
 const rpc=async(name,access,args={})=>{const r=await get('/mcp',{method:'POST',headers:{'Content-Type':'application/json',...(access?{Authorization:'Bearer '+access}:{})},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});return{status:r.status,body:await r.json(),challenge:r.headers.get('www-authenticate')}};
 const grant=async(scope,check=true,verifierOverride=null)=>{
  const reg=await get('/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({redirect_uris:[redirect]})});assert.equal(reg.status,201);const {client_id}=await reg.json(),code_verifier='x'.repeat(64);
  const qs=new URLSearchParams({client_id,redirect_uri:redirect,response_type:'code',code_challenge_method:'S256',code_challenge:createHash('sha256').update(code_verifier).digest('base64url'),state:'fixture-state',resource,scope});
  const page=await get('/authorize?'+qs);assert.equal(page.status,200);const source=await page.text(),form=source.match(/name="form" value="([^"]+)"/)?.[1];assert.ok(form);assert.equal(source.includes('native_scope_consent'),scope.includes(PROPOSED_SCOPE));
  const approved=await post('/authorize',{form,owner_code:ownerCode,manual_scope_consent:'yes',history_scope_consent:'yes',group_scope_consent:'yes',...(check?{native_scope_consent:'yes'}:{})});
  if(approved.status!==303)return {status:approved.status};
  const code=new URL(approved.headers.get('location')).searchParams.get('code');
  const exchange=await post('/token',{grant_type:'authorization_code',client_id,redirect_uri:redirect,code_verifier:verifierOverride??code_verifier,resource,code});
  return{status:exchange.status,...await exchange.json(),client_id};
 };
 await fn({get,post,rpc,grant,newCalls,oldCalls,all:enabledUnified(scopeOpts).join(' ')});
}
test('generated HTTP candidate exposes one scoped catalog and no second issuer',t=>use(t,async f=>{
 const meta=await (await f.get('/.well-known/oauth-protected-resource/mcp')).json();assert.deepEqual(meta.scopes_supported,f.all.split(' '));assert.equal((await f.get('/on-demand/authorize')).status,404);
 const disc=await f.get('/mcp',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'})});const tools=(await disc.json()).result.tools;assert.ok(tools.find(x=>x.name==='prepare_owner_on_demand'));assert.ok(tools.find(x=>x.name==='bridge_status'));assert.equal(new Set(tools.map(t=>t.name)).size,tools.length);
 assert.equal((await f.rpc('prepare_owner_on_demand')).status,401);assert.equal(f.newCalls.length,0);
}));
test('combined grant requires real owner scope checkbox, PKCE and one issuer; dashboard-only denied',t=>use(t,async f=>{
 assert.equal((await f.grant(f.all,false)).status,403);
 assert.equal((await f.grant(f.all,true,'z'.repeat(64))).status,400);
 const legacy=await f.grant('demo');assert.equal(legacy.status,200);
 const unauthorized=await f.rpc('prepare_owner_on_demand',legacy.access_token);assert.equal(unauthorized.body.result.isError,true);assert.match(unauthorized.challenge,/owner_ondemand_passphrase_v1/);assert.equal(f.newCalls.length,0);
 assert.equal((await f.rpc('bridge_status',legacy.access_token)).status,200);
 const fresh=await f.grant(f.all);assert.equal(fresh.status,200);assert.equal(fresh.scope,f.all);assert.equal((await f.rpc('bridge_status',fresh.access_token)).status,200);assert.equal((await f.rpc('prepare_owner_on_demand',fresh.access_token)).status,200);assert.deepEqual(f.newCalls,['prepare_owner_on_demand']);
 // An unknown remote approval route must never be dispatched as on-demand.
 await f.rpc('approve_owner_on_demand',fresh.access_token);assert.deepEqual(f.newCalls,['prepare_owner_on_demand']);
 const refresh=await f.post('/token',{grant_type:'refresh_token',client_id:legacy.client_id,resource,scope:f.all,refresh_token:legacy.refresh_token});assert.equal(refresh.status,400);
}));

test('bootstrap mode allows permission check but not any actual operation',t=>use(t,async f=>{const grant=await f.grant(f.all);assert.equal(grant.status,200);const status=await f.rpc('gateway_permissions_status',grant.access_token);assert.equal(status.body.result.isError,undefined);assert.equal((await f.rpc('prepare_owner_on_demand',grant.access_token)).body.result.isError,true);assert.equal((await f.rpc('reply_to_selected_message',grant.access_token)).body.result.isError,true);assert.equal(f.newCalls.length,0);assert.equal(f.oldCalls.length,0);},{bootstrapOnly:true}));
