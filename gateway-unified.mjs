import http from 'node:http';
import https from 'node:https';
import { lookup } from 'node:dns/promises';
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { spawn } from 'node:child_process';
import { writeFileSync, unlinkSync, readFileSync, renameSync, chmodSync, existsSync } from 'node:fs';
import { UnifiedOAuthStore, enabledUnified, normalizeUnified, selectUnified, unifiedDiscovery, unifiedRequired, onDemandTool } from './next/unified-mcp-stage/unified-auth.mjs';
import { HistoryManualAdapter } from './pilot/selected-contact-adapter.owner-on-demand.passphrase-session-candidate.mjs';
import { readApprovedEnrollment } from './next/owner-on-demand-passphrase-session-stage/public-enrollment.mjs';
import { makeUnifiedRuntime } from './next/unified-mcp-stage/unified-runtime.mjs';

import { PROPOSED_SCOPE, proposedTools } from './next/owner-on-demand-passphrase-session-stage/core.mjs';
import { normalizeScope, hasScope, routeFor, ownerSelectedScope } from './next/owner-manual-auth.mjs';
import { enabledScopes,buildDiscovery,requiredRequestScopes,missingScopes,scopeChallenge,toolAuthError } from './next/scope-discovery.staged.mjs';
import { manualTools } from './next/owner-manual-core.mjs';
import { extraTools } from './next/owner-manual-controller.mjs';
import { targetedTools } from './next/targeted-history-integration.staged.mjs';
import { groupAutoTools,groupAutoEvent } from './next/group-auto-core.staged.mjs';
import { fileURLToPath } from 'node:url';
import { saveSelection,empty } from './next/selection-v2.staged.mjs';
process.umask(0o077);
const account=process.argv.find(s=>s.startsWith('--account='))?.slice(10)||'spare';
if(!['spare','main'].includes(account)||(account==='main'&&!process.argv.includes('--confirm-main')))throw Error('Main account requires fresh owner approval');

const port = Number(process.env.PORT || 18765);
const localOnly = false; if(process.argv.includes('--local')||(!process.argv.includes('--ngrok')&&!process.argv.includes('--cloudflared')))throw Error('Unified mode requires an explicitly chosen HTTPS tunnel; use npm run local for offline legacy mode.');
const bootstrapOnly=process.argv.includes('--bootstrap-only');
const dashboardMode=process.argv.includes('--dashboard-contacts');if(!dashboardMode||account!=='main')throw Error('Use the documented unified command.');
const manualEnabled=dashboardMode&&process.argv.includes('--owner-manual-approved');
const historyEnabled=manualEnabled&&process.argv.includes('--owner-history-approved');
const groupEnabled=historyEnabled&&process.argv.includes('--owner-group-events-approved');
const naturalTest=process.argv.includes('--natural-self');if(naturalTest&&account!=='main')throw Error('Natural test requires main account');
const v2Requested=process.argv.includes('--owner-passphrase-session-approved');if(v2Requested&&(!historyEnabled||account!=='main'))throw Error('Explicit owner profile/read authorization required');
if(!v2Requested)throw Error('Explicit owner enrollment required by the unified command');
const v2Enrollment=readApprovedEnrollment(v2Requested);
const contactTest=process.argv.includes('--contact-test');if(contactTest&&account!=='main')throw Error('Contact test requires main account');
const ownerCode = randomBytes(18).toString('base64url');
const codePath = new URL('./.demo-pairing-code',import.meta.url);
// Single process lock and crash-safe pairing code rotation. Never terminate another process.
const lockPath=new URL('./longterm/.gateway.lock',import.meta.url);
if(existsSync(lockPath)){const pid=Number(readFileSync(lockPath,'utf8'));let active=true;try{if(!Number.isSafeInteger(pid)||pid<=0)throw Error('invalid lock');process.kill(pid,0)}catch(e){if(e.code==='ESRCH')active=false;else throw e}if(active)throw Error('Gateway already running');unlinkSync(lockPath)}
writeFileSync(lockPath,String(process.pid),{mode:0o600,flag:'wx'});
const pairingTmp=new URL('./.demo-pairing-code.'+process.pid+'.tmp',import.meta.url);
writeFileSync(pairingTmp,ownerCode+'\n',{mode:0o600,flag:'wx'});renameSync(pairingTmp,codePath);
process.on('exit',()=>{try{if(readFileSync(lockPath,'utf8')===String(process.pid))unlinkSync(lockPath)}catch{}});
let origin = localOnly ? 'http://127.0.0.1:'+port : null;
const clients=new Map(), authorizations=new Map(), tokens=new Map(), refreshTokens=new Map(), forms=new Map();
const expiryPath=new URL('./longterm/.infra-expiry.json',import.meta.url);
let demoExpires;try{demoExpires=JSON.parse(readFileSync(expiryPath,'utf8')).endsAt}catch{demoExpires=Date.now()+14*24*3600*1000;writeFileSync(expiryPath,JSON.stringify({endsAt:demoExpires}),{mode:0o600,flag:'wx'})}
if(!Number.isFinite(demoExpires)||demoExpires<=Date.now()){console.log('Trial expired; owner review required');try{unlinkSync(codePath)}catch{};process.exit(0)}
const scopeOpts={manualEnabled,historyEnabled,groupEnabled,onDemandEnabled:!!v2Enrollment};
const oauth=new UnifiedOAuthStore(fileURLToPath(new URL('./longterm/.oauth-digests-unified-v1.json',import.meta.url)),{endsAt:demoExpires,ownerSubject:v2Enrollment?.ownerSubject||'local-owner',opts:scopeOpts,resource:()=>origin+'/mcp'});

let bad=0, tunnel, closed=false;
function eq(a,b){ if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a), y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y); }
function token(){return randomBytes(32).toString('base64url')}
function validRedirect(v){
 try {const u=new URL(v); return u.origin==='https://chatgpt.com' && !u.username&&!u.password&&!u.search&&!u.hash && (u.pathname==='/connector_platform_oauth_redirect'||/^\/connector\/oauth\/[A-Za-z0-9_-]{12,128}$/.test(u.pathname));}catch{return false;}
}

const registryPath=new URL('./pilot/.oauth-registered-clients-unified-v1.json',import.meta.url);
const registryTemp=new URL('./pilot/.oauth-registered-clients-unified-v1.tmp',import.meta.url);
const verifiedClients=new Map();
try{for(const [id,uris] of JSON.parse(readFileSync(registryPath,'utf8'))){if(/^[A-Za-z0-9_-]{43}$/.test(id)&&Array.isArray(uris)&&uris.length>0&&uris.length<=2&&uris.every(validRedirect)&&verifiedClients.size<10){clients.set(id,uris);verifiedClients.set(id,uris)}}}catch{}
function persistVerifiedClient(id){const uris=clients.get(id);if(!uris||!uris.every(validRedirect))throw Error('invalid client');verifiedClients.set(id,uris);writeFileSync(registryTemp,JSON.stringify([...verifiedClients]),{mode:0o600});chmodSync(registryTemp,0o600);renameSync(registryTemp,registryPath);}
function ipPublic(v){
 const a=v.split('.').map(Number);if(a.length!==4||a.some(x=>!Number.isInteger(x)||x<0||x>255))return false;
 const [x,y,z]=a;
 return !(x===0||x===10||x===127||x>=224||x===169&&y===254||x===172&&y>=16&&y<=31||x===192&&(y===168||y===0||y===88)||x===100&&y>=64&&y<=127||x===198&&(y===18||y===19||y===51&&z===100)||x===203&&y===0&&z===113||x===192&&y===0&&z===2);
}
function callbackUrl(s){
 try{const u=new URL(s);return u.protocol==='https:'&&!u.username&&!u.password&&!u.hash&&(!u.port||u.port==='443')&&u.hostname.length<254&&u.hostname.includes('.');}catch{return false;}
}
async function deliver({url,headers,body}){
 if(!callbackUrl(url))return {ok:false};
 const u=new URL(url), addresses=await lookup(u.hostname,{family:4,all:true});
 if(!addresses.length||addresses.some(a=>!ipPublic(a.address)))return {ok:false};
 return await new Promise(resolve=>{
  const req=https.request(u,{method:'POST',headers:{...headers,'Content-Length':Buffer.byteLength(body)},agent:false,lookup:(h,o,cb)=>{if(h!==u.hostname)return cb(new Error('hostname mismatch'));const addr=addresses[0].address;if(o.all)cb(null,[{address:addr,family:4}]);else cb(null,addr,4)}},r=>{
   let data='';r.setEncoding('utf8');r.on('data',x=>{data+=x;if(data.length>16384)req.destroy()});r.on('end',()=>{let j={};try{j=JSON.parse(data)}catch{}resolve({ok:r.statusCode>=200&&r.statusCode<300,challenge:j.challenge})});
  });req.setTimeout(8000,()=>req.destroy());req.on('error',()=>resolve({ok:false}));req.end(body);
 });
}
const ownerMode=process.argv.includes('--owner-chat');
if(ownerMode&&account!=='spare')throw Error('Owner chat trial restricted to spare account');
if((dashboardMode&&(contactTest||ownerMode||naturalTest))||(contactTest&&ownerMode)||(naturalTest&&(ownerMode||contactTest)))throw Error('Exclusive contact test');
if(dashboardMode&&!bootstrapOnly)saveSelection(fileURLToPath(new URL('./longterm/.selected-policy-main.json',import.meta.url)),empty());
const bridge=new HistoryManualAdapter({deliver,validateCallback:callbackUrl,ownerV2Enabled:!!v2Enrollment});
let runtimeV2,v2Stopped=false;
function stopOwnerV2(){v2Stopped=true;if(runtimeV2)runtimeV2.disable();else if(v2Enrollment)oauth.revokeOnDemand();}
function v2(){if(v2Stopped||!scopeOpts.onDemandEnabled)return null;if(!runtimeV2){runtimeV2=makeUnifiedRuntime({enrolled:v2Enrollment,bridge,origin,oauth});bridge.ownerV2Stop=()=>runtimeV2.stop();}return runtimeV2;}

function json(res,status,data,headers={}){res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers});res.end(JSON.stringify(data))}
function html(res,status,body,nativeForm=false){res.writeHead(status,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://chatgpt.com"+(nativeForm?" http://127.0.0.1:18796/callback http://localhost:18796/callback":"")+"; frame-ancestors 'none'",'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'});res.end('<!doctype html><title>Assistant WA Pilot</title><meta name="viewport" content="width=device-width, initial-scale=1"><body style="font: system-ui; max-width:32rem; margin:3rem auto; padding:1rem">'+body+'</body>')}
async function body(req){let b='';for await(const c of req){b+=c;if(b.length>32768)throw Error('too large')}return b}
function auth(req){const t=req.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];return oauth.scopeFor(t,origin+'/mcp')}
function legacyNormalize(requested){return normalizeUnified(requested,scopeOpts)}
function challenge(res,required=['demo']){return json(res,401,{error:'authentication_required'},{'WWW-Authenticate':scopeChallenge({origin,scope:null,required,enabled:enabledUnified(scopeOpts),error:'invalid_token'})})}
function esc(s){return String(s).replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]))}
const server=http.createServer(async(req,res)=>{
 try {
  if(!origin)return json(res,503,{error:'warming up'});
  const u=new URL(req.url,origin), path=u.pathname;
  const method=req.method, base=origin;
  if(method==='GET'&&(path==='/.well-known/oauth-protected-resource'||path==='/.well-known/oauth-protected-resource/mcp'))return json(res,200,{resource:base+'/mcp',authorization_servers:[base],scopes_supported:enabledUnified(scopeOpts)});
  if(method==='GET'&&path==='/.well-known/oauth-authorization-server')return json(res,200,{issuer:base,authorization_endpoint:base+'/authorize',token_endpoint:base+'/token',registration_endpoint:base+'/register',response_types_supported:['code'],grant_types_supported:['authorization_code','refresh_token'],code_challenge_methods_supported:['S256'],token_endpoint_auth_methods_supported:['none'],scopes_supported:enabledUnified(scopeOpts),authorization_response_iss_parameter_supported:true});
  if(method==='POST'&&path==='/register'){
   if(clients.size>=10)return json(res,429,{error:'registration_limit'});
   const p=JSON.parse(await body(req));if(!Array.isArray(p.redirect_uris)||p.redirect_uris.length<1||p.redirect_uris.length>2||!p.redirect_uris.every(validRedirect)||(p.token_endpoint_auth_method&&p.token_endpoint_auth_method!=='none'))return json(res,400,{error:'invalid_client_metadata'});
   const id=token();clients.set(id,p.redirect_uris);return json(res,201,{client_id:id,redirect_uris:p.redirect_uris,token_endpoint_auth_method:'none',grant_types:['authorization_code','refresh_token'],response_types:['code']});
  }
  if(method==='GET'&&path==='/authorize'){
   const p=Object.fromEntries(u.searchParams);if(!clients.get(p.client_id)?.includes(p.redirect_uri)||p.response_type!=='code'||p.code_challenge_method!=='S256'||!/^[A-Za-z0-9_-]{43}$/.test(p.code_challenge||'')||!p.state||p.resource!==base+'/mcp'||!legacyNormalize(p.scope)||forms.size>=20){console.log('OAuth authorize request refused:',!clients.has(p.client_id)?'unregistered-client':!clients.get(p.client_id)?.includes(p.redirect_uri)?'redirect-mismatch':p.resource!==base+'/mcp'?'resource-mismatch':'parameters');return json(res,400,{error:'invalid_authorization_request'})}
   const f=token();const scopeOmitted=!p.scope?.trim();p.scope=legacyNormalize(p.scope);forms.set(f,{p,scopeOmitted,expires:Date.now()+300000});
   return html(res,200,'<h1>Assistant Gateway</h1><p>'+ (dashboardMode?'Main account: only newly received text from direct contacts you explicitly activate in your private dashboard after informed agreement. Relevant profile context used for conversational responses. No history, media, other contacts or group access. OFF by default, stop any time.':naturalTest?'Main account: natural text and replies for owner’s verified secondary number only, 30 minutes, max 20 incoming test messages. No other contacts, history, or media.':contactTest?'Main account: one owner-only test with the verified secondary number, one exact test message and one reply, 30-minute limit. No history or other chats.':'Account connectivity checks only. Chat access, event subscriptions and outgoing messages are disabled.') +'</p>'+ (hasScope(p.scope,PROPOSED_SCOPE)?'<p><strong>New on-demand capability:</strong> one exact consenting direct room with owner-set private passphrase login once per short session and explicit manual browser review of each message or bounded text count. No group access, broad history, or automatic send.</p>':'')+ ((hasScope(p.scope,'owner_manual')||(scopeOmitted&&manualEnabled))?'<p><strong>NEW owner-manual scope:</strong> Read only up to ten new messages from an exact locally approved, verified, consenting direct contact during a chosen manual window. Submit one exact reply only after private dashboard approval. No account-wide history or groups. This is separate from automatic takeover.</p>':'') + ((hasScope(p.scope,'owner_history')||(scopeOmitted&&historyEnabled))?'<p><strong>NEW owner-history scope:</strong> one locally verified consenting room; one genuine message anchor; 1–10 messages per page, maximum 30 per locally approved context, group read only. No global history sync. Unexpected room/member responses are rejected. Phone must respond with a matching request ID.</p>':'') + ((hasScope(p.scope,'owner_group_events')||(scopeOmitted&&groupEnabled))?'<p><strong>NEW group event scope:</strong> only text triggered by actual mention of the linked owner or explicitly selected literal keyword in locally activated exact verified consenting group. No private contacts, unmentioned text, history or unsolicited messages. Group OFF by default. Owner may stop immediately.</p>':'') +'<form method="POST" action="/authorize"><input type="hidden" name="form" value="'+f+'"><label>Code from Mac: <input name="owner_code" type="password" required autofocus></label>'+((hasScope(p.scope,'owner_manual')||(scopeOmitted&&manualEnabled))?'<label><input type="checkbox" name="manual_scope_consent" value="yes" '+(hasScope(p.scope,'owner_manual')?'required':'')+'>I authorize the new owner-manual scope.</label>':'')+((hasScope(p.scope,'owner_history')||(scopeOmitted&&historyEnabled))?'<label><input type="checkbox" name="history_scope_consent" value="yes" '+(hasScope(p.scope,'owner_history')?'required':'')+'>I authorize the new targeted history scope.</label>':'')+((hasScope(p.scope,'owner_group_events')||(scopeOmitted&&groupEnabled))?'<label><input type="checkbox" name="group_scope_consent" value="yes" '+(hasScope(p.scope,'owner_group_events')?'required':'')+'>I authorize the separate group mention event scope.</label>':'')+(hasScope(p.scope,PROPOSED_SCOPE)?'<label><input type="checkbox" name="native_scope_consent" value="yes" required> I authorize this separate on-demand scope; short authenticated browser session and exact per-operation manual review remain mandatory.</label>':'')+'<button>Authorize selected scope</button></form>');
  }
  if(method==='POST'&&path==='/authorize'){
   const p=new URLSearchParams(await body(req)),f=p.get('form'),a=forms.get(f);forms.delete(f);
   if(bad>=5||!a||a.expires<Date.now()||!eq(p.get('owner_code')?.trim(),ownerCode)||(hasScope(a.p.scope,PROPOSED_SCOPE)&&p.get('native_scope_consent')!=='yes')||(hasScope(a.p.scope,'owner_manual')&&p.get('manual_scope_consent')!=='yes')||(hasScope(a.p.scope,'owner_history')&&p.get('history_scope_consent')!=='yes')||(hasScope(a.p.scope,'owner_group_events')&&p.get('group_scope_consent')!=='yes')){bad++;console.log('OAuth authorize refused:',bad>=5?'rate-limit':!a?'form-used-or-missing':a.expires<Date.now()?'form-expired':'code-mismatch');return html(res,403,'<p>Authorization denied or expired. Reopen ChatGPT setup.</p>')}
   const grantedScope=selectUnified({requested:a.p.scope,omitted:a.scopeOmitted,...scopeOpts,nativeConsent:p.get('native_scope_consent')==='yes',manualConsent:p.get('manual_scope_consent')==='yes',historyConsent:p.get('history_scope_consent')==='yes',groupConsent:p.get('group_scope_consent')==='yes'});if(!grantedScope)return html(res,403,'<p>Scope authorization denied.</p>');const code=token();const newProof=oauth.bindFreshConsent({clientId:a.p.client_id,scope:grantedScope,resource:base+'/mcp',verifiedOwnerForm:true,nativeConsent:p.get('native_scope_consent')==='yes'});authorizations.set(code,{...a.p,scope:grantedScope,newProof,expires:Date.now()+120000});const red=new URL(a.p.redirect_uri);red.searchParams.set('code',code);red.searchParams.set('state',a.p.state);red.searchParams.set('iss',base);console.log('OAuth owner authorized; returning to registered ChatGPT callback');res.writeHead(303,{Location:red.href,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});return res.end();
  }
  if(method==='POST'&&path==='/token'){
   const p=Object.fromEntries(new URLSearchParams(await body(req)));
   if(p.grant_type==='refresh_token'){
    if((p.resource&&p.resource!==base+'/mcp')||(p.scope&&!legacyNormalize(p.scope)))return json(res,400,{error:'invalid_grant'});
    const requested=p.scope?legacyNormalize(p.scope):undefined;const r=oauth.rotate(p.refresh_token,p.client_id,base+'/mcp',requested);if(!r)return json(res,400,{error:'invalid_grant'});console.log('OAuth refresh succeeded');return json(res,200,r);
   }
   const a=authorizations.get(p.code);authorizations.delete(p.code);
   const valid=a&&a.expires>Date.now()&&p.grant_type==='authorization_code'&&p.client_id===a.client_id&&p.redirect_uri===a.redirect_uri&&p.resource===base+'/mcp'&&typeof p.code_verifier==='string'&&/^[A-Za-z0-9._~-]{43,128}$/.test(p.code_verifier)&&eq(createHash('sha256').update(p.code_verifier).digest('base64url'),a.code_challenge);
   if(!valid){console.log('OAuth token exchange refused');return json(res,400,{error:'invalid_grant'})}
   persistVerifiedClient(a.client_id);console.log('OAuth token exchange succeeded');return json(res,200,oauth.issueAfterPkce({proof:a.newProof,clientId:a.client_id,scope:a.scope,resource:base+'/mcp',verifiedPkce:true}));
  }
  if(path==='/mcp'){
   if(method!=='POST')return json(res,405,{error:'method_not_allowed'},{Allow:'POST'});
   const p=JSON.parse(await body(req));const scope=auth(req),enabled=enabledUnified(scopeOpts);
   if(p?.jsonrpc!=='2.0'||typeof p.method!=='string')return json(res,400,{error:'invalid_request'});
   // Discovery only: static schemas, no connection status, contact/group data, grants, events or actions.
   if(['initialize','server/discover'].includes(p.method))return json(res,200,await bridge.rpc(p));
   if(p.method==='tools/list'){const base=await bridge.rpc(p);return json(res,200,{jsonrpc:'2.0',id:p.id,result:{tools:unifiedDiscovery({enabled,baseTools:base.result.tools.filter(t=>!proposedTools.some(n=>n.name===t.name)),manualTools:[...extraTools,...manualTools],historyTools:targetedTools,groupTools:groupAutoTools})}})}
   if(p.method==='events/list'){const base=await bridge.rpc(p);return json(res,200,{jsonrpc:'2.0',id:p.id,result:{events:[...base.result.events,...(groupEnabled?[groupAutoEvent]:[])]}})}
   if(p.method==='notifications/initialized'){res.writeHead(202);return res.end()}
   if(onDemandTool(p)&&(!scopeOpts.onDemandEnabled||v2Stopped))return json(res,403,{error:'insufficient_scope'});
   const groupSubscriptionOwned=p.method==='events/unsubscribe'&&p.params?.id&&bridge.groupAuto?.subs.has(p.params.id);const required=unifiedRequired(p,enabled,{groupSubscriptionOwned});
   if(!scope)return challenge(res,required.length?required:['demo']);
   if(missingScopes(scope,required).length){const header=scopeChallenge({origin,scope,required,enabled});if(p.method==='tools/call')return json(res,200,toolAuthError(p.id,header),{'WWW-Authenticate':header});return json(res,403,{error:'insufficient_scope'},{'WWW-Authenticate':header})}
   if(p.method==='tools/call'&&p.params?.name==='gateway_permissions_status'&&enabled.length>1)return json(res,200,{jsonrpc:'2.0',id:p.id,result:{content:[{type:'text',text:JSON.stringify({authorized:enabled.filter(x=>hasScope(scope,x)),featuresActivated:false,message:'Permission check only; activate specific contacts/groups in the private dashboard.'})}]}});
   if(bootstrapOnly)return json(res,200,{jsonrpc:'2.0',id:p.id,result:{isError:true,content:[{type:'text',text:'Setup mode: no WhatsApp transport, access or action.'}]}});
   if(onDemandTool(p)){
    const bearer=req.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
    const runtime=oauth.verifyOnDemand(bearer)&&v2();
    if(!runtime)return json(res,403,{error:'insufficient_scope'});
    return json(res,200,await runtime.remoteRpc(p,req.headers.authorization));
   }
   if(p.method?.startsWith('notifications/')){res.writeHead(202);return res.end()}
   let route=routeFor(scope,p);if(groupSubscriptionOwned)route=hasScope(scope,'owner_group_events')?'group':'deny';
   if(route==='deny'||(!manualEnabled&&route==='manual')||(!historyEnabled&&route==='history')||(!groupEnabled&&route==='group'))return json(res,200,{jsonrpc:'2.0',id:p.id,error:{code:-32602,message:'Scope not authorized'}});
   const result=route==='group'?await bridge.groupAuto.rpc(p):route==='history'?await bridge.history.rpc(p,scope):route==='manual'?await bridge.manual.rpc(p,scope):await bridge.rpc(p);return json(res,200,result);
  }
  if(path==='/health'&&method==='GET')return json(res,200,{status:'ok'});
  return json(res,404,{error:'not_found'});
 } catch { if(!res.headersSent)json(res,400,{error:'invalid_request'});else res.end(); }
});
const ownerSocketPath=fileURLToPath(new URL('./longterm/.owner-manual.sock',import.meta.url));let manualServer;
if(manualEnabled&&!bootstrapOnly){if(existsSync(ownerSocketPath))unlinkSync(ownerSocketPath);manualServer=http.createServer(async(req,res)=>{try{if(req.method!=='POST')return json(res,405,{error:'method'});const p=JSON.parse(await body(req));let value;if(req.url==='/status')value=bridge.manual.status();else if(req.url==='/open')value=await bridge.manual.open(p);else if(req.url==='/approve')value=bridge.manual.approve(p);else if(req.url==='/group-auto/status'&&groupEnabled)value=bridge.groupAuto.status();else if(req.url==='/group-auto/open'&&groupEnabled)value=await bridge.activateAutoGroup(p);else if(req.url==='/group-auto/stop'&&groupEnabled){bridge.stopAutoGroup(p.roomId);value={stopped:true}}else if(req.url==='/history/status'&&historyEnabled)value=bridge.historyStatus();else if(req.url==='/group-picker/detect'&&historyEnabled)value=await bridge.detectGroupsForPicker(p);else if(req.url==='/group-picker/select'&&historyEnabled)value=await bridge.selectDetectedGroup(p);else if(req.url==='/group-picker/profile'&&historyEnabled)value=bridge.selectedGroupProfile(p);else if(req.url==='/history/group-lookup'&&historyEnabled)value=await bridge.lookupHistoryGroup(p);else if(req.url==='/history/open'&&historyEnabled)value=await bridge.openHistory(p);else if(req.url==='/history/stop'&&historyEnabled){bridge.stopHistory();value={stopped:true}}else if(req.url==='/stop'){stopOwnerV2();bridge.onDemand?.close();bridge.manual.stop();bridge.stopHistory?.();bridge.stopAutoGroup?.();value={stopped:true}}else return json(res,404,{error:'unknown'});return json(res,200,value)}catch(e){return json(res,400,{error:String(e.message).slice(0,200)})}});manualServer.listen(ownerSocketPath,()=>chmodSync(ownerSocketPath,0o600));}
function shutdown(code=0){if(closed)return;closed=true;runtimeV2?.close();bridge.stop();manualServer?.close();if(manualEnabled)try{unlinkSync(ownerSocketPath)}catch{};try{unlinkSync(codePath)}catch{};if(tunnel)tunnel.kill('SIGTERM');server.close(()=>process.exit(code));setTimeout(()=>process.exit(code),2000).unref()}
process.on('SIGINT',()=>shutdown(0));process.on('SIGTERM',()=>shutdown(0));setTimeout(()=>shutdown(0),Math.max(1,demoExpires-Date.now())).unref();
server.listen(port,'127.0.0.1',()=>{
 console.log('Local persistent connection gateway ready on '+port);if(!bootstrapOnly)bridge.start().catch(()=>console.log('Pilot start failed; no access enabled'));else console.log('Bootstrap only: no WhatsApp transport.');
 if(localOnly)return;
 const ngrok=process.argv.includes('--ngrok');
 tunnel=ngrok?spawn((process.env.NGROK_BIN || 'ngrok'),['http','http://127.0.0.1:'+port,'--inspect=false','--log=stdout','--log-format=json'],{stdio:['ignore','pipe','pipe']}):spawn((process.env.CLOUDFLARED_BIN || 'cloudflared'),['tunnel','--no-autoupdate','--url','http://127.0.0.1:'+port],{stdio:['ignore','pipe','pipe']});
 let buffer='';const parse=c=>{buffer=(buffer+c.toString()).slice(-10000);const match=ngrok?buffer.match(/"url":"(https:\/\/[a-z0-9.-]+\.ngrok(?:-free)?\.(?:app|dev|io))"/i):buffer.match(/https:\/\/(?!api\.)[a-z0-9-]+\.trycloudflare\.com/i);if(!origin&&match){origin=ngrok?match[1]:match[0];console.log('DEMO_ENDPOINT='+origin+'/mcp');}};
 tunnel.stdout.on('data',parse);tunnel.stderr.on('data',c=>{parse(c);for(const line of c.toString().split('\n'))if(/level=error| ERR |failed|timeout/i.test(line))console.log('Tunnel warning:',line.replace(/https?:\/\/[^\s]+/g,'[url]'));});
 tunnel.on('exit',()=>{if(!closed){console.log('Tunnel closed unexpectedly');shutdown(1)}});tunnel.on('error',()=>shutdown(1));
});
