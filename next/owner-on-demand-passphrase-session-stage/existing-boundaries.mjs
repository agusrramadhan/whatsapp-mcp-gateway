// Staging-only wrappers around actual existing source. Never point at live paths/socket.
import {createHash} from 'node:crypto';
import {OAuthStore} from '../../longterm/oauth-store.owner-manual.staged.mjs';
import {OwnerOnDemand} from '../owner-on-demand.staged.mjs';
import {PROPOSED_SCOPE} from './core.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');

// A distinctly new staged store, using existing token hashing/rotation behavior.
// Issuance is only from the server's verified completed fresh OAuth authorization
// (PKCE/redirect/resource/client validation + owner reviewed consent). No public
// tool can call issueAfterConsent; no existing OAuth store modified or migrated.
export class StagedScopedOAuthStore extends OAuthStore {
 constructor(path,{verifyConsent,clock=Date.now,endsAt,accessMs,resource,ownerSubject}){
  super(path,{clock,endsAt,accessMs});
  if(typeof verifyConsent!=='function'||!resource||!ownerSubject)throw Error('Verified consent dependencies required');
  Object.assign(this,{verifyConsent,resource,ownerSubject});
 }
 issue(){throw Error('Use distinct verified consent path');}
 #boundIssue(clientId,consentId) {
  const out=super.issue(clientId,this.resource,PROPOSED_SCOPE);
  // Missing binding after a crash is a deny, never default/legacy permission.
  for(const [map,token] of [[this.access,out.access_token],[this.refresh,out.refresh_token]]){
   const r=map[hash(token)];Object.assign(r,{subject:this.ownerSubject,consentId,explicitConsent:true});
  }
  this.persist();return out;
 }
 issueAfterConsent({clientId,resource,scope,proof}) {
  if(scope!==PROPOSED_SCOPE||resource!==this.resource||typeof clientId!=='string'||!clientId)throw Error('Exact distinct scope required');
  const c=this.verifyConsent(proof);
  if(c?.verified!==true||c.explicitConsent!==true||c.subject!==this.ownerSubject||c.clientId!==clientId||c.resource!==resource||c.scope!==scope||typeof c.consentId!=='string'||!c.consentId||c.expiresAt<=this.clock())throw Error('Fresh independently verified owner consent required');
  return this.#boundIssue(clientId,c.consentId);
 }
 verifyAccessToken(value) {
  if(this.scopeFor(value,this.resource)!==PROPOSED_SCOPE)return null;
  const r=this.access[hash(value)];
  if(r?.explicitConsent!==true||r.subject!==this.ownerSubject||typeof r.consentId!=='string'||!r.consentId)return null;
  return {verified:true,explicitConsent:true,subject:r.subject,resource:r.resource,clientId:r.clientId,consentId:r.consentId,expiresAt:r.expires,scopes:[r.scope]};
 }
 rotate(value,clientId,resource,requestedScope) {
  if(typeof value!=='string'||resource!==this.resource||(requestedScope&&requestedScope!==PROPOSED_SCOPE))return null;
  const k=hash(value),r=this.refresh[k];
  if(!r||r.expires<=this.clock()||r.clientId!==clientId||r.resource!==resource||r.scope!==PROPOSED_SCOPE||r.subject!==this.ownerSubject||r.explicitConsent!==true||!r.consentId)return null;
  delete this.refresh[k];this.persist(); // consume old token before minting replacement
  return this.#boundIssue(clientId,r.consentId);
 }
}

// Reuses EXISTING v1 OwnerOnDemand genuine notification/anchor/correlation guard.
// Local fixture supplies the already-open single synthetic socket; never starts one.
// Production would combine allowed/allowNotification with the existing socket gate,
// never register a second socket or open unrelated room history.
export function createScopedAnchoredRead({getSocket,resolveVerifiedRoom,connected,blocked,onDemandType,clock=Date.now,norm=x=>x,waitBudgetMs=800}){
 if(!Number.isInteger(waitBudgetMs)||waitBudgetMs<1||waitBudgetMs>15000)throw Error('Bounded read wait required');
 let active=null;
 async function readScoped({room,count,expiresAt,valid}){
  if(active||!valid()||!connected())throw Error('Existing read or invalid grant');
  const socket=getSocket();
  if(!socket||typeof socket.fetchMessageHistory!=='function')throw Error('No bound scoped transport');
  const resolve=async(kind,target)=>{
   if(!valid()||kind!==room.kind||target!==room.exactTarget)return null;
   const r=await resolveVerifiedRoom(room);
   if(!r||r.binding!==room.binding||(r.consent!==true&&!(room.ephemeralConsentAttested===true&&r.consentPending===true&&valid()))||r.verified!==true||r.kind!==room.kind)return null;
   return r; // existing v1 requires jids + member roster for groups
  };
  const core=new OwnerOnDemand({resolve,connected:()=>connected()&&valid(),blocked,fetch:(n,key,ts)=>socket.fetchMessageHistory(n,key,ts),send:async()=>{throw Error('No send in read adapter');},clock,norm,onDemandType});
  active={core};
  const deadline=Math.min(expiresAt,clock()+waitBudgetMs);
  const sleep=()=>new Promise(r=>setTimeout(r,5));
  // Also use monotonic elapsed real-time: a stuck injected clock must not loop.
  const started=performance.now();
  const current=()=>clock()<deadline&&performance.now()-started<waitBudgetMs&&valid()&&connected();
  try{
   const t=await core.open({kind:room.kind,target:room.exactTarget,intent:'read',count});
   while(current()&&!core.task?.anchor)await sleep();
   if(!core.task?.anchor)return {status:'no_anchor'};
   let report=await core.read(t.task_id);
   while(report.status==='history_pending'&&current()){await sleep();report=await core.read(t.task_id);}
   if(report.status!=='available'||!valid())return {status:'no_anchor'};
   return {anchorVerified:true,rows:report.messages.map(m=>({binding:room.binding,kind:'text',message_id:m.message_id,text:m.text,from_owner:m.from_owner,received_at:Date.parse(m.received_at)}))};
  } finally { core.close();active=null; }
 }
 return {readScoped,allowed:jid=>active?.core.allowed(jid)===true,allowNotification:n=>active?.core.allowNotification(n)===true,
   observe:(m,type)=>active?.core.observe(m,type)===true,receive:ev=>active?active.core.receive(ev):false,stop:()=>active?.core.close()};
}
