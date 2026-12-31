// ISOLATED DESIGN PROTOTYPE. No WhatsApp, filesystem, networking, or live registration.
// Intended for a distinctly approved private connector scope; not for owner_manual/demo.
import { randomUUID, createHash } from 'node:crypto';

export const PROPOSED_SCOPE = 'owner_ondemand_passphrase_v1';
const TTL = 180_000, MAX_TEXT = 1000, MAX_ROWS = 10, MAX_PENDING = 10;
const bounded = (s,n) => typeof s === 'string' && !!s.trim() && s.length <= n;
const uuid = s => typeof s === 'string' && /^[0-9a-f-]{36}$/i.test(s);
const hash = v => createHash('sha256').update(JSON.stringify(v)).digest('hex');
const schema = (properties,required) => ({type:'object',properties,required,additionalProperties:false});
const requestId = {type:'string',minLength:36,maxLength:36};
export const proposedTools = [
 {name:'prepare_owner_on_demand',description:'Prepare one exact named room for authenticated local-browser owner approval. No chat access, directory lookup, or send occurs. A separate approved private scope is required.',inputSchema:schema({kind:{enum:['direct','group']},target:{type:'string',minLength:1,maxLength:128},intent:{enum:['read','send']},count:{type:'integer',minimum:1,maximum:MAX_ROWS},text:{type:'string',minLength:1,maxLength:MAX_TEXT}},['kind','target','intent']),annotations:{readOnlyHint:false}},
 {name:'owner_on_demand_status',description:'Check status of one caller-bound request without returning recipient identity or chat data.',inputSchema:schema({request_id:requestId},['request_id']),annotations:{readOnlyHint:true}},
 {name:'execute_owner_on_demand',description:'Use one current locally approved exact request, once. Read returns only approved text context; direct send submits precisely the approved text. Never retry ambiguous submission.',inputSchema:schema({request_id:requestId},['request_id']),annotations:{readOnlyHint:false,idempotentHint:false}},
 {name:'cancel_owner_on_demand',description:'Cancel one caller-bound request and discard its text; does not reverse a submitted operation.',inputSchema:schema({request_id:requestId},['request_id']),annotations:{readOnlyHint:false}}
];
const result = (id,value) => ({jsonrpc:'2.0',id,result:{content:[{type:'text',text:JSON.stringify(value)}]}});
const denial = id => ({jsonrpc:'2.0',id,error:{code:-32602,message:'No current authorization for this exact operation, or request invalid.'}});

// Dependencies are trust boundaries, not API parameters. The deployment adapter must:
// - verify authContext via the newly consented OAuth/private app scope; bind its subject to owner;
// - authenticate local dashboard session and verify/consume exact owner approval receipt;
// - resolve only exact approved recipients (no model-controlled directory or ambiguity);
// - require consent/verification, exclude own account, disallow active takeover/history conflicts;
// - perform scoped read only via a genuine authorized anchor; never initiate global sync;
// - claimAttempt atomically and durably before transport; block unresolved/attempted duplicates;
// - re-check revocation, scope, identity, consent and transport eligibility immediately pre-action.
// No production adapter is implemented here.
export class StagedOnDemand {
 constructor({clock=Date.now,authorizedCaller,authorizedOwnerSession,verifyConsumeApproval,resolveExact,connected,blocked,claimAttempt,readScoped,sendExact}) {
  for (const [name,fn] of Object.entries({clock,authorizedCaller,authorizedOwnerSession,verifyConsumeApproval,resolveExact,connected,blocked,claimAttempt,readScoped,sendExact})) {
   if (typeof fn!=='function') throw Error('Missing required trust boundary: '+name);
  }
  Object.assign(this,{clock,authorizedCaller,authorizedOwnerSession,verifyConsumeApproval,resolveExact,connected,blocked,claimAttempt,readScoped,sendExact});
  this.pending=new Map();this.generation=0;
 }
 stop() { this.generation++;this.pending.clear(); }
 clean() { for(const [id,d] of this.pending) if(d.expiresAt<=this.clock())this.pending.delete(id); }
 authorized(ctx) { return !!(ctx && bounded(ctx.subject,128) && bounded(ctx.grantBinding,128) && Array.isArray(ctx.scopes) && ctx.scopes.includes(PROPOSED_SCOPE) && this.authorizedCaller(ctx)===true); }
 live(d) { return this.generation===d.generation && this.pending.get(d.id)===d && d.expiresAt>this.clock(); }
 find(ctx,id) { this.clean();if(!this.authorized(ctx)||!uuid(id))throw Error();const d=this.pending.get(id);if(!d||d.subject!==ctx.subject||d.grantBinding!==ctx.grantBinding||!this.live(d))throw Error();return d; }
 safeRoom(d,r,review=false) {
  return !!(r && r.kind===d.kind && r.verified===true && (r.consent===true||(r.kind==='direct'&&r.consentPending===true&&(review||d.ephemeralConsentAttested===true))) && (d.kind!=='group'||r.membersConsented===true) &&
   r.self===false && bounded(r.binding,128) && bounded(r.id,128) && bounded(r.localLabel,128) &&
   r.exactTarget===d.target && this.blocked(r)===false);
 }
 prepare(ctx,a) {
  this.clean();if(!this.authorized(ctx)||!a||typeof a!=='object'||Array.isArray(a)||Object.keys(a).some(k=>!['kind','target','intent','count','text'].includes(k))||
   a.kind!=='direct'||!['read','send'].includes(a.intent)||!bounded(a.target,128)||a.target!==a.target.trim())throw Error();
  if(a.intent==='read' && (!Number.isInteger(a.count)||a.count<1||a.count>MAX_ROWS||'text' in a))throw Error();
  if(a.intent==='send' && (a.kind!=='direct'||!bounded(a.text,MAX_TEXT)||'count' in a))throw Error();
  if(this.pending.size>=MAX_PENDING || [...this.pending.values()].some(d=>d.subject===ctx.subject))throw Error();
  const id=randomUUID(),t=this.clock();
  this.pending.set(id,{id,subject:ctx.subject,grantBinding:ctx.grantBinding,kind:a.kind,target:a.target,intent:a.intent,count:a.count,text:a.text,expiresAt:t+TTL,generation:this.generation,status:'awaiting_owner_review'});
  return {request_id:id,status:'awaiting_owner_review',expires_at:new Date(t+TTL).toISOString()};
 }
 status(ctx,id) { const d=this.find(ctx,id);return {request_id:id,status:d.status,expires_at:new Date(d.expiresAt).toISOString()}; }
 cancel(ctx,id) { const d=this.find(ctx,id);if(d.status==='executing')throw Error();this.pending.delete(id);return {status:'cancelled'}; }
 // Called exclusively by private local dashboard, not remote MCP. Review returns exact
 // text, verified room display label/binding and an approval digest for the local UI.
 async localReview(ownerSession,id) {
  this.clean();if(this.authorizedOwnerSession(ownerSession)!==true||!this.connected())throw Error();
  const d=this.pending.get(id);if(!d||ownerSession.subject!==d.subject||d.status!=='awaiting_owner_review'||!this.live(d))throw Error();
  d.status='resolving';
  try {
   const r=await this.resolveExact({kind:d.kind,target:d.target});
   if(!this.live(d)||this.authorizedOwnerSession(ownerSession)!==true||!this.connected()||!this.safeRoom(d,r,true))throw Error();
   d.requiresConsentAttestation=r.consent!==true&&r.consentPending===true;
   d.room={id:r.id,binding:r.binding,localLabel:r.localLabel};d.challenge=randomUUID();
   d.digest=hash([d.id,d.subject,d.grantBinding,d.kind,d.target,d.intent,d.count,d.text,r.id,r.binding,d.expiresAt,d.challenge,d.requiresConsentAttestation]);
   d.status='awaiting_exact_approval';
   return {request_id:id,challenge:d.challenge,digest:d.digest,kind:d.kind,recipient:r.localLabel,intent:d.intent,count:d.count,text:d.text,expires_at:new Date(d.expiresAt).toISOString(),requires_consent_attestation:d.requiresConsentAttestation};
  }catch{if(this.live(d))this.pending.delete(id);throw Error('Exact local recipient verification unavailable');}
 }
 // Receipt must come from verified local owner UI; not a boolean asserted by model.
 async localApprove(ownerSession,{request_id,challenge,receipt}) {
  this.clean();if(this.authorizedOwnerSession(ownerSession)!==true||!this.connected())throw Error();
  const d=this.pending.get(request_id);
  if(!d||ownerSession.subject!==d.subject||d.status!=='awaiting_exact_approval'||challenge!==d.challenge||!this.live(d))throw Error();
  d.status='verifying_approval';
  try {
   if(await this.verifyConsumeApproval({ownerSession,receipt,digest:d.digest,challenge,expiresAt:d.expiresAt,requiresConsentAttestation:d.requiresConsentAttestation})!==true)throw Error();
   d.ephemeralConsentAttested=d.requiresConsentAttestation===true;
   const r=await this.resolveExact({kind:d.kind,target:d.target});
   if(!this.live(d)||this.authorizedOwnerSession(ownerSession)!==true||!this.connected()||!this.safeRoom(d,r)||r.id!==d.room.id||r.binding!==d.room.binding)throw Error();
   d.ownerSession=ownerSession;d.status='owner_approved';
   return {status:'owner_approved'};
  }catch{if(this.live(d))this.pending.delete(request_id);throw Error('Owner approval unavailable or identity changed');}
 }
 async execute(ctx,id) {
  const d=this.find(ctx,id);if(d.status!=='owner_approved'||!this.connected())throw Error();
  // Lock before the first await; never concurrent execution or redemption.
  d.status='executing';
  let transportStarted=false;
  try {
   let r=await this.resolveExact({kind:d.kind,target:d.target});
   const valid=()=>this.live(d)&&this.authorized(ctx)&&this.authorizedOwnerSession(d.ownerSession)===true&&this.connected()&&this.safeRoom(d,r)&&r.id===d.room.id&&r.binding===d.room.binding;
   if(!valid())throw Error();
   if(d.intent==='read') {
    const out=await this.readScoped({room:{...r,ephemeralConsentAttested:d.ephemeralConsentAttested===true},count:d.count,expiresAt:d.expiresAt,valid});
    r=await this.resolveExact({kind:d.kind,target:d.target});
    if(!valid())throw Error();
    if(out?.status==='no_anchor')return {status:'no_anchor'};
    // The read adapter is responsible for proving the real anchor. Reject broad, unverified,
    // wrong-room and non-text rows, even if adapter returns a malformed response.
    if(out?.anchorVerified!==true||!Array.isArray(out.rows)||out.rows.length>d.count||
       out.rows.some(x=>x.binding!==r.binding||x.kind!=='text'||!bounded(x.message_id,128)||!bounded(x.text,4000)||typeof x.from_owner!=='boolean'||!Number.isFinite(x.received_at)||x.received_at>this.clock()+5000)||
       new Set(out.rows.map(x=>x.message_id)).size!==out.rows.length)throw Error();
    return {status:'available',messages:out.rows.map(x=>({message_id:x.message_id,text:x.text,from_owner:x.from_owner,received_at:new Date(x.received_at).toISOString()}))};
   }
   // Durable claim is for the recipient/text operation, not just the draft id. An unresolved
   // attempt must be reviewed locally before a new identical delivery is allowed.
   const operationKey=hash([d.subject,r.binding,d.text]);
   if(await this.claimAttempt({operationKey,requestId:id,binding:r.binding,textHash:hash(d.text),expiresAt:d.expiresAt})!==true||!valid())throw Error();
   r=await this.resolveExact({kind:d.kind,target:d.target});
   if(!valid())throw Error();
   transportStarted=true;
   if(await this.sendExact({room:{...r,ephemeralConsentAttested:d.ephemeralConsentAttested===true},text:d.text,operationKey,expiresAt:d.expiresAt,valid})!==true)throw Error();
   return {status:'submitted_to_whatsapp'};
  }catch{if(transportStarted)return {status:'submission_uncertain_do_not_retry'};throw Error();}
  finally{if(this.pending.get(id)===d)this.pending.delete(id);}
 }
 // Expose only the four proposed operations; approval and lookup never remote tools.
 async rpc(req,ctx) {
  const id=req?.id,p=req?.params,a=p?.arguments;
  try {
   if(!this.authorized(ctx))throw Error();
   if(req.method==='tools/list')return{jsonrpc:'2.0',id,result:{tools:proposedTools}};
   if(req.method!=='tools/call'||!a||typeof a!=='object'||Array.isArray(a))throw Error();
   const tool=proposedTools.find(t=>t.name===p.name);
   if(!tool||Object.keys(a).some(k=>!(k in tool.inputSchema.properties))||tool.inputSchema.required.some(k=>!(k in a)))throw Error();
   if(p.name==='prepare_owner_on_demand')return result(id,this.prepare(ctx,a));
   if(p.name==='owner_on_demand_status')return result(id,this.status(ctx,a.request_id));
   if(p.name==='cancel_owner_on_demand')return result(id,this.cancel(ctx,a.request_id));
   if(p.name==='execute_owner_on_demand')return result(id,await this.execute(ctx,a.request_id));
   throw Error();
  }catch{return denial(id);}
 }
}
