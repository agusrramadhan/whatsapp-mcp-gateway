// ISOLATED STAGING integration adapter; no live server, socket or network clients.
// Production must supply verified OAuth introspection and local owner authentication,
// and attach remoteRpc and local review methods to separate legitimate listeners.
import {randomBytes,createHash,createHmac,timingSafeEqual} from 'node:crypto';
import {constants,openSync,closeSync,writeFileSync,fsyncSync,lstatSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {StagedOnDemand,PROPOSED_SCOPE,proposedTools} from './core.mjs';

const random=()=>randomBytes(32).toString('base64url');
const safeEq=(a,b)=>{
 if(typeof a!=='string'||typeof b!=='string')return false;
 const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);
};
const keyOK=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const validId=x=>typeof x==='string'&&/^[0-9a-f-]{36}$/i.test(x);

// Durable, atomic operation claim: same exact owner/recipient/text digest remains
// blocked across process restarts. No resend/reset via model-facing methods.
export class DurableAttemptLedger {
 constructor(directory) {
  if(!isAbsolute(directory))throw Error('Absolute isolated ledger directory required');
  const stat=lstatSync(directory);
  if(!stat.isDirectory()||stat.isSymbolicLink()||(stat.mode&0o077)!==0||
      (typeof process.getuid==='function'&&stat.uid!==process.getuid()))throw Error('Unsafe ledger directory');
  this.directory=directory;
 }
 claim({operationKey,requestId,binding,textHash,expiresAt}) {
  if(!keyOK(operationKey)||!keyOK(textHash)||!validId(requestId)||typeof binding!=='string'||!Number.isFinite(expiresAt))return false;
  let fd,dirfd;
  try {
   // O_EXCL is the durable single-winner barrier across processes. On any partial
   // write failure the claim remains; the operation must NOT be automatically retried.
   fd=openSync(join(this.directory,operationKey+'.claim'),constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);
   writeFileSync(fd,JSON.stringify({version:1,requestId,textHash,expiresAt,state:'claimed_no_automatic_retry'})+'\n');
   fsyncSync(fd);closeSync(fd);fd=undefined;
   dirfd=openSync(this.directory,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
   fsyncSync(dirfd);closeSync(dirfd);dirfd=undefined;
   return true;
  }catch{return false;}
  finally{if(fd!==undefined)closeSync(fd);if(dirfd!==undefined)closeSync(dirfd);}
 }
}

// Authenticating an OAuth grant is different from reading a supplied scope string.
// verifyAccessToken(record) must be implemented by the resource server against
// its freshly consented authorization record, NOT via model/tool supplied claims.
export class ScopeBoundary {
 #issued=new WeakMap();
 constructor({enabled=false,resource,ownerSubject,verifyAccessToken,clock=Date.now}) {
  if(typeof resource!=='string'||!resource.startsWith('https://')||!ownerSubject||typeof verifyAccessToken!=='function')throw Error('Verified OAuth resource and principal required');
  Object.assign(this,{enabled,resource,ownerSubject,verifyAccessToken,clock});
 }
 auth(header) {
  if(this.enabled!==true||typeof header!=='string'||!/^Bearer [A-Za-z0-9_-]{43}$/.test(header))return null;
  const token=header.slice(7);let record;try{record=this.verifyAccessToken(token);}catch{return null;}
  if(!this.validRecord(record))return null;
  const grantBinding=createHash('sha256').update(JSON.stringify([record.subject,record.clientId,record.consentId,this.resource,PROPOSED_SCOPE])).digest('hex');
  const ctx=Object.freeze({subject:record.subject,grantBinding,scopes:Object.freeze([PROPOSED_SCOPE])});
  this.#issued.set(ctx,{token,clientId:record.clientId,consentId:record.consentId});
  return ctx;
 }
 validRecord(r) {
  return !!(r?.verified===true&&r.explicitConsent===true&&r.subject===this.ownerSubject&&r.resource===this.resource&&
    typeof r.clientId==='string'&&r.clientId.length>0&&typeof r.consentId==='string'&&r.consentId.length>0&&
    Array.isArray(r.scopes)&&r.scopes.includes(PROPOSED_SCOPE)&&Number.isFinite(r.expiresAt)&&r.expiresAt>this.clock());
 }
 stillAuthorized(ctx) {
  if(this.enabled!==true)return false;
  const auth=this.#issued.get(ctx);if(!auth)return false;
  let r;try{r=this.verifyAccessToken(auth.token);}catch{return false;}
  return this.validRecord(r)&&r.clientId===auth.clientId&&r.consentId===auth.consentId;
 }
}

// Private owner review authentication must be provided by the legitimate local
// dashboard owner-login boundary. This class does not mint credentials from a
// tool request. A verified authenticated owner session is required per request.
export class LocalApprovalBoundary {
 #sessions=new Map();#reviews=new Map();#used=new Map();#secret=randomBytes(32);
 constructor({origin,ownerSubject,verifyLocalLogin,exactPresence=null,clock=Date.now}) {
  const u=new URL(origin);
  if(u.origin!==origin||u.protocol!=='http:'||u.hostname!=='127.0.0.1'||typeof verifyLocalLogin!=='function'||!ownerSubject)throw Error('Private loopback review origin and login verifier required');
  Object.assign(this,{origin,ownerSubject,verifyLocalLogin,exactPresence,clock});
 }
 beginAuthenticatedSession(loginProof) {
  const verified=this.verifyLocalLogin(loginProof);
  if(verified?.verified!==true||verified.subject!==this.ownerSubject||!Number.isFinite(verified.expiresAt)||verified.expiresAt<=this.clock())throw Error('Verified local owner login required');
  for(const k of this.#sessions.keys())this.#record(k);
  if(this.#sessions.size>=10)throw Error('Local session limit');
  const key=random(),csrf=random(),session=Object.freeze({subject:this.ownerSubject,sessionId:random()});
  this.#sessions.set(key,{session,csrf,expiresAt:Math.min(verified.expiresAt,this.clock()+15*60_000),loginProof});
  return {sessionKey:key,csrf,expiresAt:this.#sessions.get(key).expiresAt}; // private listener only; use HttpOnly SameSite=Strict session cookie
 }
 #record(key) {
  const r=this.#sessions.get(key);
  const proof=r&&this.verifyLocalLogin(r.loginProof);
  if(!r||r.expiresAt<=this.clock()||proof?.verified!==true||proof.subject!==this.ownerSubject||!Number.isFinite(proof.expiresAt)||proof.expiresAt<=this.clock()){this.#sessions.delete(key);return null;}
  return r;
 }
 authorizeSession(session) {
  for(const [key,r] of this.#sessions)if(r.session===session)return !!this.#record(key);
  return false;
 }
 #verifyPost({sessionKey,csrf,origin,host,method}) {
  const r=this.#record(sessionKey);
  if(!r||method!=='POST'||origin!==this.origin||host!==new URL(this.origin).host||!safeEq(csrf,r.csrf))throw Error('Invalid local owner action');
  return r.session;
 }
 async review(core,request,transport) {
  const s=this.#verifyPost(transport),v=await core.localReview(s,request);
  if(!this.authorizeSession(s))throw Error('Local session revoked');
  this.#reviews.set(request,{session:s,challenge:v.challenge,digest:v.digest,expiresAt:Date.parse(v.expires_at),preview:v});
  return this.exactPresence?{...v,native_challenge:this.exactPresence.exactChallenge(v).toString('base64url')}:v; // local review only; renderer must HTML-escape every value, no remote return
 }
 async approve(core,{request_id,challenge,approved,native_proof},transport) {
  const s=this.#verifyPost(transport),v=this.#reviews.get(request_id);
  if(approved!=='yes'||!v||v.session!==s||!safeEq(challenge,v.challenge)||v.expiresAt<=this.clock())throw Error('Explicit current owner approval required');
  if((v.preview.requires_consent_attestation&&!this.exactPresence)||(this.exactPresence&&this.exactPresence.verifyExactApproval(native_proof,v.preview)!==true))throw Error('Authenticated exact owner signature required');
  this.#reviews.delete(request_id);
  const receipt=this.#mac(s,v);
  return core.localApprove(s,{request_id,challenge,receipt});
 }
 #mac(s,v) { return createHmac('sha256',this.#secret).update(JSON.stringify([s.subject,s.sessionId,v.challenge,v.digest,v.expiresAt])).digest('hex'); }
 verifyConsume({ownerSession,receipt,digest,challenge,expiresAt}) {
  if(!this.authorizeSession(ownerSession)||!Number.isFinite(expiresAt)||expiresAt<=this.clock()||!keyOK(digest)||typeof challenge!=='string')return false;
  const v={digest,challenge,expiresAt},expected=this.#mac(ownerSession,v);
  for(const [key,expiry] of this.#used)if(expiry<=this.clock())this.#used.delete(key);
  if(!safeEq(receipt,expected)||this.#used.has(expected))return false;
  this.#used.set(expected,expiresAt);return true;
 }
 revoke() { this.#sessions.clear();this.#reviews.clear();this.#used.clear();this.#secret=randomBytes(32); }
}

// The new discovery is opt-in. Existing OAuth tool discovery/routes remain as before.
// No public review endpoint; no new actions have been added to a live server.
export function createStagedIntegration({enabled=false,resource,ownerSubject,verifyAccessToken,localOrigin,verifyLocalLogin,exactPresence=null,ledgerDirectory,clock=Date.now,
  resolveExact,connected,blocked,readScoped,sendExact}) {
 const scope=new ScopeBoundary({enabled,resource,ownerSubject,verifyAccessToken,clock});
 const review=new LocalApprovalBoundary({origin:localOrigin,ownerSubject,verifyLocalLogin,exactPresence,clock});
 const ledger=new DurableAttemptLedger(ledgerDirectory);
 const core=new StagedOnDemand({clock,authorizedCaller:ctx=>scope.stillAuthorized(ctx),authorizedOwnerSession:s=>review.authorizeSession(s),verifyConsumeApproval:x=>review.verifyConsume(x),
   resolveExact,connected,blocked,claimAttempt:x=>ledger.claim(x),readScoped,sendExact});
 return {
  // Static schemas only; resource server should merge these only at approved rollout.
  discovery:()=>enabled===true?proposedTools.map(t=>({...t,securitySchemes:[{type:'oauth2',scopes:[PROPOSED_SCOPE]}],_meta:{securitySchemes:[{type:'oauth2',scopes:[PROPOSED_SCOPE]}]}})):[],
  async remoteRpc(request,authorization) {
   if(enabled!==true)return {jsonrpc:'2.0',id:request?.id,error:{code:-32601,message:'Capability disabled'}};
   const ctx=scope.auth(authorization);
   if(!ctx)return {jsonrpc:'2.0',id:request?.id,result:{isError:true,content:[{type:'text',text:'Fresh explicit owner on-demand authorization required.'}],_meta:{'mcp/www_authenticate':['Bearer error="insufficient_scope", scope="'+PROPOSED_SCOPE+'"']}}};
   return core.rpc(request,ctx);
  },
  beginAuthenticatedLocalSession:proof=>review.beginAuthenticatedSession(proof),
  localReview:(id,transport)=>review.review(core,id,transport),
  localApprove:(approval,transport)=>review.approve(core,approval,transport),
  stop:()=>{core.stop();review.revoke();},
 };
}
