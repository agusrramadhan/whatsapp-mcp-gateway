// One issuer/resource, separate least-privilege scopes, fresh verified owner consent.
// No old credentials or access tokens are imported into the new gateway.
import { createHash, randomUUID } from 'node:crypto';
import { OAuthStore } from '../../longterm/oauth-store.owner-manual.staged.mjs';
import { PROPOSED_SCOPE, proposedTools } from '../owner-on-demand-passphrase-session-stage/core.mjs';
import { enabledScopes, buildDiscovery, requiredRequestScopes, descriptor } from '../scope-discovery.staged.mjs';
import { ownerSelectedScope } from '../owner-manual-auth.mjs';
export { PROPOSED_SCOPE };
const hash = value => createHash('sha256').update(value).digest('hex');
const tokenValid = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
export const onDemandTool = req => req?.method === 'tools/call' && proposedTools.some(t => t.name === req.params?.name);
export function enabledUnified(opts={}) {
  return [...enabledScopes(opts), ...(opts.onDemandEnabled === true ? [PROPOSED_SCOPE] : [])];
}
export function normalizeUnified(input, opts={}) {
  if (input !== undefined && input !== null && typeof input !== 'string') return null;
  const values = (input ?? '').trim().split(/\s+/).filter(Boolean);
  if (!values.length) return 'demo';
  const enabled = enabledUnified(opts);
  if (values.some(s => !enabled.includes(s))) return null;
  return enabled.filter(s => values.includes(s)).join(' ');
}
export function selectUnified({requested, omitted, nativeConsent, ...opts}) {
  const normalized = normalizeUnified(requested, opts);
  if (!normalized || normalized.split(' ').includes(PROPOSED_SCOPE) && (omitted || nativeConsent !== true)) return null;
  const values = normalized.split(' ');
  const legacy = values.filter(s => s !== PROPOSED_SCOPE);
  const selection = legacy.length ? ownerSelectedScope({requested:legacy.join(' '),omitted,...opts}) : '';
  if (legacy.length && selection === null) return null;
  return normalizeUnified([selection,...(values.includes(PROPOSED_SCOPE)?[PROPOSED_SCOPE]:[])].filter(Boolean).join(' '),opts);
}
// The only way to bind this scope to a grant is an in-process proof generated
// after the real owner enters the pairing code and checks the separate box.
// Proof is one-use and must be redeemed after verified registered-client S256 PKCE.
export class UnifiedOAuthStore extends OAuthStore {
  #proofs = new WeakMap();
  constructor(path,{ownerSubject,opts,resource,...rest}) {
    super(path,rest);
    if (!ownerSubject || typeof resource !== 'string' && typeof resource !== 'function') throw Error('Owner and resource required');
    this.ownerSubject=ownerSubject;this.opts=opts;this.resourceBinding=resource;
  }
  get resource() { return typeof this.resourceBinding==='function'?this.resourceBinding():this.resourceBinding; }
  #validResource(resource) {return typeof resource==='string'&&resource===this.resource&&resource.startsWith('https://');}
  #bound(record) {return record?.explicitConsent===true&&record.subject===this.ownerSubject&&typeof record.consentId==='string'&&record.consentId.length>0;}
  bindFreshConsent({clientId,scope,resource,verifiedOwnerForm,nativeConsent}) {
    const normalized=normalizeUnified(scope,this.opts);
    if (verifiedOwnerForm!==true||!this.#validResource(resource)||!clientId||!scope||normalized!==scope) throw Error('Verified owner form required');
    if(scope.split(' ').includes(PROPOSED_SCOPE)&&nativeConsent!==true) throw Error('Separate on-demand consent required');
    const proof=Object.freeze({});
    this.#proofs.set(proof,{clientId,scope,resource,consentId:randomUUID(),expiresAt:this.clock()+120000});
    return proof;
  }
  issue(){throw Error('Use verified authorization path');}
  #mint(clientId,resource,scope,consentId) {
    const result=super.issue(clientId,resource,scope);
    for(const [map,value] of [[this.access,result.access_token],[this.refresh,result.refresh_token]]) {
      Object.assign(map[hash(value)],{subject:this.ownerSubject,consentId,explicitConsent:true});
    }
    this.persist();return result;
  }
  issueAfterPkce({proof,clientId,scope,resource,verifiedPkce}) {
    const c=this.#proofs.get(proof);this.#proofs.delete(proof);
    if(verifiedPkce!==true||!c||c.expiresAt<=this.clock()||c.clientId!==clientId||c.scope!==scope||c.resource!==resource||!this.#validResource(resource)) throw Error('Fresh verified PKCE and exact consent required');
    return this.#mint(clientId,resource,scope,c.consentId);
  }
  scopeFor(value,resource) {
    if(!tokenValid(value)||!this.#validResource(resource))return null;
    const scope=super.scopeFor(value,resource),r=this.access[hash(value)];
    return scope&&normalizeUnified(scope,this.opts)===scope&&this.#bound(r)?scope:null;
  }
  verifyOnDemand(value) {
    const scope=this.scopeFor(value,this.resource);if(!scope||!scope.split(' ').includes(PROPOSED_SCOPE))return null;
    const r=this.access[hash(value)];
    return {verified:true,explicitConsent:true,subject:r.subject,clientId:r.clientId,resource:r.resource,consentId:r.consentId,expiresAt:r.expires,scopes:[PROPOSED_SCOPE]};
  }
  rotate(value,clientId,resource,requested) {
    if(!tokenValid(value)||!this.#validResource(resource))return null;
    const key=hash(value),r=this.refresh[key],scope=r?.scope;
    if(!r||!this.#bound(r)||r.expires<=this.clock()||r.clientId!==clientId||r.resource!==resource||normalizeUnified(scope,this.opts)!==scope||(requested&&requested!==scope))return null;
    delete this.refresh[key];this.persist();return this.#mint(clientId,resource,scope,r.consentId);
  }
  revokeOnDemand() {
    for(const map of [this.access,this.refresh])for(const [key,r] of Object.entries(map))if(r?.scope?.split(' ').includes(PROPOSED_SCOPE))delete map[key];
    this.persist();
  }
}
export function unifiedDiscovery({enabled,baseTools,manualTools,historyTools,groupTools}) {
  const legacy=enabled.filter(s=>s!==PROPOSED_SCOPE);
  const out=buildDiscovery({enabled:legacy,baseTools:baseTools.filter(t=>!proposedTools.some(p=>p.name===t.name)),manualTools,historyTools,groupTools});
  if(enabled.includes(PROPOSED_SCOPE)) {
    // Only this permission-status function asks for all advertised scopes. Other
    // operations carry their individual scope. No action takes place in status.
    const index=out.findIndex(t=>t.name==='gateway_permissions_status');
    if(index>=0)out[index]=descriptor(out[index],enabled);
    out.push(...proposedTools.map(t=>descriptor(t,[PROPOSED_SCOPE])));
  }
  return out;
}
export function unifiedRequired(req,enabled,opts) {
  if(onDemandTool(req))return [PROPOSED_SCOPE];
  if(req?.method==='tools/call'&&req.params?.name==='gateway_permissions_status')return [...enabled];
  return requiredRequestScopes(req,enabled.filter(s=>s!==PROPOSED_SCOPE),opts);
}
