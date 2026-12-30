// Persist only SHA-256 token digests in owner-only storage; rotate refresh tokens.
import {createHash, randomBytes} from 'node:crypto';
import {existsSync,readFileSync,writeFileSync,renameSync,statSync,unlinkSync} from 'node:fs';
const hash=v=>createHash('sha256').update(v).digest('hex');
const valid=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const token=()=>randomBytes(32).toString('base64url');
export class OAuthStore {
 constructor(path,{clock=Date.now,endsAt=0,accessMs=600000}={}) {
  this.path=path;this.clock=clock;this.endsAt=endsAt;this.accessMs=accessMs;this.access={};this.refresh={};
  if(existsSync(path)) {if((statSync(path).mode&0o077)!==0)throw Error('Insecure OAuth store permissions');const j=JSON.parse(readFileSync(path,'utf8'));if(j.version!==1||typeof j.access!=='object'||typeof j.refresh!=='object')throw Error('Corrupt OAuth store');this.access=j.access;this.refresh=j.refresh;}
 }
 persist(){const now=this.clock();for(const map of [this.access,this.refresh])for(const [k,v] of Object.entries(map))if(!v||v.expires<=now)delete map[k];const tmp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';try{writeFileSync(tmp,JSON.stringify({version:1,access:this.access,refresh:this.refresh}),{mode:0o600,flag:'wx'});renameSync(tmp,this.path);}finally{if(existsSync(tmp))unlinkSync(tmp)}}
 issue(clientId,resource,scope='demo'){const now=this.clock();if(now>=this.endsAt)throw Error('Trial expired');const a=token(),r=token(),expiry=Math.min(now+this.accessMs,this.endsAt);this.access[hash(a)]={clientId,resource,expires:expiry,scope};this.refresh[hash(r)]={clientId,resource,expires:this.endsAt,scope};this.persist();return {access_token:a,refresh_token:r,token_type:'Bearer',expires_in:Math.max(1,Math.floor((expiry-now)/1000)),scope}}
 scopeFor(value,resource){const now=this.clock();if(!valid(value)||now>=this.endsAt)return false;const r=this.access[hash(value)];return r&&r.expires>now&&r.resource===resource?(r.scope||'demo'):null}
 authorize(value,resource){return !!this.scopeFor(value,resource)}
 rotate(value,clientId,resource,requestedScope){const now=this.clock();if(!valid(value)||now>=this.endsAt)return null;const k=hash(value),r=this.refresh[k];if(!r||r.expires<=now||r.clientId!==clientId||r.resource!==resource)return null;const scope=r.scope||'demo';if(requestedScope&&requestedScope!==scope)return null;delete this.refresh[k];return this.issue(clientId,resource,scope)}
 revokeAll(){this.access={};this.refresh={};this.persist()}
}
