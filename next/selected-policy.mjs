import {createHash,randomBytes} from 'node:crypto';
import {statSync,readFileSync,writeFileSync,renameSync} from 'node:fs';
const sha=x=>createHash('sha256').update(x).digest('hex');
export const empty=()=>({version:1,account:'main',mode:'off',endsAt:0,selected:[]});
export const phoneOK=n=>typeof n==='string'&&/^[1-9]\d{7,14}$/.test(n);
const safeId=id=>typeof id==='string'&&/^contact-[a-f0-9-]{36}$/.test(id);
const supported=m=>['off','draft','auto'].includes(m);
export function readPrivate(p){if(statSync(p).mode&0o077)throw Error('Unsafe configuration permissions');return JSON.parse(readFileSync(p,'utf8'))}
export function loadSelection(p){try{const s=readPrivate(p);if(s.version!==1||s.account!=='main'||!supported(s.mode)||!Number.isFinite(s.endsAt)||!Array.isArray(s.selected)||!s.selected.every(x=>safeId(x.id)&&/^[a-f0-9]{64}$/.test(x.phoneHash)))return empty();return s}catch{return empty()}}
export function saveSelection(p,data){const tmp=p+'.'+randomBytes(8).toString('hex')+'.tmp';writeFileSync(tmp,JSON.stringify(data,null,2)+'\n',{mode:0o600,flag:'wx'});renameSync(tmp,p)}
export function buildSelection(profiles,ids,mode,endsAt,approved,now=Date.now()){
 if(approved!==true||!['auto','draft'].includes(mode)||!Number.isFinite(endsAt)||endsAt<=now)throw Error('Selection needs explicit informed activation');
 const unique=[...new Set(ids)];if(!unique.length)throw Error('Select consenting contacts');
 const selected=unique.map(id=>{const c=profiles.contacts.find(x=>x.id===id);if(!c||!safeId(id)||!phoneOK(c.number)||!c.aware||!['auto','draft'].includes(c.mode))throw Error('Each selected contact needs consent and AUTO/DRAFT');return {id,phoneHash:sha(c.number)}});
 return {version:1,account:'main',mode,endsAt,selected};
}
export function currentSelection(selected,profiles,now=Date.now()){
 const candidates=new Map(),rules=Object.create(null);
 if(!selected||selected.mode==='off'||selected.endsAt<=now)return {mode:'off',endsAt:0,chatRules:rules,contacts:candidates};
 for(const entry of selected.selected){
  const c=profiles.contacts.find(x=>x.id===entry.id);
  if(!c||!c.aware||!phoneOK(c.number)||sha(c.number)!==entry.phoneHash||!['auto','draft'].includes(c.mode))continue;
  // Stable aliases use profile IDs, no phone numbers.
  candidates.set(c.id,c);
  rules[c.id]={kind:'direct',mode:selected.mode==='draft'?'draft':c.mode,senders:[c.id],consent:true};
 }
 return {mode:selected.mode,endsAt:selected.endsAt,chatRules:rules,contacts:candidates};
}
