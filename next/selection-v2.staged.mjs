// Atomic v2 per-contact activation; v1 files remain readable. Production selected-policy.mjs is unchanged.
import {createHash} from 'node:crypto';import {readPrivate,saveSelection,buildSelection,empty as legacyEmpty,phoneOK,loadSelection as legacyLoad,currentSelection as legacyCurrent} from './selected-policy.mjs';
export {readPrivate,saveSelection,buildSelection,phoneOK};
const sha=x=>createHash('sha256').update(x).digest('hex'),safe=id=>typeof id==='string'&&/^contact-[a-f0-9-]{36}$/.test(id),validMode=x=>['auto','draft'].includes(x),validEntry=x=>safe(x?.id)&&/^[a-f0-9]{64}$/.test(x.phoneHash)&&validMode(x.mode)&&Number.isFinite(x.endsAt)&&x.endsAt>0;
export const empty=()=>({version:2,account:'main',mode:'off',endsAt:0,selected:[]});
export function loadSelection(path){try{const p=readPrivate(path);if(p.version===1)return legacyLoad(path);if(p.version!==2||p.account!=='main'||!Array.isArray(p.selected)||!p.selected.every(validEntry)||new Set(p.selected.map(x=>x.id)).size!==p.selected.length)return empty();return p}catch{return empty()}}
function activeEntries(previous,profiles,now){if(previous?.version===1){const a=legacyCurrent(previous,profiles,now);return [...a.contacts].map(([id,c])=>({id,phoneHash:sha(c.number),mode:a.chatRules[id].mode,endsAt:a.endsAt}));}if(previous?.version!==2)return [];return previous.selected.filter(x=>{const c=profiles.contacts.find(c=>c.id===x.id);return validEntry(x)&&x.endsAt>now&&c?.aware&&phoneOK(c.number)&&sha(c.number)===x.phoneHash});}
function materialize(selected){const mode=selected.some(x=>x.mode==='auto')?'auto':selected.length?'draft':'off';return {version:2,account:'main',mode,endsAt:selected.length?Math.max(...selected.map(x=>x.endsAt)):0,selected};}
export function applySelection(previous,profiles,ids,mode,endsAt,approved,now=Date.now()){
 if(!Array.isArray(ids)||!ids.length||ids.length>100||!['off','draft','auto'].includes(mode))throw Error('Select at least one contact and valid mode');const chosen=[...new Set(ids)];if(!chosen.every(safe))throw Error('Only direct contacts; group history is separate');
 if(mode!=='off'&&(approved!==true||!Number.isFinite(endsAt)||endsAt<=now))throw Error('Explicit informed consent and duration required');
 // Validate the entire selection before producing any change. No partial writes or unselected-contact overwrite.
 const updates=chosen.map(id=>{const c=profiles.contacts.find(x=>x.id===id);if(!c)throw Error('Unknown contact');if(mode==='off')return null;if(!c.aware||!phoneOK(c.number))throw Error('Each selected contact must have informed consent and valid phone');return {id,phoneHash:sha(c.number),mode,endsAt}}).filter(Boolean);
 return materialize(activeEntries(previous,profiles,now).filter(x=>!chosen.includes(x.id)).concat(updates));
}
export function currentSelection(previous,profiles,now=Date.now()){
 if(previous?.version===1)return legacyCurrent(previous,profiles,now);const entries=activeEntries(previous,profiles,now),s=materialize(entries),rules=Object.create(null),contacts=new Map();for(const e of entries){const c=profiles.contacts.find(x=>x.id===e.id);contacts.set(e.id,{...c,mode:e.mode});rules[e.id]={kind:'direct',mode:e.mode,senders:[e.id],consent:true,endsAt:e.endsAt};}return {mode:s.mode,endsAt:s.endsAt,chatRules:rules,contacts};
}
