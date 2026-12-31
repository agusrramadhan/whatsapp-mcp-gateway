// Candidate adapter for existing singleton WA transport. No live imports/connections.
// Exact, locally consented direct profiles only. Unconfigured numbers and all group
// operations are deliberately denied; never enumerate remote chats or enable history sync.
import {createHash} from 'node:crypto';
import {createResolver} from '../owner-on-demand.staged.mjs';
import {createScopedAnchoredRead} from './existing-boundaries.mjs';
const fold=x=>typeof x==='string'?x.trim().normalize('NFKC').toLocaleLowerCase('id-ID'):'';
const pnOK=x=>typeof x==='string'&&/^\+?[1-9]\d{7,14}$/.test(x);
const clean=x=>x.replace(/^\+/,'');
const bindingOK=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function createLiveDirectBindings({getSocket,profileSource,norm,onDemandType,blocked,clock=Date.now,waitBudgetMs=12_000}){
 const connected=()=>!!getSocket(),resolver=createResolver({socket:getSocket,norm,knownProfiles:profileSource});
 const byTarget=target=>{
   const explicit=pnOK(target),candidates=profileSource().filter(p=>pnOK(p?.number)&&(explicit?clean(p.number)===clean(target):fold(p.name)===fold(target)));
   if(candidates.length>1)return null;
   if(candidates.length===1){const p=candidates[0];if(p.aware!==true||typeof p.id!=='string'||!p.id||p.id.length>128||typeof p.name!=='string'||!p.name)return null;return p;}
   // Unknown name cannot be safely matched. Exact explicit international phone only;
   // the native operation review must affirm the contact's consent. No enrollment.
   if(!explicit||!target.startsWith("+"))return null;
   const number=clean(target);
   return {id:'ephemeral:'+createHash('sha256').update(number).digest('hex'),name:'One-off direct contact',number,aware:false,ephemeral:true};
 };
 async function resolveExact({kind,target}){
   if(kind!=='direct'||!connected()||typeof target!=='string')return null;
   const profile=byTarget(target);if(!profile)return null;
   const expectedId=profile.id,expectedNum=clean(profile.number);
   const r=await resolver('direct',expectedNum),current=byTarget(target);
   if(!r||!connected()||!current||current.id!==expectedId||clean(current.number)!==expectedNum||!bindingOK(r.binding))return null;
   const directJid=norm(expectedNum+'@s.whatsapp.net');
   if(!r.jids?.has(directJid))return null;
   const localLabel=current.name+' · +'+expectedNum;if(localLabel.length>128)return null;
   const room={...r,id:expectedId,localLabel,exactTarget:target,consent:current.aware===true,consentPending:current.ephemeral===true,verified:true,self:false,directJid};
   return blocked(room)===false?room:null;
 }
 const reads=createScopedAnchoredRead({getSocket,connected,blocked,onDemandType,clock,norm,waitBudgetMs,resolveVerifiedRoom:room=>resolveExact({kind:room.kind,target:room.exactTarget})});
 async function sendExact({room,text,operationKey,expiresAt,valid}){
   if(!valid()||room?.kind!=='direct'||!bindingOK(operationKey)||typeof text!=='string'||!text.trim()||text.length>1000||expiresAt<=clock())throw Error('No current exact owner-approved direct send');
   const current=await resolveExact({kind:room.kind,target:room.exactTarget});
   if(!valid()||!current||(current.consent!==true&&!(current.consentPending===true&&room.ephemeralConsentAttested===true))||current.binding!==room.binding||current.id!==room.id||current.directJid!==room.directJid||expiresAt<=clock())throw Error('Exact identity, consent, or grant changed');
   const socket=getSocket();if(!socket||typeof socket.sendMessage!=='function')throw Error('No current verified transport');
   // Only executed after durable one-use claim in StagedOnDemand and exact native
   // proof. One send invocation, no retry, no quote reconstruction/signature edits.
   const submitted=await socket.sendMessage(current.directJid,{text});
   return !!submitted?.key?.id;
 }
 return {...reads,resolveExact,sendExact,connected,blocked};
}
