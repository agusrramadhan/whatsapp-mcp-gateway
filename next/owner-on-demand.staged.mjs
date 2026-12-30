import {signReply} from './assistant-brand.mjs';
import {randomUUID,createHash} from 'node:crypto';
import {freshOuterText,sendVerifiedQuote} from './verified-quote.staged.mjs';
const fold=s=>typeof s==='string'?s.trim().normalize('NFKC').toLocaleLowerCase('id-ID'):'';
const pnOK=s=>typeof s==='string'&&/^\+?[1-9]\d{7,14}$/.test(s);
const groupOK=s=>typeof s==='string'&&/^\d+(?:-\d+)?@g\.us$/.test(s);
const h=s=>createHash('sha256').update(s).digest('hex');
const bounded=(s,n)=>typeof s==='string'&&!!s.trim()&&s.length<=n;
const result=(id,v)=>({jsonrpc:'2.0',id,result:{content:[{type:'text',text:JSON.stringify(v)}]}});
const error=(id,message)=>({jsonrpc:'2.0',id,error:{code:-32602,message}});
const schema=(properties,required)=>({type:'object',properties,required,additionalProperties:false});
const str={type:'string',minLength:1,maxLength:256};
export const onDemandTools=[
{name:'open_owner_task',description:'PRIVATE LOCAL MCP only. Open a single exact owner-requested room for an explicit read or reply task. Call only in direct response to the owner, never from an inbound WhatsApp event. No permanent enrollment or automatic replies.',inputSchema:schema({kind:{enum:['direct','group']},target:str,intent:{enum:['read','reply']},count:{type:'integer',minimum:1,maximum:10}},['kind','target','intent','count']),annotations:{readOnlyHint:false}},
{name:'read_owner_task',description:'Read up to the task-specific count of verified text. May need a fresh genuine WhatsApp anchor. Never broad history.',inputSchema:schema({task_id:str},['task_id']),annotations:{readOnlyHint:true}},
{name:'reply_owner_task',description:'Send one exact quote reply to a verified inbound message in the current owner-approved reply task. Consumes grant before sending; never retry uncertain submission.',inputSchema:schema({task_id:str,message_id:str,text:{type:'string',minLength:1,maxLength:1000}},['task_id','message_id','text']),annotations:{readOnlyHint:false,idempotentHint:false}},
{name:'close_owner_task',description:'Close this temporary task and discard cached text.',inputSchema:schema({task_id:str},['task_id']),annotations:{readOnlyHint:false}}
];
// No cloud-facing tools: owner action is initiated via permission-gated private Mac runtime.
// No background collection. All text held in RAM only for one scoped task, and dropped on close.
export class OwnerOnDemand{
 constructor({resolve,connected,blocked,fetch,send,clock=Date.now,onDemandType,norm=x=>x}){Object.assign(this,{resolve,connected,blocked,fetch,send,clock,onDemandType,norm});this.task=null;this.opening=false}
 close(){this.task=null}
 clean(){if(this.task&&(!this.connected()||this.task.expires<=this.clock()||this.blocked(this.task.room)))this.close()}
 allowed(jid){this.clean();return !!(this.task&&!this.task.sealed&&this.task.room.jids.has(this.norm(jid)))}
 async open(a){this.clean();if(this.task||this.opening||!this.connected()||!['read','reply'].includes(a.intent)||!['direct','group'].includes(a.kind)||!bounded(a.target,256)||!Number.isInteger(a.count)||a.count<1||a.count>10)throw Error('An exact owner task is already open or invalid');
 this.opening=true;try{const room=await this.resolve(a.kind,a.target);if(!room||this.blocked(room)||!this.connected())throw Error('Exact verified target unavailable or already under takeover; use the browser route or turn off takeover first');
 const now=this.clock(),id=randomUUID(); this.task={id,room,kind:a.kind,target:a.target,intent:a.intent,count:a.count,started:now,expires:now+180000,rows:new Map(),anchor:null,requested:false,pending:null,fetched:false,attempted:false};return {task_id:id,kind:room.kind,target:room.label,expires_at:new Date(now+180000).toISOString(),status:'waiting_for_anchor'};}finally{this.opening=false}}
 get(id){this.clean();if(!this.task||this.task.id!==id)throw Error('No current authorized task');return this.task}
 key(k,room){if(!k||!bounded(k.id,128)||typeof k.fromMe!=='boolean'||!room.jids.has(this.norm(k.remoteJid)))return null;const participant=k.participant?this.norm(k.participant):null;if(room.kind==='group'&&(!participant||!room.members.has(participant))||room.kind==='direct'&&participant)return null;return {id:k.id,remoteJid:this.norm(k.remoteJid),fromMe:k.fromMe,...(participant?{participant}:{})}}
 record(m,t,{history=false}={}){const key=this.key(m?.key,t.room),ts=Number(m?.messageTimestamp)*1000;if(!key||!Number.isFinite(ts)||ts>this.clock()+5000||(!history&&ts<t.started))return false;const text=freshOuterText(m.message);if(text===null)return false;const id='local-'+h(key.remoteJid+'|'+key.id+'|'+(key.participant??'')+'|'+key.fromMe).slice(0,40);if(!t.rows.has(id))t.rows.set(id,{id,key,ts,text});const sorted=[...t.rows.values()].sort((a,b)=>a.ts-b.ts);t.rows=new Map(sorted.slice(-t.count).map(x=>[x.id,x]));if(!t.anchor||(!history&&ts>t.anchor.ts))t.anchor={key,ts};return true}
 observe(m,type){this.clean();if(type!=='notify'||!this.task||this.task.sealed)return false;return this.record(m,this.task)}
 async reverify(t){const r=await this.resolve(t.kind,t.target);return this.task===t&&this.connected()&&this.clock()<t.expires&&r?.binding===t.room.binding&&!this.blocked(r)}
 allowNotification(n){this.clean();return !!(this.task?.pending?.id&&this.task.pending.expires>this.clock()&&n?.syncType===this.onDemandType&&n.peerDataRequestSessionId===this.task.pending.id)}
 async receive(ev){if(!this.allowNotification(ev))return false;const t=this.task,p=t.pending;t.pending=null;if(!await this.reverify(t)||!Array.isArray(ev.messages)||ev.messages.length>p.count||(ev.chats??[]).some(c=>!t.room.jids.has(this.norm(c.id)))||ev.messages.some(m=>!this.key(m?.key,t.room)||!Number.isFinite(Number(m.messageTimestamp))||Number(m.messageTimestamp)*1000>=p.anchor.ts)){t.fetched=true;return false}for(const m of ev.messages)this.record(m,t,{history:true});t.fetched=true;return true}
 async read(id){const t=this.get(id);if(!await this.reverify(t)){this.close();throw Error('Target identity or current permissions changed')}
 if(!t.anchor){this.close();return {status:'no_anchor',reason:'Cold history unavailable in gateway. Read the exact room through the authorized browser connector.'};}
 if(t.pending&&t.pending.expires<=this.clock()){t.pending=null;t.fetched=true}
 if(t.rows.size<t.count&&!t.requested){const count=t.count-t.rows.size;t.requested=true;const anchor=t.anchor;try{const id=await this.fetch(count,anchor.key,anchor.ts);if(typeof id==='string'&&id&&this.task===t){t.pending={id,anchor,count,expires:Math.min(t.expires,this.clock()+25000)};return {status:'history_pending'}}}catch{}t.fetched=true}
 if(t.pending)return {status:'history_pending'};
 const messages=[...t.rows.values()].sort((a,b)=>a.ts-b.ts).map(x=>({message_id:x.id,from_owner:x.key.fromMe,received_at:new Date(x.ts).toISOString(),text:x.text}));
 const value={status:'available',messages,partial:messages.length<t.count};t.sealed=true;if(t.intent==='read')this.close();return value;}
 async reply(a){const t=this.get(a.task_id);if(t.intent!=='reply'||t.attempted||!bounded(a.text,1000)||!await this.reverify(t))throw Error('Current exact reply task required');const row=t.rows.get(a.message_id),last=[...t.rows.values()].sort((a,b)=>b.ts-a.ts).find(x=>!x.key.fromMe);if(!row||row.key.fromMe||row.id!==last?.id)throw Error('Reply only to the latest verified inbound in this task');t.attempted=true;this.close();const text=signReply(a.text);try{if(!await this.send(row.key,row.text,text,t.room))throw Error();return{status:'submitted_to_whatsapp',message_id:row.id}}catch{throw Error('Submission uncertain; do not retry')}}
 async rpc(req){const id=req.id,p=req.params??{},a=p.arguments??{};if(req.method==='initialize')return{jsonrpc:'2.0',id,result:{protocolVersion:'2024-11-05',serverInfo:{name:'gateway-local-owner',version:'1.0'},capabilities:{tools:{}}}};if(req.method==='tools/list')return{jsonrpc:'2.0',id,result:{tools:onDemandTools}};if(req.method!=='tools/call')return error(id,'Unknown method');try{const tool=onDemandTools.find(x=>x.name===p.name);if(!tool||Object.keys(a).some(k=>!Object.keys(tool.inputSchema.properties).includes(k))||tool.inputSchema.required.some(k=>!(k in a)))throw Error('Invalid tool input');if(p.name==='open_owner_task')return result(id,await this.open(a));if(p.name==='read_owner_task')return result(id,await this.read(a.task_id));if(p.name==='reply_owner_task')return result(id,await this.reply(a));if(p.name==='close_owner_task'){this.get(a.task_id);this.close();return result(id,{closed:true})}throw Error('Unknown tool')}catch(e){return error(id,e.message)}}
}
// Adapter resolver returns only exact identity metadata; names are resolved locally, never as broad remote contact dumps.
export function createResolver({socket,norm,knownProfiles=()=>[]}){
 return async(kind,target)=>{const s=socket();if(!s)return null;let room;
 if(kind==='direct'){let number;if(pnOK(target))number=target.replace(/^\+/,'');else{const matches=knownProfiles().filter(p=>fold(p.name)===fold(target));if(matches.length!==1||!pnOK(matches[0].number))return null;number=matches[0].number.replace(/^\+/,'')}
 const pn=norm(number+'@s.whatsapp.net'),own=new Set([norm(s.user?.id),norm(s.user?.lid)].filter(Boolean));if(own.has(pn))return null;const exists=await s.onWhatsApp(number);if(!exists?.some(x=>x.exists&&norm(x.jid)===pn))return null;const lid=await s.signalRepository.lidMapping.getLIDForPN(pn);const jids=new Set([pn,...(lid?.endsWith('@lid')?[norm(lid)]:[])]);if([...jids].some(x=>own.has(x)))return null;room={kind,jids,label:'••••'+number.slice(-4),binding:h([...jids].sort().join('|'))};
 }else{let jid;if(groupOK(target))jid=target;else{const groups=await s.groupFetchAllParticipating();const matches=Object.entries(groups??{}).filter(([k,g])=>groupOK(g?.id??k)&&fold(g?.subject)===fold(target));if(matches.length!==1)return null;jid=matches[0][1]?.id??matches[0][0]}
 const g=await s.groupMetadata(jid);if(g?.id!==jid||!Array.isArray(g.participants)||(!groupOK(target)&&fold(g.subject)!==fold(target)))return null;const members=new Set(g.participants.flatMap(p=>[p.id,p.lid,p.phoneNumber].filter(x=>typeof x==='string'&&x.includes('@')).map(norm)));const own=[norm(s.user?.id),norm(s.user?.lid)].filter(Boolean);if(!own.some(x=>members.has(x)))return null;room={kind,jids:new Set([jid]),members,label:g.subject,binding:h(jid+'|'+[...members].sort().join('|'))};}return room;};
}
export function attachOnDemand(adapter,{norm,profiles,onDemandType}){
 const sock=()=>adapter.ready?adapter.socket:null;
 const core=new OwnerOnDemand({resolve:createResolver({socket:sock,norm,knownProfiles:profiles}),connected:()=>!!sock(),blocked:r=>[...r.jids].some(jid=>!!adapter.match(jid)||adapter.groupAuto.allowed(jid)||adapter.history.allowedRoomJid(jid)),fetch:(count,key,ts)=>sock().fetchMessageHistory(count,key,ts),send:(key,original,text,room)=>sendVerifiedQuote(sock(),key.remoteJid,key,original,text,{group:room.kind==='group'}),norm,onDemandType});
 return core;
}
