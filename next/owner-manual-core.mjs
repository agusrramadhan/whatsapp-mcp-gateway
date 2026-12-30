import {signReply} from './assistant-brand.mjs';
// STAGED only. Never registered on the current public MCP server.
// Local owner grant is a separate trust boundary from autonomous takeover and OAuth demo.
import {createHash,randomUUID} from 'node:crypto';
const maxTTL=15*60*1000, maxRows=10, maxText=1000;
const idOK=x=>typeof x==='string'&&/^contact-[a-f0-9-]{36}$/.test(x);
const sha=x=>createHash('sha256').update(x).digest('hex');
const textOK=(x,n)=>typeof x==='string'&&!!x.trim()&&x.length<=n;
const out=(id,value)=>({jsonrpc:'2.0',id,result:{content:[{type:'text',text:JSON.stringify(value)}]}});
const deny=(id,message)=>({jsonrpc:'2.0',id,error:{code:-32602,message}});
const grantSchema={type:'object',properties:{grant_id:{type:'string',minLength:36,maxLength:36},contact_id:{type:'string'}},required:['grant_id','contact_id'],additionalProperties:false};
export const manualTools=[{name:'read_owner_authorized_chat',description:'Read at most 10 newly received text messages from exactly one locally verified, consented direct contact, only under a fresh owner-approved read grant. No history sync, groups, media or bulk access.',inputSchema:grantSchema,annotations:{readOnlyHint:true}},{name:'send_owner_authorized_reply',description:'Submit one exact owner-approved text reply to a verified direct contact and a recent authorized inbound message. Requires a fresh local grant bound to that text and contact. Never retries or changes takeover.',inputSchema:{...grantSchema,properties:{...grantSchema.properties,message_id:{type:'string'},text:{type:'string',minLength:1,maxLength:maxText}},required:[...grantSchema.required,'message_id','text']},annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false}}];
// profile(id) returns a verified LOCAL record with consent to this feature and stable number binding.
// This class does not itself connect WhatsApp, discover contacts or enable history sync.
export class OwnerManualCore {
 constructor({profile,connected,send,clock=Date.now}){this.profile=profile;this.connected=connected;this.send=send;this.clock=clock;this.grants=new Map();this.rows=new Map();}
 eligible(id){if(!idOK(id)||!this.connected())return null;const p=this.profile(id);if(!p||p.id!==id||p.manualConsent!==true||p.verified!==true||!textOK(p.binding,128))return null;return p;}
 clean(){const now=this.clock();for(const [id,g] of this.grants){const p=this.eligible(g.contactId);if(g.expires<=now||!p||p.binding!==g.binding)this.grants.delete(id)}for(const [id,items] of this.rows){const p=this.eligible(id);const kept=items.filter(x=>p&&x.binding===p.binding&&x.receivedAt>=now-maxTTL);if(kept.length)this.rows.set(id,kept);else this.rows.delete(id);}}
 // Only callable by the private local owner dashboard, never by an MCP tool.
 grant({contactId,kind,approved,expiresAt,messageId,text}){this.clean();const now=this.clock(),p=this.eligible(contactId);if(approved!==true||!p||!['read','reply'].includes(kind)||!Number.isFinite(expiresAt)||expiresAt<=now||expiresAt>now+maxTTL)throw Error('Fresh local owner approval required');
  if(kind==='reply'&&(!this.rows.get(contactId)?.some(x=>x.id===messageId)||!textOK(text,maxText)))throw Error('Exact recent message and approved text required');
  const id=randomUUID();this.grants.set(id,{contactId,binding:p.binding,kind,expires:expiresAt,started:now,...(kind==='reply'?{messageId,textHash:sha(text.trim())}:{})});return id;}
 revokeAll(){this.grants.clear();this.rows.clear();}
 // Only invoked for genuine new notify events and verified direct-chat identity; never fetched history.
 ingest({contactId,stableKey,key,text,receivedAt,fromMe=false,group=false,old=false,media=false}){this.clean();const p=this.eligible(contactId),now=this.clock();if(!p||fromMe||group||old||media||!key||!textOK(stableKey,512)||!textOK(text,4000)||!Number.isFinite(receivedAt)||receivedAt>now+5000)return false;
  // Do not retain content from merely consented profiles: a locally approved live read window is mandatory.
  if(![...this.grants.values()].some(g=>g.contactId===contactId&&g.kind==='read'&&g.started<=receivedAt))return false;
  const rows=this.rows.get(contactId)??[],id='manual-'+sha(stableKey).slice(0,40);if(rows.some(x=>x.id===id))return false;
  rows.push({id,key,text,receivedAt,binding:p.binding});this.rows.set(contactId,rows.slice(-maxRows));return true;}
 async rpc(req,{ownerScope=false}={}){this.clean();const id=req.id,p=req.params??{},a=p.arguments??{};if(!ownerScope)return deny(id,'Fresh owner-manual OAuth scope required');if(req.method==='tools/list')return {jsonrpc:'2.0',id,result:{tools:manualTools}};if(req.method!=='tools/call'||!manualTools.some(t=>t.name===p.name))return deny(id,'Unknown manual tool');
  const g=this.grants.get(a.grant_id),profile=this.eligible(a.contact_id);if(!g||!profile||g.contactId!==a.contact_id||g.binding!==profile.binding)return deny(id,'No fresh owner authorization for this contact');
  if(p.name==='read_owner_authorized_chat'){if(g.kind!=='read'||Object.keys(a).some(k=>!['grant_id','contact_id'].includes(k)))return deny(id,'Read grant required');const rows=(this.rows.get(g.contactId)??[]).filter(x=>x.receivedAt>=g.started).map(x=>({message_id:x.id,text:x.text,received_at:new Date(x.receivedAt).toISOString()}));return out(id,{contact_id:g.contactId,messages:rows,history_sync:false,expires_at:new Date(g.expires).toISOString()});}
  if(g.kind!=='reply'||Object.keys(a).some(k=>!['grant_id','contact_id','message_id','text'].includes(k))||a.message_id!==g.messageId||!textOK(a.text,maxText)||sha(a.text.trim())!==g.textHash)return deny(id,'Exact approved reply grant required');
  const row=this.rows.get(g.contactId)?.find(x=>x.id===g.messageId);if(!row)return deny(id,'Authorized message no longer available');this.grants.delete(a.grant_id); // consume before transport, including uncertain failures
  if(!this.eligible(g.contactId)||this.eligible(g.contactId).binding!==g.binding)return deny(id,'Authorization withdrawn');
  const text=signReply(a.text);
  try{if(!await this.send({contactId:g.contactId,binding:g.binding,key:row.key,text,originalText:row.text}))throw Error('uncertain');return out(id,{status:'submitted_to_whatsapp',message_id:row.id})}catch{return deny(id,'Submission uncertain; do not retry');}
 }
}
