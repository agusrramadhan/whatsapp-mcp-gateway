import {signReply} from './assistant-brand.mjs';
import {createHash, randomUUID} from 'node:crypto';
import {mkdirSync,writeFileSync,existsSync,readFileSync,statSync,renameSync} from 'node:fs';
import {join} from 'node:path';
import {DemoBridge,signedHeaders} from '../bridge.mjs';
import {permission,canSend} from '../longterm/policy.mjs';
export const STREAM='selected-chats';
export const EVENT='whatsapp.message.received';
const digest=s=>createHash('sha256').update(s).digest('hex');
const result=(id,data)=>({jsonrpc:'2.0',id,result:{content:[{type:'text',text:JSON.stringify(data)}]}});
const reject=(id,message)=>({jsonrpc:'2.0',id,error:{code:-32602,message}});
const schema={type:'object',properties:{chat_id:{type:'string'},sender_id:{type:'string'},message_id:{type:'string'},text:{type:'string'},group:{type:'boolean'},mode:{enum:['auto','draft']},profile:{type:'object',properties:{name:{type:'string'},nickname:{type:'string'},tone:{type:'string'},relationship:{type:'string'},context:{type:'string'},boundaries:{type:'string'}},additionalProperties:false}},required:['chat_id','sender_id','message_id','text','group','mode'],additionalProperties:false};
const tools=[{name:'bridge_status',description:'Read gateway and selected-chat activation status; no private identifiers.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},{name:'reply_to_selected_message',description:'Reply as Assistant once to a verified fresh pending message in a locally authorized AUTO chat. No arbitrary recipients, outreach, history, or draft sends.',inputSchema:{type:'object',properties:{message_id:{type:'string'},operation_id:{type:'string'},text:{type:'string',minLength:1,maxLength:1000}},required:['message_id','operation_id','text'],additionalProperties:false}}];
// Only receives normalized messages from a separately verified LOCAL transport.
// An immutable stream identity does not confer permission; all chat rules are reevaluated locally.
export class UniversalCore extends DemoBridge {
 constructor({control,receiptDir,send,connected=()=>false,clock=Date.now,deliver,validateCallback,profileFor=()=>null}={}){
  super({deliver,validateCallback,clock,rules:{contacts:[STREAM],groups:{},keywords:[]}});
  this.control=control;this.receiptDir=receiptDir;this.send=send;this.connected=connected;this.pending=new Map();this.profileFor=profileFor;
  this.started=clock();this.count=0;this.sent=0;mkdirSync(receiptDir,{recursive:true,mode:0o700});this.subFile=join(receiptDir,'subscription.json');
  try{if((statSync(this.subFile).mode&0o077)===0){const v=JSON.parse(readFileSync(this.subFile,'utf8'));if(v.chat===STREAM&&v.expires>this.clock()&&/^sub_[a-f0-9]{32}$/.test(v.id)&&this.validateCallback(v.url)&&typeof v.secret==='string'&&v.secret.startsWith('whsec_'))this.subs.set(v.id,v)}}catch{}
 }
 clean(){const now=this.clock();for(const [id,p] of this.pending)if(now-p.receivedAt>120000)this.pending.delete(id);for(const [id,s] of this.subs)if(s.expires<=now)this.subs.delete(id);}
 async inbound({key,stableKey,...message}){
  this.clean();const now=this.clock(),policy=this.control.load(),mode=permission(policy,message,now);
  if(!this.connected()||this.subs.size!==1||typeof stableKey!=='string'||!stableKey||!key||mode==='off'||message.receivedAt<this.started||this.pending.size>=10)return false;
  const msgId='selected-'+digest(stableKey).slice(0,40),mark=join(this.receiptDir,msgId+'.seen');
  if(existsSync(mark))return false;
  try{writeFileSync(mark,'seen\n',{mode:0o600,flag:'wx'})}catch{return false}
  const eventId='evt_'+digest(msgId).slice(0,32),item={...message,key,mode,accepted:false,receivedAt:message.receivedAt,eventId};
  this.pending.set(msgId,item);this.count++;
  const ev={eventId,name:EVENT,timestamp:new Date(now).toISOString(),data:{chat_id:message.chatId,sender_id:message.senderId,message_id:msgId,text:message.text,group:!!message.group,mode},cursor:null};const profile=this.profileFor(message.senderId);if(profile){ev.data.profile=Object.fromEntries(['name','nickname','tone','relationship','context','boundaries'].map(k=>[k,String(profile[k]??'').slice(0,600)]))};
  const s=[...this.subs.values()][0],body=JSON.stringify(ev);
  try{const response=await this.deliver({url:s.url,body,headers:{...signedHeaders(s.secret,eventId,body),'X-MCP-Subscription-Id':s.id}});item.accepted=!!response?.ok;}catch{}
  if(!item.accepted)this.pending.delete(msgId);
  return item.accepted;
 }
 async rpc(req){
  this.clean();const p=req.params??{},a=p.arguments??{},id=req.id;
  if(req.method==='tools/list')return {jsonrpc:'2.0',id,result:{tools}};
  if(req.method==='events/list')return {jsonrpc:'2.0',id,result:{events:[{name:EVENT,description:'One new text message in an explicitly locally authorized selected chat. This fixed stream does not include unknown chats, history, or media.',delivery:['webhook'],inputSchema:{type:'object',properties:{chat_id:{type:'string',enum:[STREAM]}},required:['chat_id'],additionalProperties:false},payloadSchema:schema}]}};
  if(req.method==='events/subscribe'){
    if(p.name!==EVENT||p.arguments?.chat_id!==STREAM)return reject(id,'Only selected-chats stream permitted');
    const existing=[...this.subs.values()][0];
    if(existing&&existing.url!==p.delivery?.url)return reject(id,'Revoke the existing subscription first');
  }
  if(req.method==='tools/call'&&p.name==='bridge_status')return result(id,{mode:'selected-chats',realWhatsAppConnected:this.connected(),takeover:this.control.load().mode,subscriptions:this.subs.size,events:this.count,replies:this.sent,historySync:false});
  if(req.method==='tools/call'&&p.name==='reply_to_selected_message'){
    const item=this.pending.get(a.message_id),policy=this.control.load();
    if(!item?.accepted||!this.connected()||item.mode!=='auto'||!canSend(policy,item,this.clock())||a.operation_id!=='reply-'+item.eventId||typeof a.text!=='string'||!a.text.trim()||a.text.length>1000)return reject(id,'No matching authorized fresh AUTO message');
    const attempt=join(this.receiptDir,a.message_id+'.attempt');
    try{writeFileSync(attempt,'attempted\n',{flag:'wx',mode:0o600})}catch{return reject(id,'Already attempted')}
    this.pending.delete(a.message_id);
    if(!canSend(this.control.load(),item,this.clock())||!this.connected())return reject(id,'Authorization withdrawn');
    const text=signReply(a.text);
    try{if(!await this.send(item.key,text,item.text))throw Error('uncertain');writeFileSync(attempt,'submitted\n',{mode:0o600});this.sent++;return result(id,{status:'submitted_to_whatsapp',message_id:a.message_id})}catch{return reject(id,'Submission uncertain; no retry')}
  }
  if(req.method==='tools/call')return reject(id,'Unrecognized tool');
  const r=await super.rpc(req);
  if(['events/subscribe','events/unsubscribe'].includes(req.method)&&r.result){const tmp=this.subFile+'.'+randomUUID()+'.tmp';writeFileSync(tmp,JSON.stringify([...this.subs.values()][0]??null),{mode:0o600,flag:'wx'});renameSync(tmp,this.subFile)}
  return r;
 }
}
