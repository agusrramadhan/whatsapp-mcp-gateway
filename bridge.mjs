import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

const EVENT = 'whatsapp.message.received';
const VERSION = '2026-07-28';
const choices = Object.freeze({ contacts: ['demo-alice'], groups: { 'demo-group': ['demo-alice'] }, keywords: ['Assistant','sani'] });
const schema = {type:'object',properties:{chat_id:{type:'string'},message_id:{type:'string'},sender_id:{type:'string'},text:{type:'string'},group:{type:'boolean'}},required:['chat_id','message_id','sender_id','text','group'],additionalProperties:false};
const tools = [
 {name:'bridge_status',description:'Report demo gateway status, without exposing authentication secrets.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'whatsapp_reply',description:'Record a simulated reply to a verified incoming message ID. This prototype never sends real WhatsApp messages.',inputSchema:{type:'object',properties:{message_id:{type:'string'},operation_id:{type:'string'},text:{type:'string',minLength:1,maxLength:1500}},required:['message_id','operation_id','text'],additionalProperties:false}}
];
export function eligible(msg, rules=choices) {
 if (!msg || msg.fromMe || !msg.id || !msg.chatId || !msg.senderId || typeof msg.text !== 'string' || !msg.text.trim() || msg.text.length>4000 || msg.isOld) return false;
 if (!msg.group) return msg.chatId===msg.senderId && rules.contacts.includes(msg.senderId);
 const allowed = Object.hasOwn(rules.groups,msg.chatId) && rules.groups[msg.chatId].includes(msg.senderId);
 if (!allowed) return false;
 return rules.keywords.some(word => new RegExp('(?:^|[^\\p{L}\\p{N}_])'+word.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'(?:$|[^\\p{L}\\p{N}_])','iu').test(msg.text));
}
export function signedHeaders(secret, id, body, ts=String(Math.floor(Date.now()/1000))) {
 if (!secret.startsWith('whsec_')) throw new Error('invalid signing secret');
 const keyString=secret.slice(6);
 if (!/^[A-Za-z0-9+/]+={0,2}$/.test(keyString)) throw new Error('invalid signing secret encoding');
 const key=Buffer.from(keyString,'base64'); if(key.length<24||key.length>64)throw new Error('invalid signing secret length');
 const sig=createHmac('sha256',key).update(id+'.'+ts+'.'+body).digest('base64');
 return {'Content-Type':'application/json','webhook-id':id,'webhook-timestamp':ts,'webhook-signature':'v1,'+sig};
}
function fail(code,message){const e=new Error(message);e.rpcCode=code;throw e}
function rpcResult(text){return {content:[{type:'text',text:JSON.stringify(text)}]}}
export class DemoBridge {
 constructor({deliver,rules=choices,clock=()=>Date.now(),validateCallback=(u)=>new URL(u).hostname==='callback.example.test'}={}) {
   if(typeof deliver!=='function') throw new Error('Mock delivery adapter required');
   this.deliver=deliver; this.validateCallback=validateCallback; this.rules=rules; this.clock=clock; this.subs=new Map();this.inbox=new Map();this.replies=new Map();this.events=new Map();this.paused=false;
 }
 async rpc(request) {
   const id=request?.id??null; try{
    if(request?.jsonrpc!=='2.0'||typeof request.method!=='string')fail(-32600,'Invalid request');
    const p=request.params??{};let result;
    switch(request.method) {
     case 'server/discover':result={resultType:'complete',supportedVersions:[VERSION],capabilities:{tools:{},events:{}},serverInfo:{name:'whatsapp-mcp-demo',version:'0.1.0'}};break;
     case 'initialize':result={protocolVersion:'2025-03-26',capabilities:{tools:{},events:{}},serverInfo:{name:'whatsapp-mcp-demo',version:'0.1.0'}};break;
     case 'tools/list':result={tools};break;
     case 'events/list':result={events:[{name:EVENT,description:'A new allowed message in a configured WhatsApp demo chat.',delivery:['webhook'],inputSchema:{type:'object',properties:{chat_id:{type:'string'}},required:['chat_id'],additionalProperties:false},payloadSchema:schema}]};break;
     case 'events/subscribe':{
      const chat=p.arguments?.chat_id;
      if(p.name!==EVENT || !chat || !(this.rules.contacts.includes(chat)||Object.hasOwn(this.rules.groups,chat)))fail(-32602,'Chat not allowed');
      if(p.delivery?.mode!=='webhook'||typeof p.delivery.url!=='string'||typeof p.delivery.secret!=='string')fail(-32602,'Invalid delivery');
      const url=new URL(p.delivery.url);if(url.protocol!=='https:'||url.username||url.password||url.hash||!this.validateCallback(url.href))fail(-32602,'Demo only: callback.example.test required');
      const sid='sub_'+createHash('sha256').update(JSON.stringify([chat,url.href,EVENT])).digest('hex').slice(0,32);
      const challenge=randomUUID(), body=JSON.stringify({type:'verification',challenge}), id='verify_'+randomUUID();
      const headers={...signedHeaders(p.delivery.secret,id,body),'X-MCP-Subscription-Id':sid};
      const response=await this.deliver({url:url.href,headers,body});
      if(!response?.ok||response.challenge!==challenge)fail(-32015,'Callback verification failed');
      const refreshBefore=new Date(this.clock()+24*3600000).toISOString();
      this.subs.set(sid,{id:sid,chat,url:url.href,secret:p.delivery.secret,expires:Date.parse(refreshBefore)});
      result={id:sid,refreshBefore,cursor:null,truncated:false};break;
     }
     case 'events/unsubscribe':{if(p.id)this.subs.delete(p.id);else for(const s of this.subs.values())if(p.name===EVENT&&p.arguments?.chat_id===s.chat&&p.delivery?.url===s.url)this.subs.delete(s.id);result={};break;}
     case 'tools/call':{
      const a=p.arguments??{};
      if(p.name==='bridge_status'){result=rpcResult({mode:'simulation',paused:this.paused,events:this.events.size,subscriptions:this.subs.size,pending:[...this.inbox.values()].filter(m=>!m.replied).map(m=>m.id),replies:this.replies.size,realWhatsAppConnected:false});break;}
      if(p.name!=='whatsapp_reply')fail(-32602,'Unknown tool');
      if(this.paused)fail(-32602,'Paused');
      const m=this.inbox.get(a.message_id);
      if(!m||!eligible(m,this.rules))fail(-32602,'No authorized incoming message');
      if(typeof a.operation_id!=='string'||!a.operation_id.trim()||typeof a.text!=='string'||!a.text.trim()||a.text.length>1500)fail(-32602,'Invalid reply');
      const key=JSON.stringify([m.id,a.operation_id]);const old=this.replies.get(key);
      if(old){if(old.text!==a.text)fail(-32602,'Operation ID already used with different text');result=rpcResult({...old,deduplicated:true});break;}
      if(m.replied)fail(-32602,'Message already replied to');
      const reply={mode:'simulation',chat_id:m.chatId,message_id:m.id,text:a.text,status:'recorded_not_sent'};this.replies.set(key,reply);m.replied=true;result=rpcResult(reply);break;
     }
     default:fail(-32601,'Method not found');
    }
    return {jsonrpc:'2.0',id,result};
   }catch(e){return {jsonrpc:'2.0',id,error:{code:e.rpcCode??-32603,message:e.rpcCode?e.message:'Request failed'}}}
 }
 async receive(msg) {
  if(this.paused||!eligible(msg,this.rules)||this.inbox.has(msg.id))return {ignored:true};
  this.inbox.set(msg.id,{...msg,replied:false});
  const eventId='evt_'+createHash('sha256').update(msg.id).digest('hex').slice(0,32);
  const event={eventId,name:EVENT,timestamp:new Date(this.clock()).toISOString(),data:{chat_id:msg.chatId,message_id:msg.id,sender_id:msg.senderId,text:msg.text,group:!!msg.group},cursor:null};
  for(const s of this.subs.values())if(s.chat===msg.chatId&&s.expires>this.clock()){
    const body=JSON.stringify(event),headers={...signedHeaders(s.secret,eventId,body),'X-MCP-Subscription-Id':s.id};
    const res=await this.deliver({url:s.url,body,headers});
    this.events.set(eventId+':'+s.id,{accepted:!!res?.ok});
  }
  return {ignored:false,eventId};
 }
}
