import makeWASocket,{useMultiFileAuthState,jidNormalizedUser} from '@whiskeysockets/baileys';
import pino from 'pino';
import {fileURLToPath} from 'node:url';
import {UniversalCore} from '../next/universal-core.quoted.staged.mjs';
import {freshOuterText,sendVerifiedQuote} from '../next/verified-quote.staged.mjs';
import {loadSelection,currentSelection,readPrivate,saveSelection,empty,phoneOK} from '../next/selection-v2.staged.mjs';
const f=x=>fileURLToPath(new URL(x,import.meta.url));
const file=f('../longterm/.selected-policy-main.json'),profiles=f('../longterm/.proposed-profiles-main.json');
const norm=x=>typeof x==='string'?jidNormalizedUser(x):'';
const selection=()=>{try{return currentSelection(loadSelection(file),readPrivate(profiles))}catch{return currentSelection(empty(),{contacts:[]})}};
export class SelectedContactAdapter extends UniversalCore {
 constructor(opts){
  let self;const control={load:selection};
  super({...opts,control,receiptDir:f('../next/dashboard-receipts/'),connected:()=>!!self?.ready,profileFor:alias=>selection().contacts.get(alias),send:async(key,text,originalText)=>{
   if(!self?.ready||!key||key.fromMe||key.participant)return false;
   const id=self.match(key.remoteJid),p=selection();if(!id||id!==key.authorizedAlias||p.chatRules[id]?.mode!=='auto'||p.mode!=='auto')return false;
   return sendVerifiedQuote(self.socket,key.remoteJid,key,originalText,text);
  }});
  self=this;this.ready=false;this.stopping=false;this.verified=new Map();this.syncing=false;
 }
 match(jid){
  const n=norm(jid),valid=selection(),found=[];
  for(const [id,v] of this.verified){const c=valid.contacts.get(id);if(c?.number===v.number&&v.ids.has(n))found.push(id)}
  return found.length===1?found[0]:null;
 }
 async sync(){
  if(!this.ready||this.syncing)return;this.syncing=true;
  try{
    const active=selection();
    for(const [id,v] of this.verified)if(active.contacts.get(id)?.number!==v.number)this.verified.delete(id);
    for(const [id,c] of active.contacts){
      if(this.verified.has(id)||!phoneOK(c.number))continue;
      try{
       const pn=c.number+'@s.whatsapp.net',sock=this.socket,own=norm(sock.user?.id);
       if(own===norm(pn))continue;
       const r=await sock.onWhatsApp(c.number);if(!r?.some(x=>x.exists&&norm(x.jid)===norm(pn)))continue;
       const lid=await sock.signalRepository.lidMapping.getLIDForPN(pn);if(lid&&own===norm(lid))continue;
       if(selection().contacts.get(id)?.number!==c.number||!this.ready)continue;
       this.verified.set(id,{number:c.number,ids:new Set([norm(pn),...(lid?.endsWith('@lid')?[norm(lid)]:[])])});
      }catch{}
    }
  }finally{this.syncing=false}
 }
 async start(){
  const {state,saveCreds}=await useMultiFileAuthState(f('./main-session/'));if(!state.creds.me?.id)throw Error('Main not linked');
  const sock=this.socket=makeWASocket({auth:state,logger:pino({level:'silent'}),syncFullHistory:false,shouldSyncHistoryMessage:()=>false,shouldIgnoreJid:jid=>!this.ready||!this.match(jid),markOnlineOnConnect:false,fireInitQueries:false,enableRecentMessageCache:false,getMessage:async()=>undefined});
  sock.ev.on('creds.update',saveCreds);
  sock.ev.on('connection.update',async u=>{
    if(this.stopping)return;
    if(u.qr||u.connection==='close'){this.ready=false;this.verified.clear();saveSelection(file,empty());if(u.qr)sock.end();console.log('Selected contacts disconnected; dashboard takeover OFF');return}
    if(u.connection==='open'){this.ready=true;await this.sync();console.log('Dashboard-controlled direct contact transport connected')}
  });
  this.timer=setInterval(()=>this.sync().catch(()=>{}),2500);this.timer.unref();
  sock.ev.on('messages.upsert',async({messages,type})=>{
    if(type!=='notify'||!this.ready)return;
    for(const m of messages){
      const k=m.key;if(!k||k.fromMe||k.participant||!k.id)continue;
      const alias=this.match(k.remoteJid);if(!alias)continue;
      const text=freshOuterText(m.message);if(text===null)continue;
      const receivedAt=Number(m.messageTimestamp)*1000;if(!Number.isFinite(receivedAt)||receivedAt<this.started)continue;
      await this.inbound({key:{...k,authorizedAlias:alias},stableKey:'main:'+norm(k.remoteJid)+':'+k.id,chatId:alias,senderId:alias,text,group:false,receivedAt});
    }
  })
 }
 stop(){this.stopping=true;this.ready=false;clearInterval(this.timer);try{this.socket?.end()}catch{}}
 async rpc(req){
  const r=await super.rpc(req);
  if(req.method==='tools/call'&&req.params?.name==='bridge_status'&&r.result){
   const data=JSON.parse(r.result.content[0].text);data.account='main';data.selected=selection().contacts.size;data.verified=[...this.verified.keys()].filter(id=>selection().contacts.has(id)).length;data.groupsEnabled=false;data.expiresAt=loadSelection(file).endsAt;data.activeProfileIds=[...selection().contacts.keys()];r.result.content[0].text=JSON.stringify(data);
  }
  return r;
 }
}
