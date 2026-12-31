import makeWASocket,{useMultiFileAuthState,jidNormalizedUser,proto} from '@whiskeysockets/baileys';
import pino from 'pino';import {randomUUID} from 'node:crypto';import {GroupRoomPicker,groupRef} from '../next/group-room-picker.staged.mjs';import {fileURLToPath} from 'node:url';
import {ManualSelectedAdapter} from './selected-contact-adapter.manual-v2.staged.mjs';
import {GroupAutoCore} from '../next/group-auto-core.staged.mjs';
import {freshOuterText,sendVerifiedQuote} from '../next/verified-quote.staged.mjs';
import {attachOnDemand} from '../next/owner-on-demand.staged.mjs';
import {createLiveDirectBindings} from '../next/owner-on-demand-passphrase-session-stage/live-direct-bindings.mjs';
import {GroupRoomChooser} from '../next/group-room-chooser.staged.mjs';
import {prepareTargetedHistory,verifyTargetRoom} from '../next/targeted-history-integration.staged.mjs';
import {readPrivate,saveSelection,empty,phoneOK} from '../next/selection-v2.staged.mjs';
const f=x=>fileURLToPath(new URL(x,import.meta.url)),file=f('../longterm/.selected-policy-main.json'),profiles=f('../longterm/.proposed-profiles-main.json');
const norm=x=>typeof x==='string'?jidNormalizedUser(x):'';
export class HistoryManualAdapter extends ManualSelectedAdapter {
 constructor(opts){super(opts);this.historyRoom=null;this.groupPicker=new GroupRoomPicker({socket:()=>this.ready?this.socket:null});this.groupChooser=new GroupRoomChooser({socket:()=>this.ready?this.socket:null,ownerIds:()=>new Set([norm(this.socket?.user?.id),norm(this.socket?.user?.lid)].filter(Boolean)),norm});this.history=prepareTargetedHistory({getSocket:()=>this.socket,connected:()=>this.ready,onDemandType:proto.HistorySync.HistorySyncType.ON_DEMAND,verify:id=>this.verifyHistory(id)});this.groupAuto=new GroupAutoCore({deliver:opts.deliver,validateCallback:opts.validateCallback,receiptDir:f('../next/group-auto-receipts/'),connected:()=>this.ready,ownerIds:()=>new Set([norm(this.socket?.user?.id),norm(this.socket?.user?.lid)].filter(Boolean)),verify:grant=>this.verifyAutoGroup(grant),send:async m=>{if(!this.ready||!this.groupAuto.allowed(m.jid))return false;return sendVerifiedQuote(this.socket,m.jid,m.key,m.originalText,m.text,{group:true})}});this.onDemand=attachOnDemand(this,{norm,profiles:()=>readPrivate(profiles).contacts,onDemandType:proto.HistorySync.HistorySyncType.ON_DEMAND});if(opts.ownerV2Enabled)this.v2Bindings=createLiveDirectBindings({getSocket:()=>this.ready?this.socket:null,profileSource:()=>readPrivate(profiles).contacts,norm,onDemandType:proto.HistorySync.HistorySyncType.ON_DEMAND,blocked:r=>[...r.jids].some(jid=>!!this.match(jid)||this.groupAuto.allowed(jid)||this.history.allowedRoomJid(jid)||this.onDemand.allowed(jid))});}
 async verifyHistory(id){const local=this.historyRoom;if(!this.ready||!local||local.id!==id)return null;let config;try{config=readPrivate(profiles)}catch{return null}const sock=this.socket,ownerIds=new Set([norm(sock.user?.id),norm(sock.user?.lid)].filter(Boolean));
  const resolveContact=async contactId=>{const c=config.contacts.find(x=>x.id===contactId);if(!c?.aware||!phoneOK(c.number))return null;const pn=c.number+'@s.whatsapp.net';if(ownerIds.has(norm(pn)))return null;const exists=await sock.onWhatsApp(c.number);if(!exists?.some(x=>x.exists&&norm(x.jid)===norm(pn)))return null;const lid=await sock.signalRepository.lidMapping.getLIDForPN(pn);if(lid&&ownerIds.has(norm(lid)))return null;return{verified:true,aware:true,historyConsent:local.approved===true,ids:new Set([norm(pn),...(lid?.endsWith('@lid')?[norm(lid)]:[])])};};
  if(local.kind==='direct')return verifyTargetRoom({room:{kind:'direct',contactId:id,historicalConsent:local.approved===true},resolveContact,ownerIds,norm});
  const g=config.groups.find(x=>x.id===id);if(!g?.aware||!local.groupGrant||g.name!==local.groupGrant.title||(g.jidHash&&g.jidHash!==groupRef(local.groupGrant.jid)))return null;return this.groupChooser.verify(local.groupGrant);
 }
 async verifyAutoGroup(grant){if(!this.ready||!grant)return null;try{const g=readPrivate(profiles).groups.find(x=>x.id===grant.roomId);if(!g?.aware||g.name!==grant.title||(g.jidHash&&g.jidHash!==groupRef(grant.jid)))return null;return this.groupChooser.verify(grant)}catch{return null}}
 async activateAutoGroup({roomId,lookupId,mode,endsAt,approved,participantConsent,keywords}){if(approved!==true||participantConsent!==true)throw Error('Explicit group mention consent required');const grant=await this.groupChooser.authorize({roomId,lookupId,approved,participantConsent});return this.groupAuto.activate({grant,mode,endsAt,approved,keywords});}
 stopAutoGroup(roomId){if(roomId){const match=[...this.groupAuto.grants].find(([jid,g])=>g.grant.roomId===roomId);if(match)this.groupAuto.stop(match[0])}else this.groupAuto.stop();}
 async detectGroupsForPicker({approved}){if(approved!==true||!this.ready)throw Error('Click Deteksi grup locally while WhatsApp is connected');return this.groupPicker.detect({approved});}
 async selectDetectedGroup({selectionId,approved}){const selected=this.groupPicker.choose({selectionId,approved});const config=readPrivate(profiles),existing=config.groups.find(g=>g.jidHash===selected.groupRef);const id=existing?.id||'group-'+randomUUID();if(existing&&existing.name!==selected.title)throw Error('Saved group title changed; review its profile before reauthorizing');const lookup=await this.groupChooser.lookup({roomId:id,title:selected.title,target:selected.jid,approved:true});return {...lookup,detectedPicker:true};}
 selectedGroupProfile({lookupId,roomId,approved,participantConsent}){if(approved!==true||participantConsent!==true)throw Error('Explicit consent for selected group required');return this.groupChooser.profileForLookup({lookupId,roomId});}
 async lookupHistoryGroup({roomId,target,approved}){if(!this.ready||approved!==true)throw Error('Explicit local metadata verification required');const g=readPrivate(profiles).groups.find(x=>x.id===roomId);if(!g?.aware)throw Error('Group profile and informed consent required');return this.groupChooser.lookup({roomId,title:g.name,target,approved});}
 async openHistory({roomId,kind,lookupId,approved,participantConsent,minutes,contextAfterMs,maxMessages}){if(approved!==true||!['direct','group'].includes(kind)||kind==='group'&&participantConsent!==true)throw Error('Explicit exact room and informed historical consent required');const groupGrant=kind==='group'?await this.groupChooser.authorize({roomId,lookupId,approved,participantConsent}):null;this.history.core.close();this.historyRoom={id:roomId,kind,groupGrant,approved,participantConsent};try{return await this.history.core.open({roomId,approved,participantConsent,historicalConsent:true,minutes,contextAfterMs,maxMessages})}catch(e){this.historyRoom=null;throw e}}

 historyStatus(){this.history.core.clean();const g=this.history.core.current;return g?{active:true,room_id:g.roomId,kind:g.kind,anchor_ready:!!g.anchor,expires:g.expires,remaining:g.remaining,pages_remaining:3-g.pages}:{active:false};}
 stopHistory(){this.history.core.close();this.historyRoom=null;this.groupChooser.stop();this.groupPicker.clear();}
 async start(){
  const {state,saveCreds}=await useMultiFileAuthState(f('./main-session/'));if(!state.creds.me?.id)throw Error('Main not linked');
  const sock=this.socket=makeWASocket({auth:state,logger:pino({level:'silent'}),syncFullHistory:false,shouldSyncHistoryMessage:n=>this.history.socketOptions.shouldSyncHistoryMessage(n)||this.onDemand.allowNotification(n)||this.v2Bindings?.allowNotification(n)===true,shouldIgnoreJid:jid=>!this.ready||(!this.match(jid)&&!this.history.allowedRoomJid(norm(jid))&&!this.groupAuto.allowed(norm(jid))&&!this.onDemand.allowed(norm(jid))&&!this.v2Bindings?.allowed(norm(jid))),markOnlineOnConnect:false,fireInitQueries:false,enableRecentMessageCache:false,getMessage:async()=>undefined});
  this.history.bind(sock);sock.ev.on('messaging-history.set',ev=>this.onDemand.receive(ev).catch(()=>{}));sock.ev.on('messaging-history.set',ev=>Promise.resolve(this.v2Bindings?.receive(ev)).catch(()=>{}));sock.ev.on('group-participants.update',e=>{if(this.onDemand.task?.room.jids.has(norm(e.id)))this.onDemand.close()});sock.ev.on('group-participants.update',e=>this.groupAuto.stop(norm(e.id)));sock.ev.on('connection.update',e=>{if(e.connection==='close'){this.onDemand.close();this.groupAuto.stop();this.groupPicker.clear();this.v2Bindings?.stop();this.ownerV2Stop?.()}});sock.ev.on('creds.update',saveCreds);
  sock.ev.on('connection.update',async u=>{
    if(this.stopping)return;
    if(u.qr||u.connection==='close'){this.ready=false;this.verified.clear();saveSelection(file,empty());if(u.qr)sock.end();console.log('Selected contacts disconnected; dashboard takeover OFF');return}
    if(u.connection==='open'){this.ready=true;await this.sync();console.log('Dashboard-controlled direct contact transport connected')}
  });
  this.timer=setInterval(()=>this.sync().catch(()=>{}),2500);this.timer.unref();
  sock.ev.on('messages.upsert',async({messages,type})=>{
    if(type!=='notify'||!this.ready)return;
    for(const m of messages){
      this.onDemand.observe(m,type);this.v2Bindings?.observe(m,type);
      const k=m.key;if(!k||k.fromMe||!k.id)continue;if(k.participant){const jid=norm(k.remoteJid);if(this.groupAuto.allowed(jid)){const text=freshOuterText(m.message);const ts=Number(m.messageTimestamp)*1000;if(text!==null)await this.groupAuto.inbound({jid,key:{...k,remoteJid:jid,participant:norm(k.participant)},text,mentionedJids:(m.message?.extendedTextMessage?.contextInfo?.mentionedJid??[]).map(norm),timestamp:ts,notify:true})}continue;}
      const alias=this.match(k.remoteJid);if(!alias)continue;
      const text=freshOuterText(m.message);if(text===null)continue;
      const receivedAt=Number(m.messageTimestamp)*1000;if(!Number.isFinite(receivedAt)||receivedAt<this.started)continue;
      await this.inbound({key:{...k,authorizedAlias:alias},stableKey:'main:'+norm(k.remoteJid)+':'+k.id,chatId:alias,senderId:alias,text,group:false,receivedAt});
    }
  })
 }
 stop(){this.v2Bindings?.stop();this.ownerV2Stop?.();this.onDemand.close();this.groupAuto.stop();this.stopHistory();super.stop()}
}
