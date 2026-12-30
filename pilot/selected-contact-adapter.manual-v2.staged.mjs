import {SelectedContactAdapter} from './selected-contact-adapter.selection-v2.staged.mjs';
import {jidNormalizedUser} from '@whiskeysockets/baileys';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {readPrivate,loadSelection,currentSelection,phoneOK} from '../next/selection-v2.staged.mjs';
import {OwnerManualController} from '../next/owner-manual-controller.mjs';
import {sendVerifiedQuote} from '../next/verified-quote.staged.mjs';
const f=x=>fileURLToPath(new URL(x,import.meta.url)),norm=x=>typeof x==='string'?jidNormalizedUser(x):'';
const profiles=f('../longterm/.proposed-profiles-main.json'),selectionFile=f('../longterm/.selected-policy-main.json');
const binding=n=>createHash('sha256').update(n).digest('hex');
const getProfile=id=>{try{const c=readPrivate(profiles).contacts.find(x=>x.id===id);return c?.aware&&phoneOK(c.number)?{...c,binding:binding(c.number)}:null}catch{return null}};
const autoActive=id=>{try{return currentSelection(loadSelection(selectionFile),readPrivate(profiles)).contacts.has(id)}catch{return true}};
export class ManualSelectedAdapter extends SelectedContactAdapter {
 constructor(opts){super(opts);this.manual=new OwnerManualController({profile:getProfile,autoActive,connected:()=>this.ready,verify:async p=>{if(!this.ready||!phoneOK(p.number))return null;const pn=p.number+'@s.whatsapp.net',sock=this.socket,own=norm(sock.user?.id);if(own===norm(pn))return null;const v=await sock.onWhatsApp(p.number);if(!v?.some(x=>x.exists&&norm(x.jid)===norm(pn)))return null;const lid=await sock.signalRepository.lidMapping.getLIDForPN(pn);if(lid&&own===norm(lid))return null;if(!this.ready||getProfile(p.id)?.binding!==p.binding)return null;return{binding:p.binding,ids:new Set([norm(pn),...(lid?.endsWith('@lid')?[norm(lid)]:[])])}},send:async m=>{if(!this.ready||autoActive(m.contactId)||m.key.fromMe||m.key.participant||this.manual.match(norm(m.key.remoteJid))!==m.contactId||getProfile(m.contactId)?.binding!==m.binding)return false;return sendVerifiedQuote(this.socket,m.key.remoteJid,m.key,m.originalText,m.text)}});}
 match(jid){const a=super.match(jid),m=this.manual?.match(norm(jid));if(a&&m&&a!==m)return null;return a||m||null;}
 async inbound(m){if(this.manual?.match(norm(m.key?.remoteJid))===m.chatId&&!autoActive(m.chatId))this.manual.ingest({contactId:m.chatId,stableKey:m.stableKey,key:m.key,text:m.text,receivedAt:m.receivedAt,group:m.group,fromMe:m.key.fromMe});return super.inbound(m);}
 stop(){this.manual?.stop();super.stop()}
}
