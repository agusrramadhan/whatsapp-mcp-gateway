// Private-dashboard only: no MCP tool, broad group listing, joins, sends, or personal-contact enrollment.
import {createHash,randomUUID} from 'node:crypto';
import {groupRef} from './group-room-picker.staged.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex'),jidOK=x=>typeof x==='string'&&/^\d+(?:-\d+)?@g\.us$/.test(x),peerOK=x=>typeof x==='string'&&/^[A-Za-z0-9_-]+@(s\.whatsapp\.net|lid)$/.test(x);
const normalizeName=x=>typeof x==='string'?x.trim():'';
const inviteCode=v=>{try{const u=new URL(v);if(u.protocol!=='https:'||u.hostname!=='chat.whatsapp.com'||u.username||u.password||u.search||u.hash)return null;return /^\/[A-Za-z0-9_-]{15,40}$/.test(u.pathname)?u.pathname.slice(1):null}catch{return null}};
const mask=x=>x.split('@')[0].slice(-4).padStart(8,'•')+'@'+x.split('@')[1];
export function inspectGroupSnapshot(metadata,{jid,title,ownerIds,norm=x=>x}){
 if(!metadata||metadata.id!==jid||metadata.subject!==title||!Array.isArray(metadata.participants)||metadata.participants.length<2||metadata.size!==undefined&&metadata.size!==metadata.participants.length||!ownerIds?.size)return null;
 const seen=new Set(),people=[];let ownerCount=0;
 for(const m of metadata.participants){const aliases=[m.id,m.lid,m.phoneNumber].filter(Boolean).map(norm).filter(peerOK);const ids=[...new Set(aliases)].sort();if(!ids.length||ids.some(x=>seen.has(x)))return null;ids.forEach(x=>seen.add(x));const isOwner=ids.some(x=>ownerIds.has(x));if(isOwner)ownerCount++;people.push({ids,owner:isOwner});}
 if(ownerCount!==1)return null;const fingerprint=hash(jid+'|'+people.map(p=>p.ids.join(',')).sort().join(';'));return {binding:fingerprint,participants:new Set([...seen]),people};
}
export class GroupRoomChooser {
 constructor({socket,ownerIds,norm,clock=Date.now}){Object.assign(this,{socket,ownerIds,norm,clock});this.lookups=new Map()}
 clean(){for(const [id,r] of this.lookups)if(r.expires<=this.clock())this.lookups.delete(id)}
 async lookup({roomId,title,target,approved}){this.clean();title=normalizeName(title);if(approved!==true||typeof roomId!=='string'||!/^group-[a-f0-9-]{36}$/.test(roomId)||!title||!this.socket())throw Error('Exact local group metadata lookup requires owner approval');const sock=this.socket();let jid=target;if(!jidOK(jid)){const code=inviteCode(target);if(!code)throw Error('Known group JID or invitation URL required; title-only lookup would enumerate other groups');const info=await sock.groupGetInviteInfo(code);if(info?.subject!==title||!jidOK(info.id))throw Error('Invite title does not match configured exact group');jid=info.id;}
  const metadata=await sock.groupMetadata(jid),snapshot=inspectGroupSnapshot(metadata,{jid,title,ownerIds:this.ownerIds(),norm:this.norm});if(!snapshot)throw Error('Exact membership cannot be fully verified');const lookupId=randomUUID();this.lookups.clear();this.lookups.set(lookupId,{roomId,title,jid,binding:snapshot.binding,expires:this.clock()+5*60000});return {lookupId,roomId,title,count:snapshot.people.length,members:snapshot.people.map(p=>({owner:p.owner,aliases:p.ids.map(mask)})),expires:this.clock()+5*60000};}
 profileForLookup({lookupId,roomId}){this.clean();const r=this.lookups.get(lookupId);if(!r||r.roomId!==roomId)throw Error('Exact verified selected group required');return {roomId:r.roomId,title:r.title,groupRef:groupRef(r.jid)};}
 async authorize({lookupId,roomId,approved,participantConsent}){this.clean();const r=this.lookups.get(lookupId);if(approved!==true||participantConsent!==true||!r||r.roomId!==roomId)throw Error('Verify group locally and attest consent of the verified roster');const snap=await this.verify(r);if(!snap)throw Error('Group membership changed; verify again');this.lookups.delete(lookupId);return {...r,authorized:true};}
 async verify(r){const sock=this.socket();if(!sock||!r)return null;const metadata=await sock.groupMetadata(r.jid),snap=inspectGroupSnapshot(metadata,{jid:r.jid,title:r.title,ownerIds:this.ownerIds(),norm:this.norm});if(!snap||snap.binding!==r.binding)return null;return {verified:true,consent:true,kind:'group',groupJid:r.jid,jids:new Set([r.jid]),participants:snap.participants,ownerIds:new Set(snap.people.find(p=>p.owner).ids),allParticipantsConsented:true,binding:snap.binding};}
 stop(){this.lookups.clear()}
}
