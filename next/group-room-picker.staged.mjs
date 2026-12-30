// Private dashboard-only, owner-click group-title picker. No history, no MCP tool, no persistent unselected groups.
import {createHash,randomUUID} from 'node:crypto';
export const groupRef=jid=>createHash('sha256').update(jid).digest('hex');
const jidOK=x=>typeof x==='string'&&/^\d+(?:-\d+)?@g\.us$/.test(x),mask=jid=>'••••'+jid.split('@')[0].slice(-4);
export class GroupRoomPicker {
 constructor({socket,clock=Date.now}){this.socket=socket;this.clock=clock;this.choices=new Map()}
 clear(){this.choices.clear()}
 clean(){const now=this.clock();for(const [id,v] of this.choices)if(v.expires<=now)this.choices.delete(id)}
 async detect({approved}){this.clear();if(approved!==true||!this.socket())throw Error('Owner must click Deteksi grup explicitly');const socket=this.socket(),metadata=await socket.groupFetchAllParticipating();if(!metadata||typeof metadata!=='object'||Array.isArray(metadata))throw Error('Group directory unavailable');if(Object.keys(metadata).length>1000)throw Error('Directory too large for safe single lookup; use exact invite/JID');const expires=this.clock()+5*60000,items=[];
  // Use only JID + title. Never keep, return, log, persist or forward unselected roster, description, messages or participant details.
  for(const [key,group] of Object.entries(metadata)){const jid=group?.id??key,title=group?.subject;if(!jidOK(jid)||typeof title!=='string'||!title.trim()||title.length>512)continue;const selectionId=randomUUID();this.choices.set(selectionId,{jid,title:title.trim(),expires});items.push({selectionId,title:title.trim(),maskedId:mask(jid)});}
  items.sort((a,b)=>a.title.localeCompare(b.title,'id')||a.maskedId.localeCompare(b.maskedId));return {items,expires};}
 choose({selectionId,approved}){this.clean();const selected=this.choices.get(selectionId);if(approved!==true||!selected||!this.socket())throw Error('Select one currently detected group');this.clear();return {jid:selected.jid,title:selected.title,groupRef:groupRef(selected.jid)};}
}
