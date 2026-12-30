// Offline-tested policy for a bounded, explicit-consent trial. No WA connectivity.
export const MODES = Object.freeze(['off','draft','auto']);
const safeId = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(value);
const keyword = text => /(?:^|[^\p{L}\p{N}_])(?:Assistant|sani)(?:$|[^\p{L}\p{N}_])/iu.test(text);
export function trialPolicy({mode='off',endsAt=0,chatRules={}}={}) {
 if(!MODES.includes(mode)||!Number.isFinite(endsAt)||!chatRules||typeof chatRules!=='object'||Array.isArray(chatRules)) throw Error('Invalid policy');
 const rules=Object.create(null);
 for(const [id,r] of Object.entries(chatRules)) {
  if(!safeId(id)||!r||!MODES.includes(r.mode)||!['direct','group'].includes(r.kind)||!Array.isArray(r.senders)||!r.senders.every(safeId)||r.consent!==true) throw Error('Invalid or unapproved rule');
  rules[id]=Object.freeze({...r,senders:Object.freeze([...new Set(r.senders)])});
 }
 return Object.freeze({mode,endsAt,chatRules:Object.freeze(rules)});
}
export function permission(policy,message,now=Date.now()) {
 if(!policy||policy.mode==='off'||policy.endsAt<=now||!message||message.fromMe||message.old||message.media||!safeId(message.chatId)||!safeId(message.senderId)||typeof message.text!=='string'||!message.text.trim()||message.text.length>4000||!Number.isFinite(message.receivedAt)||message.receivedAt>now+5000||now-message.receivedAt>120000) return 'off';
 const rule=policy.chatRules[message.chatId];
 if(!rule||rule.mode==='off'||rule.kind!==(message.group?'group':'direct')||!rule.senders.includes(message.senderId)) return 'off';
 if(message.group&&!keyword(message.text))return 'off';
 if(!message.group&&message.chatId!==message.senderId)return 'off';
 return policy.mode==='draft'||rule.mode==='draft'?'draft':'auto';
}
// Re-evaluate at send time, not only when a message arrived.
export function canSend(policy,message,now=Date.now(),approvedDraft=false) {const p=permission(policy,message,now);return p==='auto'||(p==='draft'&&approvedDraft===true)}
