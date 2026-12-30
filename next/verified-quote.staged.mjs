// Only construct quote context from a freshly authorized inbound text and its exact key.
// No message cache, history lookup, raw message object, or nested quoted payload is used.
const directJid=x=>typeof x==='string'&&/^[0-9]+(?::[0-9]+)?@(?:s\.whatsapp\.net|lid)$/.test(x);
const groupJid=x=>typeof x==='string'&&/^[0-9-]+@g\.us$/.test(x);
export function freshOuterText(message){
 const text=message?.conversation??message?.extendedTextMessage?.text;
 return typeof text==='string'&&text.trim()&&text.length<=4000?text:null;
}
export function verifiedQuote(key,originalText,room,{group=false}={}){
 if(!key||key.fromMe===true||typeof key.id!=='string'||!key.id||key.id.length>128||key.remoteJid!==room||typeof originalText!=='string'||!originalText.trim()||originalText.length>4000)return null;
 if(group?(!groupJid(room)||!directJid(key.participant)):(!directJid(room)||!!key.participant))return null;
 return {key:{id:key.id,remoteJid:room,fromMe:false,...(group?{participant:key.participant}:{})},message:{conversation:originalText}};
}
export async function sendVerifiedQuote(socket,room,key,originalText,text,options){
 const quoted=verifiedQuote(key,originalText,room,options);
 if(!quoted)return false;
 const r=await socket.sendMessage(room,{text},{quoted});
 return !!r?.key?.id;
}
