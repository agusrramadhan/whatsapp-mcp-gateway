import test from 'node:test';
import assert from 'node:assert/strict';
import {freshOuterText,verifiedQuote,sendVerifiedQuote} from './verified-quote.staged.mjs';
const dm='12345@s.whatsapp.net', group='1234-567@g.us', member='123456@lid';
test('fresh outer text only, no nested quote, media or content beyond limit',()=>{
 const raw={extendedTextMessage:{text:'Fresh reply',contextInfo:{quotedMessage:{conversation:'Must not be copied'},stanzaId:'old',mentionedJid:[member]}}};
 assert.equal(freshOuterText(raw),'Fresh reply');assert.equal(freshOuterText({imageMessage:{caption:'media'}}),null);
 assert.equal(freshOuterText({conversation:'x'.repeat(4001)}),null);
 const q=verifiedQuote({id:'new-id',remoteJid:group,participant:member,fromMe:false,extra:'private'},freshOuterText(raw),group,{group:true});
 assert.deepEqual(q,{key:{id:'new-id',remoteJid:group,fromMe:false,participant:member},message:{conversation:'Fresh reply'}});
});
test('exact room and group sender; reject invalid key, own message or cross-room',()=>{
 const key={id:'new-id',remoteJid:dm,fromMe:false};
 assert.ok(verifiedQuote(key,'original',dm));assert.equal(verifiedQuote(key,'original','54321@s.whatsapp.net'),null);
 assert.equal(verifiedQuote({...key,fromMe:true},'original',dm),null);assert.equal(verifiedQuote({...key,id:''},'original',dm),null);
 assert.equal(verifiedQuote({...key,participant:member},'original',dm),null);
 assert.equal(verifiedQuote({id:'new-id',remoteJid:group,fromMe:false},'original',group,{group:true}),null);
});
test('Baileys sendMessage gets original verified key and minimal text as third quoted option; fail closed',async()=>{
 const calls=[],socket={sendMessage:async(...a)=>{calls.push(a);return{key:{id:'submitted'}}}};
 assert.equal(await sendVerifiedQuote(socket,dm,{id:'dm-id',remoteJid:dm},'old DM','new reply'),true);
 assert.deepEqual(calls[0],[dm,{text:'new reply'},{quoted:{key:{id:'dm-id',remoteJid:dm,fromMe:false},message:{conversation:'old DM'}}}]);
 assert.equal(await sendVerifiedQuote(socket,group,{id:'group-id',remoteJid:group,participant:member},'old group','new reply',{group:true}),true);
 assert.deepEqual(calls[1][2].quoted.key,{id:'group-id',remoteJid:group,fromMe:false,participant:member});
 assert.equal(await sendVerifiedQuote(socket,group,{id:'dm-id',remoteJid:dm},'old DM','new reply',{group:true}),false);
 assert.equal(calls.length,2);
});
