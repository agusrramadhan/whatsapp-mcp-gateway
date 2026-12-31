// Staged browser-session candidate, not production authorization. No WA client.
// User-set local passphrase once authenticates a short local session; human browser review
// per exact requested operation remains mandatory. Not a physical-human proof.
import {createHash,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
import {createServer} from 'node:http';
import {ScopeBoundary,DurableAttemptLedger} from './integration.mjs';
import {StagedOnDemand,PROPOSED_SCOPE,proposedTools} from './core.mjs';
const random=()=>randomBytes(32).toString('base64url');
const hash=x=>createHash('sha256').update(x).digest('hex');
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const UUID=/^[a-f0-9-]{36}$/i,HEX=/^[a-f0-9]{64}$/,TOKEN=/^[A-Za-z0-9_-]{43}$/;
const SESSION='__Host-shani-passphrase-review-v1',BOOT='__Host-shani-passphrase-boot-v1';
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const denial=id=>({jsonrpc:'2.0',id,error:{code:-32602,message:'No authorized exact on-demand operation'}});
const html=(body,status=200,cookies=[])=>new Response('<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Local assistant review</title><style>body{font:16px system-ui;max-width:620px;margin:36px auto;padding:20px;line-height:1.6}main{border:1px solid #8885;border-radius:14px;padding:20px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;background:#8881;padding:12px;border-radius:8px}button{font:600 16px system-ui;padding:12px 16px;border-radius:8px;border:1px solid #999;background:#eee;margin:12px 10px 0 0}.yes{color:white;background:#08754d;border-color:#08754d}label{display:block}</style><main><h1>Local assistant review</h1>'+body+'</main>',{status,headers:[['content-type','text/html;charset=utf-8'],['cache-control','no-store'],['referrer-policy','strict-origin'],['x-content-type-options','nosniff'],['x-frame-options','DENY'],['content-security-policy',"default-src 'none';style-src 'unsafe-inline';form-action 'self';frame-ancestors 'none';base-uri 'none'"],...cookies.map(x=>['set-cookie',x])]});
const cookie=(name,value,seconds)=>name+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+seconds;
function extractCookie(req,name){const fields=(req.headers.get('cookie')??'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));const v=fields.length===1?fields[0].slice(name.length+1):'';return TOKEN.test(v)?v:null;}
function formValue(form,key){return form.getAll(key).length===1?form.get(key):null;}
export function createBrowserSessionIntegration({enabled=false,resource,ownerSubject,verifyAccessToken,verifyPassphrase,localOrigin,ledgerDirectory,clock=Date.now,sessionMaxMs=15*60_000,idleMaxMs=5*60_000,lockGuard,resolveExact,connected,blocked,readScoped,sendExact}){
 const origin=new URL(localOrigin);
 if(origin.origin!==localOrigin||origin.protocol!=='http:'||origin.hostname!=='127.0.0.1'||!origin.port||typeof verifyPassphrase!=='function'||typeof lockGuard!=='function'||!Number.isInteger(sessionMaxMs)||sessionMaxMs<1000||sessionMaxMs>900000||!Number.isInteger(idleMaxMs)||idleMaxMs<1000||idleMaxMs>300000)throw Error('Exact private loopback, owner-set password verifier and bounded session required');
 const scope=new ScopeBoundary({enabled,resource,ownerSubject,verifyAccessToken,clock}),ledger=new DurableAttemptLedger(ledgerDirectory);
 const drafts=new Map(),sessions=new Map(),bootstraps=new Map(),receipts=new Map();let generation=0,loginBusy=false,secret=randomBytes(32);
 const live=()=>enabled===true&&connected()&&lockGuard()===true;
 function stop(){generation++;drafts.clear();sessions.clear();bootstraps.clear();receipts.clear();secret=randomBytes(32);core.stop();}
 function ok(){if(!live()){stop();return false;}return true;}
 function cleanup(){const t=clock();for(const [id,d] of drafts)if(d.expiresAt<=t||!scope.stillAuthorized(d.ctx))drafts.delete(id);for(const [id,b] of bootstraps)if(b.expiresAt<=t)bootstraps.delete(id);for(const [k,s] of sessions)if(s.expiresAt<=t||s.last+idleMaxMs<=t)sessions.delete(k);for(const [r,x] of receipts)if(x.expiresAt<=t)receipts.delete(r);}
 function sessionValid(s){if(!ok()||!s||s.subject!==ownerSubject||s.expiresAt<=clock()||s.last+idleMaxMs<=clock()||sessions.get(s.key)!==s)return false;return [...drafts.values()].some(d=>d.ctx.grantBinding===s.grantBinding&&scope.stillAuthorized(d.ctx));}
 function getSession(req,d){cleanup();const token=extractCookie(req,SESSION),s=token&&sessions.get(hash(token));return s&&s.grantBinding===d.ctx.grantBinding&&sessionValid(s)?s:null;}
 const mac=({session,digest,challenge,expiresAt})=>createHmac('sha256',secret).update(JSON.stringify([session.subject,session.grantBinding,session.key,digest,challenge,expiresAt])).digest('hex');
 const core=new StagedOnDemand({clock,authorizedCaller:ctx=>ok()&&scope.stillAuthorized(ctx),authorizedOwnerSession:sessionValid,resolveExact,connected:()=>ok(),blocked,claimAttempt:x=>ledger.claim(x),readScoped,sendExact,
  verifyConsumeApproval({ownerSession,receipt,digest,challenge,expiresAt,requiresConsentAttestation}){const r=receipts.get(receipt);receipts.delete(receipt);return !!(r&&sessionValid(ownerSession)&&r.session===ownerSession&&r.digest===digest&&r.challenge===challenge&&r.expiresAt===expiresAt&&expiresAt>clock()&&eq(receipt,mac(r))&&(!requiresConsentAttestation||r.attested===true));}});
 function draft(id){cleanup();const d=drafts.get(id);return ok()&&d&&d.expiresAt>clock()&&scope.stillAuthorized(d.ctx)?d:null;}
 async function resolvePreview(d,s){if(d.preview){if(d.previewSession!==s)return null;return d.preview;}if(d.reviewing)return null;d.reviewing=true;try{const p=await core.localReview(s,d.id);if(!sessionValid(s)||draft(d.id)!==d)return null;d.preview=p;d.previewSession=s;d.csrf=random();return p;}catch{return null;}finally{d.reviewing=false;}}
 const href=id=>localOrigin+'/review?id='+id;
 function formPost(req){return req.headers.get('origin')===localOrigin&&req.headers.get('sec-fetch-site')==='same-origin'&&req.headers.get('sec-fetch-mode')==='navigate'&&req.headers.get('sec-fetch-dest')==='document'&&req.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded');}
 async function readForm(req){const text=await req.text();if(text.length>4096)return null;return new URLSearchParams(text);}
 async function passwordLogin(d,passphrase){
  if(loginBusy||!ok()||!scope.stillAuthorized(d.ctx))return null;
  loginBusy=true;const guard=generation;
  try{
   if(typeof passphrase!=='string'||passphrase.length<1||passphrase.length>256)return null;
   const valid=await verifyPassphrase(passphrase); // private browser route only; never logged
   if(guard!==generation||!ok()||draft(d.id)!==d||valid!==true)return null;
   sessions.clear();const token=random(),s={subject:ownerSubject,grantBinding:d.ctx.grantBinding,key:hash(token),expiresAt:clock()+sessionMaxMs,last:clock()};sessions.set(s.key,s);
   return {token,s};
  }catch{return null;}finally{loginBusy=false;}
 }
 async function handle(req,{loopback=false}={}){
  try{
   const url=new URL(req.url);if(!loopback||url.origin!==localOrigin||req.headers.get('host')!==origin.host||req.headers.has('forwarded')||req.headers.has('x-forwarded-for')||req.headers.has('x-forwarded-host')||url.pathname!=='/review'||!ok())return html('<p>Akses lokal tidak tersedia.</p>',403);
   const id=url.searchParams.get('id');if(!UUID.test(id??'')||url.searchParams.size!==1)return html('<p>Link review tidak valid.</p>',400);
   const d=draft(id);if(!d)return html('<p>Review sudah tidak tersedia.</p>',404);
   let s=getSession(req,d);
   if(req.method==='GET'){
    if(d.approved)return html('<p>Review sudah disetujui. Belum ada pesan yang dikirim oleh halaman ini.</p>',409);
    if(!s){
     if(bootstraps.size>=10)return html('<p>Terlalu banyak permintaan login.</p>',429);
     const token=random(),csrf=random();bootstraps.set(hash(token),{id,grantBinding:d.ctx.grantBinding,csrfHash:hash(csrf),expiresAt:Math.min(d.expiresAt,clock()+180000)});
     return html('<p>Masukkan passphrase lokal yang Anda buat sendiri untuk sesi review singkat. Login tidak membaca atau mengirim chat.</p><form method="POST" action="/review?id='+id+'"><input type="hidden" name="csrf" value="'+csrf+'"><label>Passphrase lokal <input type="password" name="passphrase" autocomplete="current-password" maxlength="256" required></label><button class="yes" name="action" value="login">Login pemilik</button></form>',200,[cookie(BOOT,token,180)]);
    }
    // GET only resolves exact identity, not message content; operation remains unapproved.
    const p=await resolvePreview(d,s);if(!p)return html('<p>Identitas atau izin review tidak tersedia.</p>',409);
    return html('<p>Target terverifikasi: <strong>'+esc(p.recipient)+'</strong></p><p>Operasi: '+(p.intent==='send'?'Kirim tepat satu pesan':'Baca maksimal '+p.count+' pesan teks')+'</p>'+(p.intent==='send'?'<pre>'+esc(p.text)+'</pre>':'')+'<p>Kedaluwarsa: '+esc(p.expires_at)+'</p><form method="POST" action="/review?id='+id+'"><input type="hidden" name="csrf" value="'+d.csrf+'"><input type="hidden" name="challenge" value="'+esc(p.challenge)+'">'+(p.requires_consent_attestation?'<label><input type="checkbox" name="consent" value="yes" required> Kontak ini mengetahui dan menyetujui operasi ini.</label>':'')+'<button name="action" value="cancel" formnovalidate>Batal</button><button class="yes" name="action" value="approve">Setujui operasi ini</button><button name="action" value="stop" formnovalidate>Akhiri sesi</button></form>');
   }
   if(req.method!=='POST'||!formPost(req))return html('<p>Review ditolak.</p>',403);
   const f=await readForm(req),action=f&&formValue(f,'action'),csrf=f&&formValue(f,'csrf');
   if(!f||!csrf||!TOKEN.test(csrf)||![...f.keys()].every(k=>['action','csrf','challenge','consent','passphrase'].includes(k))||new Set(f.keys()).size!==f.size)return html('<p>Review tidak valid.</p>',400);
   if(action==='login'){
    if(f.size!==3||s)return html('<p>Login tidak valid.</p>',409);
    const bootstrap=extractCookie(req,BOOT),b=bootstrap&&bootstraps.get(hash(bootstrap));if(!b||b.id!==id||b.grantBinding!==d.ctx.grantBinding||b.expiresAt<=clock()||!eq(b.csrfHash,hash(csrf)))return html('<p>Login tidak valid.</p>',403);
    bootstraps.delete(hash(bootstrap));const passphrase=formValue(f,'passphrase');f.delete('passphrase');const signed=await passwordLogin(d,passphrase);if(!signed)return html('<p>Login tidak berhasil atau sementara dikunci. Buka ulang link untuk mencoba lagi.</p>',403);
    return new Response(null,{status:303,headers:[['location',href(id)],['cache-control','no-store'],['set-cookie',cookie(SESSION,signed.token,Math.floor(sessionMaxMs/1000))],['set-cookie',cookie(BOOT,'',0)]]});
   }
   if(f.has('passphrase')||!s||!sessionValid(s)||d.previewSession!==s||!eq(d.csrf,csrf)||!eq(d.preview?.challenge,formValue(f,'challenge')))return html('<p>Review ditolak.</p>',403);
   if(action==='stop'){stop();return html('<p>Sesi berakhir. Tidak ada operasi lanjutan.</p>',200,[cookie(SESSION,'',0)]);}
   if(action==='cancel'){core.cancel(d.ctx,id);drafts.delete(id);s.last=clock();return html('<p>Operasi dibatalkan.</p>');}
   if(action!=='approve'||d.approved||d.approving||f.size!==(d.preview.requires_consent_attestation?4:3)||d.preview.requires_consent_attestation&&formValue(f,'consent')!=='yes')return html('<p>Persetujuan tidak valid.</p>',403);
   d.approving=true;const p=d.preview,record={session:s,digest:p.digest,challenge:p.challenge,expiresAt:Date.parse(p.expires_at),attested:formValue(f,'consent')==='yes'},receipt=mac(record);
   receipts.set(receipt,record);d.csrf=random(); // one-use before first await
   try{const result=await core.localApprove(s,{request_id:id,challenge:p.challenge,receipt});if(result.status!=='owner_approved'||!sessionValid(s)||draft(id)!==d)throw Error();d.approved=true;s.last=clock();return html('<p>Operasi ini disetujui untuk satu penggunaan. Halaman ini tidak mengirim atau membaca chat.</p>');}
   catch{drafts.delete(id);return html('<p>Persetujuan gagal. Tidak ada tindakan.</p>',409);}finally{receipts.delete(receipt);d.approving=false;}
  }catch{return html('<p>Review tidak tersedia.</p>',400);}
 }
 async function remoteRpc(request,authorization){
  if(!ok())return denial(request?.id);const ctx=scope.auth(authorization);if(!ctx)return denial(request?.id);
  cleanup();const result=await core.rpc(request,ctx);
  const name=request.params?.name;let data;try{data=JSON.parse(result.result?.content?.[0]?.text??'null');}catch{}
  if(name==='prepare_owner_on_demand'&&data?.request_id){const id=data.request_id;
   drafts.set(id,{id,ctx,expiresAt:Date.parse(data.expires_at)});data.review_url=href(id);result.result.content[0].text=JSON.stringify(data);
  }
  if(['cancel_owner_on_demand','execute_owner_on_demand'].includes(name)&&data?.status)drafts.delete(request.params.arguments.request_id);
  return result;
 }
 let server=null;
 async function listen(){
  if(server||!enabled)throw Error('Explicit enabled single listener required');
  server=createServer({requestTimeout:10_000,headersTimeout:5000,maxHeaderSize:8192},async(req,res)=>{
   try{
    if(req.socket.remoteAddress!=='127.0.0.1'||!req.url?.startsWith('/review?')||req.headers.host!==origin.host){res.writeHead(403);return res.end();}
    const chunks=[];let n=0;for await(const part of req){n+=part.length;if(n>4096){res.writeHead(413);return res.end();}chunks.push(part);}
    const response=await handle(new Request(localOrigin+req.url,{method:req.method,headers:req.headers,...(req.method==='POST'?{body:Buffer.concat(chunks)}:{})}),{loopback:true});
    const headers=Object.fromEntries(response.headers);if(response.headers.getSetCookie().length)headers['set-cookie']=response.headers.getSetCookie();
    res.writeHead(response.status,headers);res.end(Buffer.from(await response.arrayBuffer()));
   }catch{res.writeHead(400);res.end();}
  });
  server.maxConnections=10;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(Number(origin.port),'127.0.0.1',resolve);});
 }
 return {discovery:()=>enabled?proposedTools.map(t=>({...t,securitySchemes:[{type:'oauth2',scopes:[PROPOSED_SCOPE]}],_meta:{securitySchemes:[{type:'oauth2',scopes:[PROPOSED_SCOPE]}]}})):[],remoteRpc,handle,listen,stop,close:()=>{stop();server?.close();server=null;}};
}
