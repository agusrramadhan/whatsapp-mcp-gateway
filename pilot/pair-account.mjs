import http from 'node:http';
import {randomBytes} from 'node:crypto';
import {mkdirSync,chmodSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import makeWASocket,{useMultiFileAuthState,DisconnectReason} from '@whiskeysockets/baileys';
import QRCode from 'qrcode';
import pino from 'pino';
process.umask(0o077);
const slot=process.argv.find(s=>s.startsWith('--account='))?.slice(10);
if(!['spare','main'].includes(slot)||(slot==='main'&&!process.argv.includes('--confirm-main')))throw Error('Select spare or main after explicit approval');
const label=slot==='spare'?'cadangan':'utama';
const dir=fileURLToPath(new URL('./'+slot+'-session/',import.meta.url));mkdirSync(dir,{recursive:true,mode:0o700});chmodSync(dir,0o700);
const {state,saveCreds}=await useMultiFileAuthState(dir);
const token=randomBytes(24).toString('base64url');
let status='waiting', qr=null, sock, stopping=false, opened=false,reconnects=0;
const port=18767;
function stop(){if(stopping)return;stopping=true;qr=null;try{sock?.end()}catch{};server.close(()=>process.exit(0));setTimeout(()=>process.exit(0),1000).unref()}
const server=http.createServer((req,res)=>{
 const h={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'",'X-Content-Type-Options':'nosniff'};
 if(req.method!=='GET'||req.headers.host!=='127.0.0.1:'+port){res.writeHead(403,h);return res.end()}
 if(req.url==='/status'){res.writeHead(200,{...h,'Content-Type':'application/json'});return res.end(JSON.stringify({mode:'pair-only',status,historySync:false,sendEnabled:false,cloudForwarding:false}))}
 if(req.url!=='/pair/'+token){res.writeHead(404,h);return res.end()}
 res.writeHead(200,{...h,'Content-Type':'text/html; charset=utf-8'});res.end(`<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="3"><title>Assistant - pairing ${label}</title><body style="font:18px system-ui;max-width:560px;margin:60px auto;text-align:center"><h1>Assistant — nomor ${label}</h1><p>WhatsApp → Settings → Linked devices → Link a device. Gunakan HANYA nomor ${label}.</p><p>Status: ${status}</p>${qr?`<img alt="Scan QR pribadi" width="300" height="300" src="${qr}">`:'<p>Menunggu QR atau koneksi.</p>'}<p>Read-only. Tidak ada chat yang dibaca, diteruskan atau dibalas oleh pilot ini.</p><p>Jangan screenshot atau kirim QR ke chat.</p></body>`);
});
async function connect(){
 if(stopping)return;
 sock=makeWASocket({auth:state,logger:pino({level:'silent'}),syncFullHistory:false,shouldSyncHistoryMessage:()=>false,markOnlineOnConnect:false,fireInitQueries:false,shouldIgnoreJid:()=>true,enableRecentMessageCache:false,getMessage:async()=>undefined});
 sock.ev.on('creds.update',saveCreds);
 sock.ev.on('connection.update',async(u)=>{
  if(stopping)return;
  if(u.qr){status='scan QR';qr=await QRCode.toDataURL(u.qr,{width:300,margin:2});if(!opened){opened=true;spawn(process.platform==='darwin'?'open':'xdg-open',['http://127.0.0.1:'+port+'/pair/'+token],{stdio:'ignore'}).unref();console.log('Private QR ready; keep this local URL secret: http://127.0.0.1:'+port+'/pair/'+token)}}
  if(u.connection==='open'){qr=null;status='connected';console.log('Selected account connected; inbound chat filtering all, outbound disabled.');}
  if(u.connection==='close'){qr=null;const code=u.lastDisconnect?.error?.output?.statusCode; if(code===DisconnectReason.restartRequired&&reconnects++<2){status='reconnecting';setTimeout(connect,1000)}else{status='closed';console.log('Pilot connection closed:',typeof code==='number'?code:'unknown')}}
 });
}
server.listen(port,'127.0.0.1',()=>{console.log('Local private pairing ready');connect().catch(()=>{status='error';console.log('Pilot setup failed')})});
setTimeout(stop,15*60*1000).unref();process.on('SIGTERM',stop);process.on('SIGINT',stop);
