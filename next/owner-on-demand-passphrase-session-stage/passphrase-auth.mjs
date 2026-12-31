// Local owner-set verifier. The gateway never receives the password through
// MCP, never logs it, and stores ONLY a salted scrypt hash and durable limiter.
// No password-generation, setup or reset endpoint exists in the server.
import {randomBytes,scrypt,timingSafeEqual} from 'node:crypto';
import {lstatSync,readFileSync,openSync,closeSync,writeFileSync,fsyncSync,renameSync,constants} from 'node:fs';
import {promisify} from 'node:util';
import {isAbsolute,dirname,join} from 'node:path';
const derive=promisify(scrypt);
const params=Object.freeze({N:65536,r:8,p:1,maxmem:128*1024*1024});
const HEX=/^[a-f0-9]{64}$/;
const safeFile=path=>{const s=lstatSync(path);if(!s.isFile()||s.isSymbolicLink()||(s.mode&0o077)||s.uid!==process.getuid())throw Error('Owner-only local config required');};
const safeDir=path=>{const s=lstatSync(path);if(!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o077)||s.uid!==process.getuid())throw Error('Owner-only local directory required');};
export async function deriveCredential(passphrase){
 if(typeof passphrase!=='string'||passphrase.length<18||passphrase.length>256||passphrase.trim()!==passphrase)throw Error('Choose a strong passphrase of 18–256 characters');
 const salt=randomBytes(32).toString('hex'),hash=(await derive(passphrase,Buffer.from(salt,'hex'),32,params)).toString('hex');
 return {version:1,ownerSubject:randomBytes(32).toString('hex'),kdf:'scrypt-65536-8-1',salt,hash};
}
function writeAtomic(path,data,exclusive=false){
 const dir=dirname(path);safeDir(dir);
 const target=exclusive?path:join(dir,'.auth-state-'+randomBytes(16).toString('hex'));let fd,dfd;
 try{fd=openSync(target,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);writeFileSync(fd,JSON.stringify(data)+'\n');fsyncSync(fd);closeSync(fd);fd=undefined;if(!exclusive)renameSync(target,path);dfd=openSync(dir,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);fsyncSync(dfd);}finally{if(fd!==undefined)closeSync(fd);if(dfd!==undefined)closeSync(dfd);}
}
export function enrollCredential(path,credential){if(!isAbsolute(path)||!HEX.test(credential?.salt)||!HEX.test(credential?.hash)||!HEX.test(credential?.ownerSubject))throw Error('Invalid local enrollment');writeAtomic(path,credential,true);}
export function openPassphraseVerifier({credentialPath,attemptPath,clock=Date.now,windowMs=900000,maxAttempts=5}){
 if(![credentialPath,attemptPath].every(isAbsolute)||!Number.isInteger(maxAttempts)||maxAttempts<1||maxAttempts>5||windowMs<900000)throw Error('Bounded owner-only limiter required');
 safeDir(dirname(credentialPath));safeFile(credentialPath);
 const c=JSON.parse(readFileSync(credentialPath,'utf8'));if(c.version!==1||c.kdf!=='scrypt-65536-8-1'||!HEX.test(c.hash)||!HEX.test(c.salt)||!HEX.test(c.ownerSubject))throw Error('Invalid local credential');
 let busy=false;
 function state(){try{safeFile(attemptPath);const d=JSON.parse(readFileSync(attemptPath,'utf8'));if(d.version!==1||!Array.isArray(d.attempts)||d.attempts.some(x=>!Number.isFinite(x)||x>clock()+1000))throw Error('Invalid limiter');return d.attempts.filter(x=>x>clock()-windowMs);}catch(e){if(e.code==='ENOENT')return [];throw e;}}
 async function verifyPassphrase(passphrase){
  if(busy||typeof passphrase!=='string'||passphrase.length<1||passphrase.length>256)return false;
  busy=true;
  try{const attempts=state();if(attempts.length>=maxAttempts)return false;
   // Commit each attempt before expensive verification; restart cannot bypass.
   writeAtomic(attemptPath,{version:1,attempts:[...attempts,clock()]});
   const calculated=await derive(passphrase,Buffer.from(c.salt,'hex'),32,params);
   const ok=timingSafeEqual(calculated,Buffer.from(c.hash,'hex'));
   if(ok)writeAtomic(attemptPath,{version:1,attempts:[]});
   return ok;
  }catch{return false;}finally{busy=false;}
 }
 return {ownerSubject:c.ownerSubject,verifyPassphrase};
}
