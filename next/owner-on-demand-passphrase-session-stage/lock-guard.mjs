// Separate guard; fail closed on stale heartbeat, monitor failure or blocked state.
import {spawn} from 'node:child_process';
import {lstatSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
export function createHeartbeatGuard({clock=Date.now,onRevoke=()=>{},maxAgeMs=2000}={}){
 let active=false,last=-Infinity;
 const revoke=()=>{const was=active;active=false;last=-Infinity;if(was)onRevoke();};
 return {receive(line){if(line==='active'){active=true;last=clock();}else revoke();},alive(){if(!active||clock()-last>maxAgeMs){revoke();return false;}return true;},revoke};
}
export function startLockGuard({binary,expectedSha256,onRevoke,clock=Date.now}){
 if(!isAbsolute(binary)||!(/^[a-f0-9]{64}$/.test(expectedSha256)))throw Error('Exact reviewed monitor required');
 const stat=lstatSync(binary);if(!stat.isFile()||stat.isSymbolicLink()||(stat.mode&0o022)||createHash('sha256').update(readFileSync(binary)).digest('hex')!==expectedSha256)throw Error('Lock monitor not pinned');
 const guard=createHeartbeatGuard({clock,onRevoke});const process=spawn(binary,[],{stdio:['ignore','pipe','ignore'],shell:false});
 let input='';
 process.stdout.setEncoding('utf8');process.stdout.on('data',chunk=>{input+=chunk;if(input.length>1024){guard.revoke();process.kill();return;}let i;while((i=input.indexOf('\n'))>=0){const line=input.slice(0,i).trim();input=input.slice(i+1);guard.receive(line);}});
 process.on('exit',guard.revoke);process.on('error',guard.revoke);
 const interval=setInterval(()=>guard.alive(),500);interval.unref();
 return {alive:guard.alive,stop(){clearInterval(interval);guard.revoke();process.kill();}};
}
