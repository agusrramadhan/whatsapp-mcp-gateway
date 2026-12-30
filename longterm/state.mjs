import { existsSync, readFileSync, writeFileSync, renameSync, unlinkSync, statSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { trialPolicy } from './policy.mjs';
// Local control file. Invalid/missing state fails closed; do not expose write via inbound WA.
export class LocalControl {
 constructor(path){this.path=path}
 load(){try{if((statSync(this.path).mode&0o077)!==0)return trialPolicy();return trialPolicy(JSON.parse(readFileSync(this.path,'utf8')))}catch{return trialPolicy()}}
 save(next){const policy=trialPolicy(next);const tmp=this.path+'.'+randomBytes(8).toString('hex')+'.tmp';try{writeFileSync(tmp,JSON.stringify(policy,null,2)+'\n',{mode:0o600,flag:'wx'});renameSync(tmp,this.path)}finally{if(existsSync(tmp))unlinkSync(tmp)}return policy}
 stop(){const old=this.load();return this.save({...old,mode:'off'})}
}
