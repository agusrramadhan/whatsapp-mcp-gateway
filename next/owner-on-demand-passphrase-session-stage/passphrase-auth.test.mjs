import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,statSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {deriveCredential,enrollCredential,openPassphraseVerifier} from './passphrase-auth.mjs';
test('synthetic scrypt enrollment stores only salted hash; no raw password and no overwrite',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'passphrase-fixture-'));chmodSync(dir,0o700);t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const pass='fixture-fake-passphrase-only-72ab',credentialPath=join(dir,'credential.json'),attemptPath=join(dir,'attempts.json');
 const a=await deriveCredential(pass),b=await deriveCredential(pass);assert.notEqual(a.salt,b.salt);assert.notEqual(a.hash,b.hash);
 enrollCredential(credentialPath,a);assert.equal(statSync(credentialPath).mode&0o777,0o600);
 assert.doesNotMatch(readFileSync(credentialPath,'utf8'),/fixture-fake-passphrase/);
 assert.throws(()=>enrollCredential(credentialPath,b));
 const v=openPassphraseVerifier({credentialPath,attemptPath});assert.equal(await v.verifyPassphrase('wrong-synthetic'),false);assert.equal(await v.verifyPassphrase(pass),true);
});
test('durable five-attempt lockout across verifier restart, no remote reset',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'passphrase-fixture-'));chmodSync(dir,0o700);t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const pass='fixture-fake-password-restart-52ab',credentialPath=join(dir,'credential.json'),attemptPath=join(dir,'attempts.json');
 enrollCredential(credentialPath,await deriveCredential(pass));let clock=1_000_000;
 let v=openPassphraseVerifier({credentialPath,attemptPath,clock:()=>clock});
 for(let i=0;i<5;i++)assert.equal(await v.verifyPassphrase('wrong-fixture'),false);
 v=openPassphraseVerifier({credentialPath,attemptPath,clock:()=>clock});
 assert.equal(await v.verifyPassphrase(pass),false);
 clock+=900001;assert.equal(await v.verifyPassphrase(pass),true);
 assert.equal(statSync(attemptPath).mode&0o777,0o600);
});
