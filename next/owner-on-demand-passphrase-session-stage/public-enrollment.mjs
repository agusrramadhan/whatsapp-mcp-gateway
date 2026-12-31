import {lstatSync,readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {openPassphraseVerifier} from './passphrase-auth.mjs';
const dir=fileURLToPath(new URL('./.unified-owner/',import.meta.url));
export function readApprovedEnrollment(requested){
 if(!requested)return null;
 const s=lstatSync(dir);
 if(!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o077)||s.uid!==process.getuid())throw Error('Owner-only enrollment directory required');
 const ledger=join(dir,'ledger'),ls=lstatSync(ledger);
 if(!ls.isDirectory()||ls.isSymbolicLink()||(ls.mode&0o077)||ls.uid!==process.getuid())throw Error('Owner-only durable ledger required');
 const pin=JSON.parse(readFileSync(join(dir,'monitor-pin.json'),'utf8'));
 const auth=openPassphraseVerifier({credentialPath:join(dir,'credential.json'),attemptPath:join(dir,'attempts.json')});
 return {...auth,monitor:{binary:join(dir,'session-lock-monitor'),expectedSha256:pin.sha256},ledgerDirectory:ledger};
}
