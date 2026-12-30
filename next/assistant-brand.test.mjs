import test from 'node:test';
import assert from 'node:assert/strict';
import {signReply} from './assistant-brand.mjs';
import {execFileSync} from 'node:child_process';
test('default signature and no duplicated suffix',()=>assert.equal(signReply('Hello — Assistant'),'Hello — Assistant'));
test('configurable display name; literal punctuation is handled',()=>{const r=execFileSync(process.execPath,['--input-type=module','-e',"import {signReply} from './next/assistant-brand.mjs'; console.log(signReply('Hello — Alex.A'))"],{cwd:new URL('../',import.meta.url),env:{...process.env,ASSISTANT_NAME:'Alex.A'},encoding:'utf8'});assert.equal(r.trim(),'Hello — Alex.A')});
