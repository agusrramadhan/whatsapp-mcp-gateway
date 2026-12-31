import test from 'node:test';
import assert from 'node:assert/strict';
import {createHeartbeatGuard} from './lock-guard.mjs';
test('heartbeat stale, malformed, lock/sleep state invalidates immediately',()=>{
 let t=0,n=0;const g=createHeartbeatGuard({clock:()=>t,onRevoke:()=>n++,maxAgeMs:1000});
 assert.equal(g.alive(),false);g.receive('active');assert.equal(g.alive(),true);
 g.receive('blocked');assert.equal(g.alive(),false);assert.equal(n,1);
 g.receive('active');t=1001;assert.equal(g.alive(),false);assert.equal(n,2);
 g.receive('active');g.receive('garbage');assert.equal(g.alive(),false);assert.equal(n,3);
});
