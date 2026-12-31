import { createBrowserSessionIntegration } from '../owner-on-demand-passphrase-session-stage/browser-session-integration.mjs';
import { startLockGuard } from '../owner-on-demand-passphrase-session-stage/lock-guard.mjs';
// Reuse the existing local browser review, durable attempt ledger, verified room
// binding, transport and lock guard. No remote approval API.
export function makeUnifiedRuntime({enrolled,bridge,origin,oauth}) {
  if(!enrolled||!bridge.v2Bindings||!origin.startsWith('https://'))throw Error('Owner enrollment and verified transport required');
  let integration,monitor,listenerReady=false;
  monitor=startLockGuard({...enrolled.monitor,onRevoke:()=>integration?.stop()});
  integration=createBrowserSessionIntegration({enabled:true,resource:origin+'/mcp',ownerSubject:enrolled.ownerSubject,verifyAccessToken:t=>oauth.verifyOnDemand(t),verifyPassphrase:enrolled.verifyPassphrase,localOrigin:'http://127.0.0.1:18775',ledgerDirectory:enrolled.ledgerDirectory,lockGuard:()=>listenerReady&&monitor.alive(),...bridge.v2Bindings});
  const ready=integration.listen().then(()=>{listenerReady=true;return true;}).catch(()=>{listenerReady=false;monitor.stop();integration.stop();return false;});
  let warm=true;
  return {remoteRpc:async(r,h)=>{await ready;if(warm){warm=false;for(let i=0;i<10&&listenerReady&&!monitor.alive();i++)await new Promise(resolve=>setTimeout(resolve,100));}return integration.remoteRpc(r,h);},stop:()=>integration.stop(),close:()=>{listenerReady=false;integration.close();monitor.stop();},disable:()=>{listenerReady=false;integration.close();monitor.stop();oauth.revokeOnDemand();}};
}
