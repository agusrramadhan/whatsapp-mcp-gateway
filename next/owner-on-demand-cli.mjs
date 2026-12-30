// A local MCP client. Use only for a direct user-authorized named task, never via WA events.
// This Unix socket is owner-only (0600); no ngrok, token, pairing code or dashboard approval stored.
import http from 'node:http';import {fileURLToPath} from 'node:url';
const socketPath=fileURLToPath(new URL('../longterm/.owner-manual.sock',import.meta.url));
let data='';for await(const chunk of process.stdin){data+=chunk;if(data.length>10000)throw Error('Input too large')}
const payload=JSON.parse(data);const request={jsonrpc:'2.0',id:1,...payload};
const out=await new Promise((resolve,reject)=>{const req=http.request({socketPath,path:'/on-demand/mcp',method:'POST',headers:{'Content-Type':'application/json'}},res=>{let body='';res.on('data',c=>{body+=c;if(body.length>100000)req.destroy()});res.on('end',()=>{try{resolve(JSON.parse(body))}catch{reject(Error('Invalid local response'))}})});req.setTimeout(30000,()=>req.destroy(Error('Local request timed out')));req.on('error',reject);req.end(JSON.stringify(request))});
console.log(JSON.stringify(out));
