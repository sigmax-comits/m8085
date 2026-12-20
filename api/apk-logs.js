import { getCache } from '@vercel/functions';
// APK Lab AI logs bridge: public, temporary (1h), no secrets.
const KEY='code-qube-apk-logs'; const TTL=3600; const MAX=200000;
const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,DELETE,OPTIONS','access-control-allow-headers':'content-type'}});
export async function OPTIONS(){return response({ok:true});}
export async function GET(){
 const x=await getCache().get(KEY);
 if(!x?.expiresAt||x.expiresAt<=Date.now())return response({active:false});
 return response({active:true,...x});
}
export async function POST(request){
 let body; try{body=await request.json();}catch{return response({error:'Bad JSON. Send {name,logs,event}.'},400);}
 const logs=typeof body?.logs==='string'?body.logs:'';
 if(!logs.trim())return response({error:'logs text is required.'},400);
 if(logs.length>MAX)return response({error:'Logs too large (max 200000 chars). Send crash section only.'},413);
 const crash=/FATAL EXCEPTION|AndroidRuntime|Process: .* has died|SIGSEGV|SIGABRT/i.test(logs);
 const x={name:String(body?.name||'APK').slice(0,200),event:String(body?.event||(crash?'crash':'log')).slice(0,100),crash,logs,receivedAt:new Date().toISOString(),expiresAt:Date.now()+TTL*1000};
 await getCache().set(KEY,x,{ttl:TTL,name:'Temporary APK Lab logs for AI'});
 return response({active:true,crash,expiresAt:x.expiresAt,chars:logs.length},201);
}
export async function DELETE(){await getCache().delete(KEY);return response({active:false});}
