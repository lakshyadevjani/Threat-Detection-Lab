import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createHostedApp} from './public-server.js';
import {readFileSync} from 'node:fs';

async function setup(t,opts={}){
 const server=createHostedApp(opts).listen(0,'127.0.0.1');
 await once(server,'listening');
 t.after(()=>{server.closeAllConnections();server.close();});
 const root='http://127.0.0.1:'+server.address().port;
 const req=(path,headers={},method='GET',body)=>fetch(root+path,{headers:{...headers,...(body?{'Content-Type':'application/json'}:{})},method,body:body?JSON.stringify(body):undefined});
 const guest=async()=>{
  const response=await req('/api/session');assert.equal(response.status,200);
  const cookie=response.headers.get('set-cookie');
  assert.ok(cookie.includes('HttpOnly')&&cookie.includes('Secure')&&cookie.includes('SameSite=Strict'));
  const info=await response.json();
  return {Cookie:cookie.split(';')[0],'X-Demo-CSRF':info.csrf};
 };
 return {req,guest};
}
test('hosted backend computes identical fixture records and isolated five-failure correlation',async t=>{
 const {req,guest}=await setup(t);
 assert.deepEqual(await (await req('/health')).json(),{status:'ok',mode:'hosted-synthetic'});
 assert.equal((await req('/api/alerts')).status,401);
 const a=await guest(),b=await guest();
 const reference=JSON.parse(readFileSync(new URL('../frontend/src/data/demo-records.json',import.meta.url)));
 assert.deepEqual(await (await req('/api/alerts',a)).json(),reference);
 const result=await Promise.all(Array.from({length:5},()=>req('/api/alerts',a,'POST',{exercise:'auth-failure'})));
 assert.ok(result.every(r=>r.status===201));
 const created=await Promise.all(result.map(r=>r.json()));
 assert.equal(created.filter(r=>r.severity==='low').length,4);
 assert.equal(created.find(r=>r.severity==='high').correlation.count,5);
 assert.equal((await (await req('/api/alerts',a)).json()).length,21);
 assert.equal((await (await req('/api/alerts',b)).json()).length,16);
 const clean=await (await req('/api/alerts',a,'POST',{exercise:'normal-dns'})).json();
 assert.equal(clean.severity,'info');
});
test('guest review state, stale versions, allowlists, and reset',async t=>{
 const {req,guest}=await setup(t);
 const a=await guest(),b=await guest();
 const path='/api/alerts/demo-10/review';
 const input={status:'Investigating',note:'Review fictional evidence',version:0};
 assert.equal((await req('/api/alerts',a,'POST',{logData:'private',source:'192.0.2.5'})).status,400);
 assert.equal((await req('/api/alerts',a,'POST',{exercise:'unknown'})).status,400);
 assert.equal((await req('/api/alerts',{Cookie:a.Cookie},'POST',{exercise:'auth-failure'})).status,403);
 assert.equal((await req(path,a,'PATCH',{...input,note:'custom personal note'})).status,400);
 assert.equal((await req(path,a,'PATCH',{...input,status:'Resolved',note:''})).status,400);
 const result=await req(path,a,'PATCH',input);
 assert.equal(result.status,200);
 const reviewed=await result.json();assert.equal(reviewed.reviewVersion,1);assert.equal(reviewed.reviewHistory.length,1);
 assert.equal((await req(path,a,'PATCH',input)).status,409);
 assert.equal((await (await req('/api/alerts',b)).json()).find(r=>r._id==='demo-10').status,'New');
 assert.equal((await req('/api/reset',a,'POST')).status,200);
 assert.equal((await req('/api/alerts',a)).status,401);
});
test('capacity and expiration invalidate only old sessions',async t=>{
 let now=Date.UTC(2026,11,27);
 const {req,guest}=await setup(t,{capacity:2,clock:()=>now});
 const a=await guest(),b=await guest(),c=await guest();
 assert.equal((await req('/api/alerts',a)).status,401);
 assert.equal((await req('/api/alerts',b)).status,200);
 assert.equal((await req('/api/alerts',c)).status,200);
 now+=3600000;
 assert.equal((await req('/api/alerts',b)).status,401);
});
