import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import net from 'node:net';
import mongoose from 'mongoose';
import Alert from './models/Alert.js';

test('real MongoDB persists authenticated alerts across API restarts', {timeout:90000}, async t=>{
  const db='threat_ci_'+randomBytes(8).toString('hex');
  const uri='mongodb://127.0.0.1:27017/'+db;
  const children=new Set();
  async function stop(p){
    if(p.exitCode===null&&p.signalCode===null){const ended=once(p,'exit');p.kill();await ended;}
    children.delete(p);
  }
  t.after(async()=>{
    for(const p of children)await stop(p);
    try{if(mongoose.connection.readyState===1)await mongoose.connection.dropDatabase();}
    finally{await mongoose.disconnect();}
  });
  await mongoose.connect(uri,{serverSelectionTimeoutMS:8000});
  const socket=net.createServer();
  await new Promise((ok,no)=>socket.once('error',no).listen(0,'127.0.0.1',ok));
  const port=socket.address().port;
  await new Promise(ok=>socket.close(ok));
  const token=randomBytes(32).toString('hex');
  const env={...process.env,HOST:'127.0.0.1',PORT:String(port),MONGO_URI:uri,ALERT_API_TOKEN:token,FRONTEND_ORIGIN:'http://localhost:5173'};
  const base='http://127.0.0.1:'+port+'/api/alerts';
  async function request(method='GET',body,auth=true,path=''){
    const headers=auth?{Authorization:'Bearer '+token}:{};
    if(body!==undefined)headers['Content-Type']='application/json';
    return fetch(base+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(5000)});
  }
  async function start(){
    const p=spawn(process.execPath,['server.js'],{cwd:new URL('.',import.meta.url),env,stdio:'ignore'});
    children.add(p);
    const deadline=Date.now()+15000;
    while(Date.now()<deadline&&p.exitCode===null){
      try{if((await request()).ok)return p;}catch{}
      await new Promise(ok=>setTimeout(ok,100));
    }
    assert.fail('Threat API did not start with MongoDB');
  }
  let child=await start();
  assert.equal((await request('GET',undefined,false)).status,401);
  assert.equal((await request('POST',{logData:'synthetic malware event',source:'192.0.2.1'},false)).status,401);
  assert.equal((await request('POST',{logData:{},source:'test'})).status,400);
  assert.equal(await Alert.countDocuments(),0);
  const response=await request('POST',{logData:'synthetic malware event',source:'192.0.2.1'});
  assert.equal(response.status,201);
  const created=await response.json();
  assert.equal(created.type,'Malware');
  assert.equal(created.status,'New');
  assert.equal((await Alert.findById(created._id)).logData,'synthetic malware event');
  await stop(child);child=await start();
  const result=await request();assert.equal(result.status,200);
  const found=await result.json();
  assert.equal(found.length,1);assert.equal(found[0]._id,created._id);
  assert.equal(await Alert.countDocuments(),1);
  // Normal DNS and SSH are retained as informational records, not escalated.
  const clean=await request('POST',{logData:'DNS query for intranet.example',source:'192.0.2.2'});
  assert.equal(clean.status,201);assert.equal((await clean.json()).severity,'info');
  // Old failures and different sources must not inflate the current five-minute count.
  const old=new Date(Date.now()-360000);
  await Alert.collection.insertOne({logData:'Failed password for fictional user',source:'192.0.2.45',sourceKey:'192.0.2.45',ruleId:'auth-failure',type:'Intrusion',status:'New',createdAt:old,updatedAt:old});
  const other=await request('POST',{logData:'Failed password for fictional user',source:'192.0.2.46'});
  assert.equal((await other.json()).severity,'low');
  let correlated;
  for(let i=1;i<=5;i++){
    const r=await request('POST',{logData:'Failed password for fictional user',source:'192.0.2.45'});
    assert.equal(r.status,201);correlated=await r.json();
    assert.equal(correlated.severity,i===5?'high':'low');
  }
  assert.equal(correlated.correlation.count,5);assert.equal(correlated.technique,'T1110');
  const parallel=await Promise.all(Array.from({length:5},()=>request('POST',
    {logData:'Failed password for fictional user',source:'192.0.2.201'})));
  assert.ok(parallel.every(r=>r.status===201));
  const parallelRows=await Promise.all(parallel.map(r=>r.json()));
  assert.equal(parallelRows.filter(r=>r.severity==='low').length,4);
  assert.equal(parallelRows.find(r=>r.severity==='high').correlation.count,5);

  const path='/'+correlated._id+'/review';
  assert.equal((await request('PATCH',{status:'Investigating',note:'Review auth events',version:0},false,path)).status,401);
  assert.equal((await request('PATCH',{status:'Resolved',note:'',version:0},true,path)).status,400);
  assert.equal((await request('PATCH',{status:'New',note:'x',version:-1},true,path)).status,400);
  const r=await request('PATCH',{status:'Investigating',note:'Review related fictional logs',version:0},true,path);
  assert.equal(r.status,200);const reviewed=await r.json();
  assert.equal(reviewed.status,'Investigating');assert.equal(reviewed.reviewVersion,1);assert.equal(reviewed.reviewHistory.length,1);
  assert.equal((await request('PATCH',{status:'Resolved',note:'Stale update',version:0},true,path)).status,409);
  const close=await request('PATCH',{status:'False positive',note:'Documented fictional test',version:1},true,path);
  assert.equal(close.status,200);assert.equal((await close.json()).reviewVersion,2);
  assert.equal((await request('PATCH',{status:'New',note:'',version:0},true,'/bad/review')).status,400);
  await stop(child);child=await start();
  const final=await (await request()).json(), retained=final.find(x=>x._id===correlated._id);
  assert.equal(retained.status,'False positive');assert.equal(retained.reviewHistory.length,2);
  assert.equal(retained.correlation.count,5);assert.equal(retained.logData,'Failed password for fictional user');

});
