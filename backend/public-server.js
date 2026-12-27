/** Hosted-only application: the same React UI and rule engine, no MongoDB or real log input. */
import express from 'express';
import { randomBytes,timingSafeEqual } from 'node:crypto';
import { readFileSync,existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { recordFromHistory,reviewInput,hostedNotes } from './utils/investigation.js';

const fixtures=JSON.parse(readFileSync(new URL('./fixtures/synthetic-events.json',import.meta.url),'utf8'));
const exercises=Object.freeze([
  {id:'auth-failure',label:'Failed authentication (repeat five times)',source:'192.0.2.210',logData:'Failed password for fictional user hosted-exercise'},
  {id:'normal-dns',label:'Routine DNS query',source:'198.51.100.210',logData:'DNS query for intranet.example'},
  {id:'blocked-phishing',label:'Reported phishing detection',source:'203.0.113.210',logData:'Phishing attempt blocked by simulated mail filter'},
  {id:'patch',label:'Routine security patch',source:'203.0.113.211',logData:'Installed security patch for CVE-2024-0001'}
]);
const cookieName='threat_guest';
const token=()=>randomBytes(24).toString('hex');
const lifetime=60*60*1000;
const seed=()=>{
  const records=[];
  for(const [i,event] of fixtures.entries())records.push(recordFromHistory(event,records,Date.UTC(2026,0,1,10,0)+event.minute*60000,'demo-'+String(i+1).padStart(2,'0')));
  return records;
};
export function createHostedApp({capacity=64,clock=Date.now,dist=fileURLToPath(new URL('../frontend/dist',import.meta.url))}={}){
  const app=express(), sessions=new Map();
  let creations=[];
  app.disable('x-powered-by');
  app.use((req,res,next)=>{
    res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',
      'Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
    next();
  });
  app.use(express.json({limit:'8kb'}));
  const findSession=req=>{
    const now=clock();
    for(const [id,s] of sessions)if(now-s.created>=lifetime)sessions.delete(id);
    const id=(req.get('cookie')||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(cookieName+'='))?.split('=')[1];
    if(!id||!/^[0-9a-f]{48}$/.test(id))return null;
    const s=sessions.get(id);
    if(!s)return null;
    sessions.delete(id);sessions.set(id,s);
    return s;
  };
  const authorized=(req,res,next)=>{
    const s=findSession(req);
    if(!s)return res.status(401).json({error:'Guest session expired; reset your workspace.'});
    const now=clock();
    s.requests=s.requests.filter(t=>now-t<60000);
    if(s.requests.length>=180)return res.status(429).json({error:'Guest request limit reached.'});
    s.requests.push(now);
    if(req.method!=='GET'){
      const provided=req.get('X-Demo-CSRF')||'';
      if(!/^[0-9a-f]{48}$/.test(provided)||!timingSafeEqual(Buffer.from(provided),Buffer.from(s.csrf)))return res.status(403).json({error:'Invalid request token'});
    }
    req.guest=s;next();
  };
  app.get('/health',(req,res)=>res.json({status:'ok',mode:'hosted-synthetic'}));
  app.get('/api/session',(req,res)=>{
    let s=findSession(req);
    if(!s){
      const now=clock();
      creations=creations.filter(t=>now-t<60000);
      if(creations.length>=120)return res.status(429).json({error:'Lab is busy; try again soon.'});
      creations.push(now);
      while(sessions.size>=capacity)sessions.delete(sessions.keys().next().value);
      const id=token();
      s={id,csrf:token(),created:now,records:seed(),requests:[],reviews:0};
      sessions.set(id,s);
      res.cookie(cookieName,id,{secure:true,httpOnly:true,sameSite:'strict',path:'/',maxAge:lifetime});
    }
    res.json({csrf:s.csrf,exercises:exercises.map(({id,label})=>({id,label})),notes:hostedNotes});
  });
  app.get('/api/alerts',authorized,(req,res)=>res.json([...req.guest.records].reverse()));
  app.post('/api/alerts',authorized,(req,res)=>{
    const body=req.body;
    if(!body||Object.keys(body).length!==1||typeof body.exercise!=='string')return res.status(400).json({error:'Choose one built-in fictional event.'});
    const exercise=exercises.find(e=>e.id===body.exercise);
    if(!exercise)return res.status(400).json({error:'Unknown fictional event.'});
    const s=req.guest;
    if(s.records.length>=100)return res.status(409).json({error:'Workspace event limit reached; reset the demo.'});
    const record=recordFromHistory(exercise,s.records,clock(),token());
    s.records.push(record);res.status(201).json(record);
  });
  app.patch('/api/alerts/:id/review',authorized,(req,res)=>{
    const parsed=reviewInput(req.body,true);
    if(!parsed||Object.keys(req.body).some(k=>!['status','note','version'].includes(k)))return res.status(400).json({error:'Use a preset review note and a valid status.'});
    const s=req.guest,record=s.records.find(r=>r._id===req.params.id);
    if(!record)return res.status(404).json({error:'Alert not found'});
    if(record.reviewVersion!==parsed.version)return res.status(409).json({error:'Review changed; refresh before editing'});
    if(s.reviews>=100)return res.status(409).json({error:'Review limit reached; reset workspace.'});
    ++s.reviews;
    record.status=parsed.status;record.reviewVersion++;
    record.reviewHistory.push({status:parsed.status,note:parsed.note,at:new Date(clock()).toISOString()});
    record.reviewHistory=record.reviewHistory.slice(-20);
    res.json(record);
  });
  app.post('/api/reset',authorized,(req,res)=>{
    const s=req.guest;sessions.delete(s.id);
    res.clearCookie(cookieName,{secure:true,httpOnly:true,sameSite:'strict',path:'/'});
    res.json({ok:true});
  });
  app.use('/api',(req,res)=>res.status(404).json({error:'API route not available in hosted mode'}));
  app.use(express.static(dist,{fallthrough:true}));
  app.get('/',(req,res)=>existsSync(dist+'/index.html')?res.sendFile(dist+'/index.html'):res.status(503).send('Build the hosted frontend first.'));
  app.use((err,req,res,next)=>res.status(err.status===413?413:err.status===400?400:500).json({error:'Request failed'}));
  return app;
}

if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
  createHostedApp().listen(Number(process.env.PORT||5000),'0.0.0.0',()=>console.log('Hosted synthetic Threat Detection API ready'));
}
