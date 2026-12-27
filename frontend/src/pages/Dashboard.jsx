import {useCallback,useEffect,useMemo,useState} from 'react';
import demoRecords from '../data/demo-records.json';
import AlertCard from '../components/AlertCard';
import '../App.css';

const hostedBuild=import.meta.env.VITE_HOSTED_DEMO==='1';
const api=hostedBuild?'/api/alerts':(import.meta.env.VITE_API_URL || 'http://localhost:5000').replace(/\/$/,'')+'/api/alerts';
const statuses=['New','Investigating','Resolved','False positive'];
const severityOrder={high:3,medium:2,low:1,info:0};
const stamp=v=>new Date(v).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
function knownError(code){return code===401?'Access denied. Check your operator token.':code===409?'Another review changed this record. Refresh before saving.':code===400?'Invalid input. Review the fields.':'Unable to reach the alert API.';}
async function request(token,method='GET',path='',body,signal){
  const response=await fetch(api+path,{method,credentials:'same-origin',headers:{...(hostedBuild?{'X-Demo-CSRF':token}:{Authorization:'Bearer '+token}),...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{}),signal});
  if(!response.ok){const info=hostedBuild?await response.json().catch(()=>({})):{};throw new Error(info.error||knownError(response.status));}
  return response.json();
}
function Detail({record,related,save,busy,hostedNotes}){
  const [status,setStatus]=useState(record.status||'New');
  const [note,setNote]=useState('');
  return <section className="detail panel" aria-label="Investigation details">
    <div className="panel-header"><div><p className="eyebrow">Investigation</p><h2>{record.title||record.type}</h2></div><span className={'severity '+(record.severity||'info')}>{record.severity||'info'}</span></div>
    <div className="detail-meta"><div><span>Source</span><strong className="mono">{record.source}</strong></div><div><span>Received</span><strong>{stamp(record.createdAt)}</strong></div><div><span>Rule</span><strong className="mono">{record.ruleId||'legacy'}</strong></div><div><span>Technique</span><strong>{record.technique||'Not mapped'}</strong></div></div>
    <h3>Original event</h3><pre>{record.logData}</pre>
    <h3>Detection evidence</h3><p>{record.reason||'Legacy event; no evidence metadata was recorded.'}</p>
    {record.evidence&&<p className="matched mono">{record.evidence}</p>}
    {record.technique&&<p className="small">ATT&amp;CK reference: <a href={'https://attack.mitre.org/techniques/'+record.technique+'/'} target="_blank" rel="noreferrer">{record.technique}</a> · hypothesis, not proof of compromise.</p>}
    {record.correlation?.count&&<div className="correlation"><strong>{record.correlation.count} related authentication failures</strong><p>Same source within {record.correlation.windowSeconds/60} minutes at ingestion.</p></div>}
    {related.length>0&&<><h3>Related source events <span className="small">({related.length} in loaded records)</span></h3><ol className="timeline">{related.slice(0,6).map(item=><li key={item._id}><time>{stamp(item.createdAt)}</time><span>{item.title||item.type}</span></li>)}</ol></>}
    <form onSubmit={e=>{e.preventDefault();save(record,status,note);}} className="review-form">
      <h3>Analyst review</h3><label>Status<select value={status} onChange={e=>setStatus(e.target.value)}>{statuses.map(s=><option key={s}>{s}</option>)}</select></label>
      <label>Review note{hostedNotes?<select value={note} onChange={e=>setNote(e.target.value)} required={['Resolved','False positive'].includes(status)}>{hostedNotes.map(n=><option key={n} value={n}>{n||'Select a fictional note'}</option>)}</select>:<textarea value={note} onChange={e=>setNote(e.target.value)} maxLength={1000} required={['Resolved','False positive'].includes(status)} placeholder="Record evidence and disposition; omit personal data." rows={3}/>}</label>
      <button className="primary" disabled={busy}>Save review</button>
    </form>
    {record.reviewHistory?.length>0&&<><h3>Review history</h3><ol className="timeline">{[...record.reviewHistory].reverse().map((item,i)=><li key={i}><time>{stamp(item.at)}</time><span><strong>{item.status}</strong> {item.note&&'— '+item.note}</span></li>)}</ol></>}
  </section>;
}
function Workspace({token=null,exit,hostedInfo=null}){
  const hosted=Boolean(hostedInfo);
  const live=Boolean(token);
  const [records,setRecords]=useState(live?[]:structuredClone(demoRecords));
  const [selected,setSelected]=useState(live?null:'demo-10');
  const [severity,setSeverity]=useState('all'),[statusFilter,setStatusFilter]=useState('all'),[query,setQuery]=useState('');
  const [order,setOrder]=useState('risk'),[busy,setBusy]=useState(false),[error,setError]=useState('');
  const [logData,setLogData]=useState(''),[source,setSource]=useState('');
  const [exercise,setExercise]=useState(hostedInfo?.exercises[0]?.id||'');
  const [loaded,setLoaded]=useState(!live);
  const load=useCallback(async(signal)=>{
    if(!token)return;
    setError('');
    try{const data=await request(token,'GET','',undefined,signal);if(!signal?.aborted){setRecords(data);setLoaded(true);}}
    catch(e){if(!signal?.aborted)setError(e.message);}
  },[token]);
  useEffect(()=>{if(!live)return;const controller=new AbortController();load(controller.signal);return()=>controller.abort();},[live,load]);
  const counts=useMemo(()=>({total:records.length,high:records.filter(r=>r.severity==='high').length,review:records.filter(r=>r.status==='Investigating').length,untriaged:records.filter(r=>r.status==='New'&&r.severity!=='info').length}),[records]);
  const visible=useMemo(()=>records.filter(r=>(severity==='all'||(r.severity||'info')===severity)&&(statusFilter==='all'||r.status===statusFilter)&&[r.source,r.logData,r.title,r.ruleId,r.technique].some(v=>String(v||'').toLowerCase().includes(query.toLowerCase()))).sort((a,b)=>(order==='risk'?(severityOrder[b.severity]||0)-(severityOrder[a.severity]||0):0)||new Date(b.createdAt)-new Date(a.createdAt)),[records,severity,statusFilter,query,order]);
  const active=visible.find(r=>r._id===selected)||visible[0];
  const related=active?records.filter(r=>r._id!==active._id&&String(r.sourceKey||r.source).toLowerCase()===String(active.sourceKey||active.source).toLowerCase()).sort((a,b)=>new Date(b.createdAt)-new Date(a.createdAt)):[];
  async function ingest(e){e.preventDefault();setBusy(true);setError('');try{const record=await request(token,'POST','',hosted?{exercise}:{logData,source});setRecords(old=>[record,...old].slice(0,100));setSelected(record._id);setSeverity('all');setStatusFilter('all');setQuery('');setSource('');setLogData('');}catch(err){setError(err.message);}finally{setBusy(false);}}
  async function save(record,status,note){
    if(['Resolved','False positive'].includes(status)&&!note.trim()){setError('A disposition requires a review note.');return;}
    setBusy(true);setError('');
    try{
      const version=record.reviewVersion||0;
      const updated=live?await request(token,'PATCH','/'+record._id+'/review',{status,note,version}):{...record,status,reviewVersion:version+1,reviewHistory:[...(record.reviewHistory||[]),{status,note:note.trim(),at:new Date().toISOString()}].slice(-20)};
      setRecords(old=>old.map(r=>r._id===updated._id?updated:r));setSelected(updated._id);
    }catch(err){setError(err.message);}finally{setBusy(false);}
  }
  return <div className="shell">
    <aside className="sidebar"><div className="brand"><span className="brand-mark">T</span><div>Threat<br/><strong>Detection Lab</strong></div></div>
      <p className="side-label">Workspace</p><div className="side-active">▤ &nbsp; Alert queue</div>
      <button className="side-btn" onClick={()=>{setSeverity('high');setStatusFilter('all');setQuery('');}}>High severity</button>
      <button className="side-btn" onClick={()=>{setStatusFilter('Investigating');setSeverity('all');setQuery('');}}>Investigating</button>
      <button className="side-btn" onClick={()=>{setSeverity('all');setStatusFilter('all');setQuery('');}}>All events</button>
      <div className="sidebar-foot"><span className={'dot '+(live?'':'demo-dot')}/>{hosted?(loaded?'Hosted API':'API connection pending'):live?(loaded?'Authenticated API':'API connection pending'):'Synthetic demo'}<p>{hosted?'Private guest workspace · fictional logs':live?'Local operator session':'No live logs or real user data'}</p><button className="side-exit" onClick={exit}>{hosted?'Reset workspace':live?'Lock & return to demo':'Connect local API'}</button></div>
    </aside>
    <main className="main">
      <header className="topline"><div><p className="eyebrow">Security operations / Alert queue</p><h1>Threat investigation</h1><p className="subtle">{hosted?'Fictional logs · server-side detection · isolated session (expires after one hour or on restart)':live?'Latest 100 persisted records · single local operator':'16 fictional events · reproducible rule-based demo · reviews reset on reload'}</p></div><div className="header-actions"><span className="mode">{hosted?'HOSTED LAB':live?'LIVE LOCAL':'DEMO DATA'}</span>{live?<button className="secondary" onClick={()=>load()} disabled={busy}>Refresh</button>:<button className="secondary" onClick={()=>{setRecords(structuredClone(demoRecords));setSelected('demo-10');setSeverity('all');setStatusFilter('all');setQuery('');setError('');}}>Reset demo</button>}</div></header>
      <section className="metrics" aria-label="Loaded queue summary">{[['Events loaded',counts.total,'All records'],['High severity',counts.high,'Rule-based priorities'],['Needs review',counts.untriaged,'Matched, new alerts'],['Investigating',counts.review,'Analyst status']].map(([label,value,hint])=><div className="metric" key={label}><span>{label}</span><strong>{value}</strong><small>{hint}</small></div>)}</section>
      {error&&<p className="error" role="alert">{error}</p>}
      {live&&<details className="panel ingest" open={hosted||undefined}><summary>{hosted?'Ingest a fictional log':'Ingest an authorized log'}</summary><form onSubmit={ingest}>{hosted?<label>Built-in event<select value={exercise} onChange={e=>setExercise(e.target.value)}>{hostedInfo.exercises.map(x=><option key={x.id} value={x.id}>{x.label}</option>)}</select></label>:<><label>Source identifier<input value={source} onChange={e=>setSource(e.target.value)} maxLength={255} required placeholder="192.0.2.45"/></label><label>Log message<textarea rows={2} value={logData} onChange={e=>setLogData(e.target.value)} maxLength={8192} required placeholder="Enter a synthetic or authorized event"/></label></>}<button className="primary" disabled={busy||!loaded}>Submit event</button></form></details>}
      <div className="workbench">
        <section className="panel queue"><div className="panel-header"><div><p className="eyebrow">Event triage</p><h2>Alert queue</h2></div><span className="small">{visible.length} of {records.length}</span></div>
          <div className="filters"><label>Search<input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Source, event, rule…"/></label><div className="filter-row"><label>Severity<select value={severity} onChange={e=>setSeverity(e.target.value)}><option value="all">All severities</option>{['high','medium','low','info'].map(s=><option key={s}>{s}</option>)}</select></label><label>Status<select value={statusFilter} onChange={e=>setStatusFilter(e.target.value)}><option value="all">All statuses</option>{statuses.map(s=><option key={s}>{s}</option>)}</select></label><label>Order<select value={order} onChange={e=>setOrder(e.target.value)}><option value="risk">Priority</option><option value="time">Newest first</option></select></label></div></div>
          <div className="records">{visible.length?visible.map(r=><AlertCard key={r._id} alert={r} selected={active?._id===r._id} onSelect={()=>setSelected(r._id)}/>):<p className="empty">{loaded?'No matching records.':'Loading authenticated alerts…'}</p>}</div>
        </section>
        {active?<Detail key={active._id+':'+(active.reviewVersion||0)} record={active} related={related} save={save} busy={busy} hostedNotes={hostedInfo?.notes}/>:<section className="panel detail"><h2>Investigation</h2><p className="subtle">Select an event to review its evidence.</p></section>}
      </div><footer>Educational SOC lab · Evidence-based rule matching, not an automated blocking system.</footer>
    </main>
  </div>;
}
function LocalDashboard(){
 const [mode,setMode]=useState('demo'),[token,setToken]=useState(''),[draft,setDraft]=useState('');
 if(mode==='connect')return <main className="connect"><div className="connect-card panel"><p className="eyebrow">Threat Detection Lab</p><h1>Connect local API</h1><p>Use the operator token configured on your authorized backend. The token stays in memory and is not saved by the dashboard.</p><form onSubmit={e=>{e.preventDefault();setToken(draft);setDraft('');setMode('live');}}><label>API token<input type="password" autoComplete="off" required value={draft} onChange={e=>setDraft(e.target.value)} /></label><button className="primary">Connect</button><button className="secondary" type="button" onClick={()=>{setDraft('');setMode('demo');}}>Return to demo</button></form></div></main>;
 return <Workspace key={mode} token={mode==='live'?token:null} exit={()=>{setToken('');setMode(mode==='demo'?'connect':'demo');}}/>;
}

function HostedDashboard(){
 const [info,setInfo]=useState(null),[error,setError]=useState('');
 useEffect(()=>{
  const controller=new AbortController();
  fetch('/api/session',{credentials:'same-origin',signal:controller.signal}).then(async r=>{if(!r.ok)throw Error('Hosted lab is busy. Reload to try again.');return r.json();}).then(setInfo).catch(e=>{if(!controller.signal.aborted)setError(e.message);});
  return()=>controller.abort();
 },[]);
 async function reset(){
  try{await fetch('/api/reset',{method:'POST',credentials:'same-origin',headers:{'X-Demo-CSRF':info.csrf}});}finally{window.location.reload();}
 }
 if(!info)return <main className="connect"><div className="connect-card panel"><h1>Threat investigation</h1><p>{error||'Opening your isolated fictional workspace…'}</p>{error&&<button className="secondary" onClick={()=>window.location.reload()}>Retry</button>}</div></main>;
 return <Workspace token={info.csrf} hostedInfo={info} exit={reset}/>;
}
export default function Dashboard(){return hostedBuild?<HostedDashboard/>:<LocalDashboard/>;}
