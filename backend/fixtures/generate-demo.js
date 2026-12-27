import { readFileSync,writeFileSync } from 'node:fs';
import { classifyLog,correlate,WINDOW_MS } from '../utils/alertTypes.js';
const events=JSON.parse(readFileSync(new URL('./synthetic-events.json',import.meta.url),'utf8'));
const anchor=Date.UTC(2026,0,1,10,0,0);
const results=[];
for(const [i,event] of events.entries()){
  const t=anchor+event.minute*60000,sourceKey=event.source.toLowerCase();
  let verdict=classifyLog(event.logData);
  if(verdict.ruleId!==event.expectedRule)throw Error('Fixture mismatch at event '+i);
  if(verdict.ruleId==='auth-failure')verdict=correlate(verdict,1+results.filter(x=>x.sourceKey===sourceKey&&x.ruleId==='auth-failure'&&Date.parse(x.createdAt)>=t-WINDOW_MS&&Date.parse(x.createdAt)<=t).length);
  results.push({_id:'demo-'+String(i+1).padStart(2,'0'),logData:event.logData,source:event.source,sourceKey,...verdict,status:'New',reviewVersion:0,reviewHistory:[],createdAt:new Date(t).toISOString()});
}
const output=JSON.stringify(results.reverse(),null,2)+'\n';
const target=new URL('../../frontend/src/data/demo-records.json',import.meta.url);
if(process.argv.includes('--check')){
 if(readFileSync(target,'utf8')!==output)throw Error('Demo export is stale');
 console.log('All '+events.length+' synthetic fixtures match the expected rule and reproducible export.');
}else writeFileSync(target,output);
