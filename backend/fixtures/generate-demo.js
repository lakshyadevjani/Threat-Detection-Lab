import { readFileSync,writeFileSync } from 'node:fs';
import { recordFromHistory } from '../utils/investigation.js';
const events=JSON.parse(readFileSync(new URL('./synthetic-events.json',import.meta.url),'utf8'));
const anchor=Date.UTC(2026,0,1,10,0,0);
const results=[];
for(const [i,event] of events.entries()){
  const t=anchor+event.minute*60000;
  const record=recordFromHistory(event,results,t,'demo-'+String(i+1).padStart(2,'0'));
  if(record.ruleId!==event.expectedRule)throw Error('Fixture mismatch at event '+i);
  results.push(record);
}
const output=JSON.stringify(results.reverse(),null,2)+'\n';
const target=new URL('../../frontend/src/data/demo-records.json',import.meta.url);
if(process.argv.includes('--check')){
 if(readFileSync(target,'utf8')!==output)throw Error('Demo export is stale');
 console.log('All '+events.length+' synthetic fixtures match the expected rule and reproducible export.');
}else writeFileSync(target,output);
