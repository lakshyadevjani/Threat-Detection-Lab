/** Shared record construction and review validation, independent of storage backend. */
import { classifyLog, correlate, WINDOW_MS } from './alertTypes.js';
export const statuses = new Set(['New','Investigating','Resolved','False positive']);
export const hostedNotes = Object.freeze(['','Review fictional evidence','Verify authorized maintenance','Fictional exercise investigated','Authorized activity in fictional exercise']);
export const sourceKeyFor = source => source.trim().toLowerCase();
export function recordFields(logData,source,classification,previous=0){
  return {logData:logData.trim(),source:source.trim(),sourceKey:sourceKeyFor(source),
    ...correlate(classification,previous+1),status:'New'};
}
export function recordFromHistory(input,history,at,id){
  const classification=classifyLog(input.logData);
  const key=sourceKeyFor(input.source);
  const previous=classification.ruleId==='auth-failure'?history.filter(r=>r.sourceKey===key&&r.ruleId==='auth-failure'&&Date.parse(r.createdAt)>=at-WINDOW_MS&&Date.parse(r.createdAt)<=at).length:0;
  return {_id:id,...recordFields(input.logData,input.source,classification,previous),reviewVersion:0,reviewHistory:[],createdAt:new Date(at).toISOString()};
}
export function reviewInput(body,hosted=false){
  const {status,note,version}=body||{};
  if(!statuses.has(status)||typeof note!=='string'||note.length>1000||!Number.isSafeInteger(version)||version<0)return null;
  const clean=note.trim();
  if(hosted&&!hostedNotes.includes(clean)||['Resolved','False positive'].includes(status)&&!clean)return null;
  return {status,note:clean,version};
}
