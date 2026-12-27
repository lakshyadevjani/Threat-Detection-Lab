import mongoose from 'mongoose';
import Alert from '../models/Alert.js';
import { classifyLog, WINDOW_MS } from '../utils/alertTypes.js';
import { validAlert } from '../utils/auth.js';
import { recordFields, reviewInput, sourceKeyFor } from '../utils/investigation.js';
// Single API process serializes failure count + insert; database remains private.
let authQueue=Promise.resolve();
function serializeAuth(task){const next=authQueue.then(task);authQueue=next.catch(()=>{});return next;}
export const createAlert = async (req,res) => {
  if (!validAlert(req.body)) return res.status(400).json({error:'Invalid alert payload'});
  try {
    const logData=req.body.logData.trim(), source=req.body.source.trim(), sourceKey=sourceKeyFor(source);
    const classification=classifyLog(logData);
    const persist=async()=>{
      const now=new Date();
      const previous=classification.ruleId==='auth-failure'?await Alert.countDocuments({sourceKey,ruleId:'auth-failure',createdAt:{$gte:new Date(now.getTime()-WINDOW_MS),$lte:now}}):0;
      return Alert.create({...recordFields(logData,source,classification,previous),createdAt:now,updatedAt:now});
    };
    const alert=classification.ruleId==='auth-failure'?await serializeAuth(persist):await persist();
    res.status(201).json(alert);
  } catch {
    res.status(500).json({error:'Unable to save alert'});
  }
};
export const getAlerts = async (req,res) => {
  try {res.json(await Alert.find().sort({createdAt:-1,_id:-1}).limit(100));}
  catch {res.status(500).json({error:'Unable to retrieve alerts'});}
};
export const reviewAlert=async(req,res)=>{
  const {id}=req.params;
  if (!mongoose.isObjectIdOrHexString(id)) return res.status(400).json({error:'Invalid alert ID'});
  const input=reviewInput(req.body);
  if(!input)return res.status(400).json({error:'Invalid review payload or missing disposition note'});
  const {status,note,version}=input;
  try {
    const versionMatch=version===0?{$or:[{reviewVersion:0},{reviewVersion:{$exists:false}}]}:{reviewVersion:version};
    const result=await Alert.findOneAndUpdate({_id:id,...versionMatch},
      {$set:{status},$inc:{reviewVersion:1},$push:{reviewHistory:{$each:[{status,note:note.trim(),at:new Date()}],$slice:-20}}},
      {returnDocument:'after',runValidators:true});
    if(result)return res.json(result);
    if(await Alert.exists({_id:id}))return res.status(409).json({error:'Review changed; refresh before editing'});
    return res.status(404).json({error:'Alert not found'});
  } catch {res.status(500).json({error:'Unable to save review'});}
};
