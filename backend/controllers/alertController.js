import mongoose from 'mongoose';
import Alert from '../models/Alert.js';
import { classifyLog, correlate, WINDOW_MS } from '../utils/alertTypes.js';
import { validAlert } from '../utils/auth.js';
const statuses = new Set(['New','Investigating','Resolved','False positive']);
export const createAlert = async (req,res) => {
  if (!validAlert(req.body)) return res.status(400).json({error:'Invalid alert payload'});
  try {
    const logData=req.body.logData.trim(), source=req.body.source.trim(), sourceKey=source.toLowerCase();
    let classification=classifyLog(logData);
    if (classification.ruleId==='auth-failure') {
      const now=new Date();
      const previous=await Alert.countDocuments({sourceKey,ruleId:'auth-failure',createdAt:{$gte:new Date(now.getTime()-WINDOW_MS),$lte:now}});
      classification=correlate(classification,previous+1);
    }
    const alert=await Alert.create({logData,source,sourceKey,...classification,status:'New'});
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
  const {status,note,version}=req.body || {};
  if(!statuses.has(status)||typeof note!=='string'||note.length>1000||!Number.isSafeInteger(version)||version<0)
    return res.status(400).json({error:'Invalid review payload'});
  if (['Resolved','False positive'].includes(status)&&!note.trim()) return res.status(400).json({error:'A disposition requires a review note'});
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
