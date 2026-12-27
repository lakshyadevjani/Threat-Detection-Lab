import mongoose from 'mongoose';
const review = new mongoose.Schema({
  status: {type:String,enum:['New','Investigating','Resolved','False positive'],required:true},
  note:{type:String,maxlength:1000,default:''},
  at:{type:Date,required:true}
},{_id:false});
const AlertSchema = new mongoose.Schema({
  logData: {type:String,required:true,index:true},
  source: {type:String,required:true,index:true},
  sourceKey: {type:String,index:true},
  type: {type:String,enum:['Malware','Intrusion','PolicyViolation','Exploit','Other'],default:'Other'},
  severity: {type:String,enum:['info','low','medium','high'],default:'info'},
  status: {type:String,enum:['New','Investigating','Resolved','False positive'],default:'New'},
  ruleId: {type:String,default:'legacy'},
  title: {type:String,default:'Legacy alert'},
  reason: {type:String,default:'Created before evidence-based rules were introduced.'},
  evidence: {type:String,default:''},
  technique: {type:String,default:null},
  correlation: {count:Number,windowSeconds:Number},
  reviewVersion:{type:Number,default:0},
  reviewHistory:{type:[review],default:[]},
  confidence:{type:Number,min:0,max:1}
},{timestamps:true});
AlertSchema.index({sourceKey:1,ruleId:1,createdAt:-1});
AlertSchema.index({createdAt:-1});
export default mongoose.model('Alert',AlertSchema);
