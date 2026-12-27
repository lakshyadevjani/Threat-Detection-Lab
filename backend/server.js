import express from 'express';
import cors from 'cors';
import mongoose from 'mongoose';
import dotenv from 'dotenv';
import alertRoutes from './routes/alertRoutes.js';
import { createTokenGuard } from './utils/auth.js';
dotenv.config();
const app = express();
const port = Number(process.env.PORT || 5000);
const origin = process.env.FRONTEND_ORIGIN || 'http://localhost:5173';
if (!process.env.MONGO_URI) throw new Error('MONGO_URI is required');
const guard = createTokenGuard(process.env.ALERT_API_TOKEN);
app.disable('x-powered-by');
app.use(cors({origin, methods:['GET','POST','PATCH'], allowedHeaders:['Authorization','Content-Type']}));
app.use(express.json({limit:'16kb'}));
app.use((req,res,next) => {
  res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY'});
  next();
});
app.use('/api/alerts', guard, alertRoutes);
app.use((err,req,res,next) => {
  console.error('Request failed');
  res.status(err.status === 413 ? 413 : err.status === 400 ? 400 : 500).json({error:'Request failed'});
});
try { await mongoose.connect(process.env.MONGO_URI); }
catch { console.error('Unable to connect to the configured database'); process.exit(1); }
app.listen(port, process.env.HOST || '127.0.0.1', () => console.log('Alert API listening on port',port));
