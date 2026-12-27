import { createHash, timingSafeEqual } from 'node:crypto';
const digest = s => createHash('sha256').update(s).digest();
export function createTokenGuard(token) {
  if (typeof token !== 'string' || token.length < 32) throw new Error('ALERT_API_TOKEN must have at least 32 characters');
  const expected = digest(token);
  return (req,res,next) => {
    const supplied = req.get('authorization') || '';
    if (!supplied.startsWith('Bearer ') || supplied.length > 1024 || !timingSafeEqual(expected,digest(supplied.slice(7)))) {
      return res.status(401).json({error:'Unauthorized'});
    }
    next();
  };
}
export function validAlert(body) {
  return body && typeof body.logData === 'string' && body.logData.trim().length > 0 &&
    body.logData.length <= 8192 && typeof body.source === 'string' &&
    body.source.trim().length > 0 && body.source.length <= 255;
}
