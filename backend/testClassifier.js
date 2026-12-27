import { detectAlertType } from './utils/alertTypes.js';

const testLogs = [
  'ALERT: Brute-force attack detected on SSH port',
  'WARNING: Suspicious DNS query to flagged.example',
  'ERROR: Ransomware encryption attempt blocked',
  'CRITICAL: Trojan.Generic.1234 detected',
  'Multiple failed SSH login attempts'
];

testLogs.forEach(log => {
  console.log(`"${log}" =>`, detectAlertType(log));
});