import test from 'node:test';
import assert from 'node:assert/strict';
import {classifyLog,detectAlertType,correlate,AUTH_THRESHOLD} from './alertTypes.js';
test('normal networking and patch activity do not trigger rules',()=>{
 for(const s of ['SSH session opened successfully','DNS query for intranet.example','FTP file transfer completed','Installed security patch for CVE-2024-0001','No malware detected','Malware scan completed','User read ransomware training notes','Normal DNS query not suspicious'])
  assert.equal(classifyLog(s).ruleId,'unclassified',s);
});
test('explicit detection evidence is classified and bounded',()=>{
 const cases=[['synthetic malware event','Malware','malware-detection'],['Trojan.Generic.1234 detected','Malware','malware-detection'],['Ransomware encryption attempt blocked','Malware','ransomware-encryption'],['Failed password for invalid user','Intrusion','auth-failure'],['Brute-force attack detected on SSH port','Intrusion','brute-force-reported'],['Suspicious DNS query to blocked.example','PolicyViolation','suspicious-dns'],['Phishing attempt blocked','PolicyViolation','phishing-report'],['Exploit attempt blocked','Exploit','exploit-attempt']];
 for(const [input,type,id] of cases){const r=classifyLog(input);assert.equal(r.type,type);assert.equal(r.ruleId,id);assert.ok(r.evidence.length>0&&r.evidence.length<=180);assert.equal(detectAlertType(input),type);}
});
test('single failures do not claim brute force; threshold retains evidence',()=>{
 const c=classifyLog('Failed password for fictional-user');
 assert.equal(c.technique,null);assert.equal(c.severity,'low');assert.deepEqual(correlate(c,AUTH_THRESHOLD-1),c);
 const r=correlate(c,AUTH_THRESHOLD);assert.equal(r.technique,'T1110');assert.equal(r.severity,'high');assert.equal(r.correlation.count,5);assert.equal(r.correlation.windowSeconds,300);assert.equal(r.evidence,c.evidence);
 assert.equal(correlate(classifyLog('DNS query example'),99).severity,'info');
});
test('unknown and malformed inputs fail without false attack claims',()=>{
 for(const s of ['',null,{},'unrecognized event'])assert.equal(classifyLog(s).type,'Other');
});
