import test from 'node:test';
import assert from 'node:assert/strict';
import {createTokenGuard,validAlert} from './utils/auth.js';
const token = 'x'.repeat(32);
test('missing, incorrect and truncated tokens are rejected',()=>{
 const guard=createTokenGuard(token);
 for (const header of ['', 'Bearer wrong', 'Bearer '+token.slice(1)]) {
  const res={status(n){assert.equal(n,401);return this},json(){}};
  guard({get:()=>header},res,()=>assert.fail('must not allow'));
 }
 let allowed=false;guard({get:()=> 'Bearer '+token},{},()=>allowed=true);assert.ok(allowed);
 assert.throws(()=>createTokenGuard('short'));
});
test('invalid alert payloads rejected',()=>{
 assert.ok(validAlert({logData:'synthetic log',source:'192.0.2.1'}));
 assert.ok(!validAlert({logData:{},source:'host'}));
 assert.ok(!validAlert({logData:'x'.repeat(8193),source:'host'}));
 assert.ok(!validAlert({logData:'x',source:' '}));
});
