import {test} from 'node:test';
import assert from 'node:assert/strict';
import {newSession,sessionState,confirmPresence,freshAuth,sessionCookie,MAX_SESSION_MS,CHECK_INTERVAL_MS,WARNING_MS} from './session-policy.mjs';
const t=1000000;
test('30-minute checks, one-minute warning and no silent renewal',()=>{
 const s=newSession('test',t);
 assert.equal(sessionState(s,t+CHECK_INTERVAL_MS-WARNING_MS-1),'active');
 assert.equal(confirmPresence(s,t+1000),false);
 assert.equal(sessionState(s,t+CHECK_INTERVAL_MS-WARNING_MS),'confirm');
 assert.equal(sessionState(s,t+CHECK_INTERVAL_MS),'expired');
 assert.equal(confirmPresence(s,t+CHECK_INTERVAL_MS),false);
});
test('explicit confirmations cannot extend five-hour cap',()=>{
 const s=newSession('test',t);
 for(let i=1;i<10;i++){assert.equal(confirmPresence(s,t+i*CHECK_INTERVAL_MS-1000),true);}
 assert.equal(s.exp,t+MAX_SESSION_MS);
 assert.equal(s.checkDue,s.exp);
 assert.equal(sessionState(s,s.exp),'expired');
});
test('fresh login only and no persistent cookie',()=>{
 assert.equal(freshAuth(t/1000,t,t+1000),true);
 assert.equal(freshAuth((t-60000)/1000,t,t+1000),false);
 assert.equal(freshAuth(undefined,t,t+1000),false);
 assert.doesNotMatch(sessionCookie('id','opaque'),/max-age|expires/i);
});
