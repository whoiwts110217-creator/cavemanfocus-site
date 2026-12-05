export const MAX_SESSION_MS=5*60*60*1000;
export const CHECK_INTERVAL_MS=30*60*1000;
export const WARNING_MS=60*1000;
export const IDLE_MS=5*60*1000;
export function newSession(sub,now=Date.now()){return {sub,exp:now+MAX_SESSION_MS,checkDue:now+CHECK_INTERVAL_MS,lastActivity:now};}
export function sessionState(s,now=Date.now()){if(!s||now>=s.exp||now>=s.checkDue||now>=s.lastActivity+IDLE_MS)return 'expired';if(now>=s.exp-WARNING_MS)return 'ending';return now>=s.checkDue-WARNING_MS?'confirm':'active';}
export function recordActivity(s,now=Date.now()){if(sessionState(s,now)==='expired')return false;s.lastActivity=now;return true;}
export function confirmPresence(s,now=Date.now()){if(sessionState(s,now)!=='confirm')return false;s.checkDue=Math.min(s.exp,s.checkDue+CHECK_INTERVAL_MS);s.lastActivity=now;return true;}
export function freshAuth(authTime,started,now=Date.now()){return Number.isFinite(authTime)&&authTime*1000>=started-5000&&authTime*1000<=now+5000;}
export function sessionCookie(name,value){return name+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax';}
