export const MAX_SESSION_MS=5*60*60*1000;
export const CHECK_INTERVAL_MS=30*60*1000;
export const WARNING_MS=60*1000;
export function newSession(sub,now=Date.now()){
 return {sub,exp:now+MAX_SESSION_MS,checkDue:now+CHECK_INTERVAL_MS};
}
export function sessionState(s,now=Date.now()){
 if(!s||now>=s.exp||now>=s.checkDue)return 'expired';
 return now>=s.checkDue-WARNING_MS?'confirm':'active';
}
export function confirmPresence(s,now=Date.now()){
 if(sessionState(s,now)!=='confirm')return false;
 s.checkDue=Math.min(s.exp,s.checkDue+CHECK_INTERVAL_MS);
 return true;
}
export function freshAuth(authTime,started,now=Date.now()){
 return Number.isFinite(authTime)&&authTime*1000>=started-5000&&authTime*1000<=now+5000;
}
export function sessionCookie(name,value){return name+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax';}
