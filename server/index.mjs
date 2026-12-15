import {createServer} from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,createHash,scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';

const derive=promisify(scrypt), MAX=20*1024*1024, TTL=7*86400000, HISTORY_LIMIT=5;
const hash=s=>createHash('sha256').update(s).digest('hex');
const staticFiles=new Map([['/','index.html'],['/index.html','index.html'],['/sw.js','sw.js'],['/manifest.webmanifest','manifest.webmanifest'],['/icon-192.png','icon-192.png'],['/icon-512.png','icon-512.png']]);
const types={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',webmanifest:'application/manifest+json',png:'image/png'};
class HttpError extends Error{constructor(status,message){super(message);this.status=status}}
function fail(status,message){throw new HttpError(status,message)}
function send(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data))}
async function body(req,limit=4096){
 if(!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type']||''))fail(415,'json_required');
 if(Number(req.headers['content-length'])>limit){req.resume();fail(413,'too_large')}
 const chunks=[];let length=0;
 for await(const chunk of req){length+=chunk.length;if(length>limit)fail(413,'too_large');chunks.push(chunk)}
 try{const value=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(!value||typeof value!=='object'||Array.isArray(value))throw Error();return value}catch{fail(400,'invalid_json')}
}
function credentials(v){const username=typeof v.username==='string'?v.username.trim().toLowerCase():'';if(!/^[a-z0-9][a-z0-9_.-]{2,39}$/.test(username)||typeof v.password!=='string'||v.password.length<12||v.password.length>128)fail(400,'invalid_credentials');return {username,password:v.password}}
function envelope(v){return v&&v.format==='rajaa-aes-gcm-v1'&&typeof v.salt==='string'&&/^[A-Za-z0-9+/]{22}==$/.test(v.salt)&&typeof v.iv==='string'&&/^[A-Za-z0-9+/]{16}$/.test(v.iv)&&typeof v.ciphertext==='string'&&v.ciphertext.length>=24&&v.ciphertext.length<=MAX-1024&&v.ciphertext.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(v.ciphertext)}
export function createRajaaServer({dbPath='rajaa.sqlite',origin='http://localhost:8080',registration=false,root=resolve(fileURLToPath(new URL('..',import.meta.url)))}={}){
 const publicOrigin=new URL(origin);if(publicOrigin.origin!==origin||!['https:','http:'].includes(publicOrigin.protocol)||publicOrigin.protocol==='http:'&&!['localhost','127.0.0.1','[::1]'].includes(publicOrigin.hostname))throw Error('PUBLIC_ORIGIN must be HTTPS or local loopback');
 const secure=publicOrigin.protocol==='https:',db=new DatabaseSync(dbPath);
 db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE NOT NULL,salt TEXT NOT NULL,password_hash TEXT NOT NULL); CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires); CREATE TABLE IF NOT EXISTS snapshots(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,revision INTEGER NOT NULL,payload TEXT NOT NULL,updated TEXT NOT NULL); CREATE TABLE IF NOT EXISTS snapshot_history(user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,revision INTEGER NOT NULL,payload TEXT NOT NULL,updated TEXT NOT NULL,PRIMARY KEY(user_id,revision));');
 db.exec("CREATE TABLE IF NOT EXISTS teams(id TEXT PRIMARY KEY,name TEXT NOT NULL,created TEXT NOT NULL); CREATE TABLE IF NOT EXISTS team_members(team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,role TEXT NOT NULL CHECK(role IN ('owner','editor','viewer')),state TEXT NOT NULL CHECK(state IN ('pending','active')),PRIMARY KEY(team_id,user_id)); CREATE INDEX IF NOT EXISTS team_members_user ON team_members(user_id,state);");
 const attempts=new Map();let activeAuth=0;
 function rate(req){const now=Date.now(),key=req.socket.remoteAddress||'unknown';for(const [k,v] of attempts)if(v.until<=now)attempts.delete(k);const v=attempts.get(key)||{count:0,until:now+60000};if(v.count>=12||activeAuth>=4||(!attempts.has(key)&&attempts.size>=10000))fail(429,'rate_limited');v.count++;attempts.set(key,v)}
 function cookie(res,token,age){res.setHeader('Set-Cookie','rajaa_session='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+age+(secure?'; Secure':''))}
 function tokenOf(req){return (req.headers.cookie||'').match(/(?:^|;\s*)rajaa_session=([a-f0-9]{64})(?:;|$)/)?.[1]}
 function session(req){const token=tokenOf(req);return token?db.prepare('SELECT users.id,users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires>?').get(hash(token),Date.now()):undefined}
 function startSession(req,res,id){const old=tokenOf(req);if(old)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash(old));db.prepare('DELETE FROM sessions WHERE expires<=?').run(Date.now());const token=randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(token),id,Date.now()+TTL);cookie(res,token,TTL/1000)}
 function user(req){const u=session(req);if(!u)fail(401,'login_required');return u}
 const server=createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');
  try{
   const path=new URL(req.url,'http://localhost').pathname,method=req.method;
   if(!path.startsWith('/api/')){
    if(!['GET','HEAD'].includes(method)||!staticFiles.has(path))return send(res,404,{error:'not_found'});
    const file=staticFiles.get(path),bytes=await readFile(resolve(root,file));res.writeHead(200,{'Content-Type':types[file.split('.').at(-1)],'Cache-Control':'no-cache'});return res.end(method==='HEAD'?undefined:bytes)
   }
   if(!['GET','POST','PUT'].includes(method))fail(405,'method_not_allowed');
   if(method!=='GET'&&req.headers.origin!==origin)fail(403,'origin_rejected');
   if(path==='/api/status'&&method==='GET')return send(res,200,{cloud:true,registration,username:session(req)?.username||null,maxBytes:MAX});
   if((path==='/api/register'||path==='/api/login')&&method==='POST'){
    if(path==='/api/register'&&!registration)fail(403,'registration_disabled');
    rate(req);activeAuth++;
    try{
     const {username,password}=credentials(await body(req));
     if(path==='/api/register'){
      const salt=randomBytes(16).toString('hex'),key=await derive(password,salt,64),id=randomBytes(16).toString('hex');
      try{db.prepare('INSERT INTO users VALUES(?,?,?,?)').run(id,username,salt,key.toString('hex'))}catch(e){if(String(e.message).includes('UNIQUE'))fail(409,'username_taken');throw e}
      startSession(req,res,id);return send(res,201,{username})
     }
     const row=db.prepare('SELECT * FROM users WHERE username=?').get(username),key=await derive(password,row?.salt||'00000000000000000000000000000000',64);
     if(!row||!timingSafeEqual(key,Buffer.from(row.password_hash,'hex')))fail(401,'invalid_login');
     startSession(req,res,row.id);return send(res,200,{username})
    }finally{activeAuth--}
   }
   if(path==='/api/logout'&&method==='POST'){const token=tokenOf(req);if(token)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash(token));cookie(res,'',0);return send(res,200,{ok:true})}
   if(path==='/api/sessions/revoke-others'&&method==='POST'){
    const u=user(req);rate(req);activeAuth++;
    try{
     const v=await body(req);if(v.expectedUsername!==u.username)fail(409,'account_changed');
     const {password}=credentials({username:u.username,password:v.password});
     const row=db.prepare('SELECT salt,password_hash FROM users WHERE id=?').get(u.id),token=tokenOf(req),key=await derive(password,row.salt,64);
     if(!timingSafeEqual(key,Buffer.from(row.password_hash,'hex')))fail(401,'invalid_login');
     if(session(req)?.id!==u.id)fail(401,'login_required');
     const revoked=db.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').run(u.id,hash(token)).changes;
     return send(res,200,{revoked:Number(revoked)});
    }finally{activeAuth--}
   }
   if(path==='/api/teams'&&method==='GET'){
    const u=user(req),items=db.prepare('SELECT t.id,t.name,t.created,m.role,m.state FROM teams t JOIN team_members m ON t.id=m.team_id WHERE m.user_id=? ORDER BY t.created DESC,t.id').all(u.id);
    return send(res,200,{username:u.username,items});
   }
   if(path==='/api/teams'&&method==='POST'){
    const u=user(req),v=await body(req);
    if(session(req)?.id!==u.id)fail(401,'login_required');
    if(v.expectedUsername!==u.username)fail(409,'account_changed');
    const name=typeof v.name==='string'?v.name.trim():'';
    if(!name||name.length>100)fail(400,'invalid_team');
    const count=db.prepare("SELECT count(*) AS n FROM team_members WHERE user_id=? AND role='owner'").get(u.id).n;
    if(count>=20)fail(409,'team_limit');
    const id=randomBytes(16).toString('hex'),created=new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');try{db.prepare('INSERT INTO teams VALUES(?,?,?)').run(id,name,created);db.prepare("INSERT INTO team_members VALUES(?,?,'owner','active')").run(id,u.id);db.exec('COMMIT')}catch(e){db.exec('ROLLBACK');throw e}
    return send(res,201,{id,name,role:'owner',state:'active'});
   }
   const teamMatch=path.match(/^\/api\/teams\/([a-f0-9]{32})(?:\/(invite|accept|decline|role|remove|leave))?$/);
   if(teamMatch){
    const u=user(req),id=teamMatch[1],action=teamMatch[2],membership=()=>db.prepare('SELECT role,state FROM team_members WHERE team_id=? AND user_id=?').get(id,u.id);
    const mine=membership();if(!mine)fail(404,'team_not_found');
    if(!action&&method==='GET'){
     if(mine.state!=='active')fail(403,'team_forbidden');
     const team=db.prepare('SELECT id,name,created FROM teams WHERE id=?').get(id);
     const members=db.prepare("SELECT u.username,m.role,m.state FROM team_members m JOIN users u ON u.id=m.user_id WHERE m.team_id=? AND (m.state='active' OR ?='owner') ORDER BY m.role,u.username").all(id,mine.role);
     return send(res,200,{username:u.username,...team,role:mine.role,members});
    }
    if(action&&method==='POST'){
     const v=await body(req);if(session(req)?.id!==u.id)fail(401,'login_required');
     if(v.expectedUsername!==u.username)fail(409,'account_changed');
     const now=membership();if(!now)fail(404,'team_not_found');
     if(action==='accept'||action==='decline'){
      if(now.state!=='pending')fail(409,'invalid_membership');
      if(action==='accept')db.prepare("UPDATE team_members SET state='active' WHERE team_id=? AND user_id=? AND state='pending'").run(id,u.id);
      else db.prepare('DELETE FROM team_members WHERE team_id=? AND user_id=?').run(id,u.id);
      return send(res,200,{ok:true});
     }
     if(action==='leave'){
      if(now.state!=='active'||now.role==='owner')fail(403,'team_forbidden');
      db.prepare('DELETE FROM team_members WHERE team_id=? AND user_id=?').run(id,u.id);return send(res,200,{ok:true});
     }
     if(now.state!=='active'||now.role!=='owner')fail(403,'team_forbidden');
     const username=typeof v.username==='string'?v.username.trim().toLowerCase():'';
     if(!/^[a-z0-9][a-z0-9_.-]{2,39}$/.test(username))fail(400,'invalid_member');
     const target=db.prepare('SELECT id FROM users WHERE username=?').get(username);if(!target)fail(404,'member_not_found');
     const targetMember=db.prepare('SELECT role,state FROM team_members WHERE team_id=? AND user_id=?').get(id,target.id);
     if(targetMember?.role==='owner')fail(403,'team_forbidden');
     if(action==='invite'||action==='role'){
      if(!['editor','viewer'].includes(v.role))fail(400,'invalid_member');
     }
     if(action==='invite'){
      if(targetMember)fail(409,'member_exists');
      if(db.prepare('SELECT count(*) AS n FROM team_members WHERE team_id=?').get(id).n>=50)fail(409,'team_limit');
      db.prepare("INSERT INTO team_members VALUES(?,?,?,'pending')").run(id,target.id,v.role);
     }else if(action==='role'){
      if(!targetMember)fail(404,'member_not_found');
      db.prepare('UPDATE team_members SET role=? WHERE team_id=? AND user_id=?').run(v.role,id,target.id);
     }else if(action==='remove'){
      if(!targetMember)fail(404,'member_not_found');
      db.prepare('DELETE FROM team_members WHERE team_id=? AND user_id=?').run(id,target.id);
     }
     return send(res,200,{ok:true});
    }
    fail(405,'method_not_allowed');
   }
   if(path==='/api/snapshot/history'&&method==='GET'){
    const u=user(req),items=db.prepare('SELECT revision,updated FROM snapshot_history WHERE user_id=? ORDER BY revision DESC LIMIT ?').all(u.id,HISTORY_LIMIT);
    return send(res,200,{username:u.username,items,limit:HISTORY_LIMIT})
   }
   if(/^\/api\/snapshot\/history\/[1-9][0-9]{0,14}$/.test(path)&&method==='GET'){
    const u=user(req),revision=Number(path.split('/').at(-1)),row=db.prepare('SELECT revision,payload,updated FROM snapshot_history WHERE user_id=? AND revision=?').get(u.id,revision);
    if(!row)fail(404,'history_not_found');
    return send(res,200,{username:u.username,revision:row.revision,payload:JSON.parse(row.payload),updated:row.updated})
   }
   if(path==='/api/snapshot'){
    const u=user(req);
    if(method==='GET'){const row=db.prepare('SELECT revision,payload,updated FROM snapshots WHERE user_id=?').get(u.id);return send(res,200,row?{username:u.username,revision:row.revision,payload:JSON.parse(row.payload),updated:row.updated}:{username:u.username,revision:0,payload:null,updated:null})}
    if(method==='PUT'){
     const v=await body(req,MAX);if(!Number.isSafeInteger(v.expectedRevision)||v.expectedRevision<0||!envelope(v.payload))fail(400,'invalid_snapshot');
     // Recheck session after the potentially slow upload.
     if(session(req)?.id!==u.id)fail(401,'login_required');
     if(v.expectedUsername!==u.username)fail(409,'account_changed');
     const now=new Date().toISOString(),payload=JSON.stringify({format:v.payload.format,salt:v.payload.salt,iv:v.payload.iv,ciphertext:v.payload.ciphertext});
     db.exec('BEGIN IMMEDIATE');
     try{
      const current=db.prepare('SELECT revision,payload,updated FROM snapshots WHERE user_id=?').get(u.id);
      if((current?.revision||0)!==v.expectedRevision)fail(409,'revision_conflict');
      if(current){
       db.prepare('INSERT INTO snapshot_history(user_id,revision,payload,updated) VALUES(?,?,?,?)').run(u.id,current.revision,current.payload,current.updated);
       db.prepare('UPDATE snapshots SET revision=revision+1,payload=?,updated=? WHERE user_id=? AND revision=?').run(payload,now,u.id,v.expectedRevision);
      }else db.prepare('INSERT INTO snapshots VALUES(?,1,?,?)').run(u.id,payload,now);
      db.prepare('DELETE FROM snapshot_history WHERE user_id=? AND revision NOT IN (SELECT revision FROM snapshot_history WHERE user_id=? ORDER BY revision DESC LIMIT ?)').run(u.id,u.id,HISTORY_LIMIT);
      db.exec('COMMIT')
     }catch(e){db.exec('ROLLBACK');throw e}
     return send(res,200,{revision:v.expectedRevision+1,updated:now})
    }
   }
   return send(res,404,{error:'not_found'})
  }catch(e){if(!res.headersSent){if(!e.status)console.error('Request failed',e);send(res,e.status||500,{error:e.status?e.message:'server_error'})}else res.end()}
 });
 server.requestTimeout=60000;server.headersTimeout=15000;server.on('close',()=>db.close());return server
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const port=Number(process.env.PORT||8080),origin=process.env.PUBLIC_ORIGIN||'http://localhost:'+port;
 const server=createRajaaServer({dbPath:process.env.DB_PATH||'rajaa.sqlite',origin,registration:process.env.ALLOW_REGISTRATION==='true'});
 server.listen(port,process.env.HOST||'127.0.0.1',()=>console.log('RAJAA listening on '+port));
}
