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
