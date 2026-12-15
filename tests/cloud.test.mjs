import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createRajaaServer} from '../server/index.mjs';
import {randomBytes} from 'node:crypto';
test('cloud accounts, isolation, ciphertext, optimistic concurrency and revocation',async()=>{
 const origin='http://localhost:8080',server=createRajaaServer({dbPath:':memory:',origin,registration:true});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+server.address().port;
 async function request(path,method='GET',data,cookie,override=origin){
  const r=await fetch(base+'/api/'+path,{method,headers:{...(method==='GET'?{}:{Origin:override,'Content-Type':'application/json'}),...(cookie?{Cookie:cookie}:{})},...(data?{body:JSON.stringify(data)}:{})});
  return {status:r.status,body:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0],header:r.headers.get('set-cookie')}
 }
 try{
  assert.equal((await request('snapshot')).status,401);
  const a={username:'alice',password:'a-long-password-123'},b={username:'bob',password:'another-password-456'};
  assert.equal((await request('register','POST',a,undefined,'https://evil.example')).status,403);
  assert.equal((await request('register','POST',{...a,password:'short'})).status,400);
  const aa=await request('register','POST',a),bb=await request('register','POST',b);
  assert.equal(aa.status,201);assert.equal(bb.status,201);assert.match(aa.header,/HttpOnly/);assert.match(aa.header,/SameSite=Strict/);
  assert.equal((await request('register','POST',a)).status,409);
  assert.equal((await request('login','POST',{...a,password:'wrong-password-123'})).status,401);
  assert.equal((await request('status','GET',undefined,aa.cookie)).body.username,'alice');
  const payload={format:'rajaa-aes-gcm-v1',salt:randomBytes(16).toString('base64'),iv:randomBytes(12).toString('base64'),ciphertext:randomBytes(32).toString('base64')};
  assert.equal((await request('snapshot','PUT',{expectedUsername:'alice',expectedRevision:0,payload:{format:'plaintext'}},aa.cookie)).status,400);
  assert.equal((await request('snapshot','PUT',{expectedUsername:'alice',expectedRevision:0,payload},aa.cookie)).body.revision,1);
  assert.deepEqual((await request('snapshot','GET',undefined,aa.cookie)).body.payload,payload);
  assert.equal((await request('snapshot','GET',undefined,bb.cookie)).body.revision,0);
  assert.equal((await request('snapshot','GET',undefined,aa.cookie)).body.username,'alice');
  assert.equal((await request('snapshot','PUT',{expectedUsername:'alice',expectedRevision:0,payload},bb.cookie)).body.error,'account_changed');
  assert.equal((await request('snapshot','GET',undefined,bb.cookie)).body.revision,0);
  const concurrent=await Promise.all([request('snapshot','PUT',{expectedUsername:'alice',expectedRevision:1,payload},aa.cookie),request('snapshot','PUT',{expectedUsername:'alice',expectedRevision:1,payload},aa.cookie)]);
  assert.deepEqual(concurrent.map(x=>x.status).sort(),[200,409]);
  assert.equal((await request('snapshot','PUT',{expectedUsername:'alice',expectedRevision:0,payload},aa.cookie)).status,409);
  assert.equal((await request('snapshot','GET',undefined,aa.cookie)).body.revision,2);
  assert.deepEqual((await request('snapshot/history','GET',undefined,aa.cookie)).body.items.map(x=>x.revision),[1]);
  assert.deepEqual((await request('snapshot/history/1','GET',undefined,aa.cookie)).body.payload,payload);
  assert.equal((await request('snapshot/history/1','GET',undefined,bb.cookie)).status,404);
  assert.equal((await request('snapshot/history','GET',undefined,bb.cookie)).body.items.length,0);
  assert.equal((await request('snapshot/history')).status,401);
  const logged=await request('login','POST',a,aa.cookie);assert.equal(logged.status,200);assert.notEqual(logged.cookie,aa.cookie);
  assert.equal((await request('snapshot','GET',undefined,aa.cookie)).status,401);
  const other=await request('login','POST',a);assert.equal(other.status,200);
  assert.equal((await request('sessions/revoke-others','POST',{expectedUsername:'bob',password:a.password},logged.cookie)).status,409);
  assert.equal((await request('sessions/revoke-others','POST',{expectedUsername:'alice',password:'wrong-password-123'},logged.cookie)).status,401);
  assert.equal((await request('snapshot','GET',undefined,other.cookie)).status,200);
  const revoked=await request('sessions/revoke-others','POST',{expectedUsername:'alice',password:a.password},logged.cookie);assert.equal(revoked.status,200);assert.equal(revoked.body.revoked,1);
  assert.equal((await request('snapshot','GET',undefined,other.cookie)).status,401);
  assert.equal((await request('snapshot','GET',undefined,logged.cookie)).body.revision,2);
  assert.equal((await request('snapshot','GET',undefined,bb.cookie)).status,200);
  assert.equal((await request('logout','POST',undefined,logged.cookie)).status,200);
  assert.equal((await request('snapshot','GET',undefined,logged.cookie)).status,401);
  assert.equal((await fetch(base+'/rajaa.sqlite')).status,404);
 }finally{await new Promise(r=>server.close(r))}
});
test('registration disabled by default and HTTPS configuration',async()=>{
 assert.throws(()=>createRajaaServer({dbPath:':memory:',origin:'http://public.example'}));
 const s=createRajaaServer({dbPath:':memory:',origin:'https://example.test'});
 await new Promise(r=>s.listen(0,'127.0.0.1',r));
 try{const r=await fetch('http://127.0.0.1:'+s.address().port+'/api/register',{method:'POST',headers:{Origin:'https://example.test','Content-Type':'application/json'},body:'{}'});assert.equal(r.status,403)}finally{await new Promise(r=>s.close(r))}
});

test('history retention and restoration as a new revision',async()=>{
 const origin='http://localhost:8080',s=createRajaaServer({dbPath:':memory:',origin,registration:true});
 await new Promise(r=>s.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+s.address().port+'/api/';
 let cookie;
 async function req(path,method='GET',body){const r=await fetch(base+path,{method,headers:{Origin:origin,'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{})},...(body?{body:JSON.stringify(body)}:{})});if(r.headers.get('set-cookie'))cookie=r.headers.get('set-cookie').split(';')[0];return {status:r.status,data:await r.json()}}
 const make=()=>({format:'rajaa-aes-gcm-v1',salt:randomBytes(16).toString('base64'),iv:randomBytes(12).toString('base64'),ciphertext:randomBytes(32).toString('base64')});
 const payloads=Array.from({length:8},make);
 try{
  assert.equal((await req('register','POST',{username:'historyuser',password:'test-history-password'})).status,201);
  for(let i=0;i<8;i++)assert.equal((await req('snapshot','PUT',{expectedUsername:'historyuser',expectedRevision:i,payload:payloads[i]})).data.revision,i+1);
  const list=await req('snapshot/history');assert.equal(list.data.limit,5);assert.deepEqual(list.data.items.map(x=>x.revision),[7,6,5,4,3]);assert.ok(list.data.items.every(x=>!Object.hasOwn(x,'payload')));
  assert.equal((await req('snapshot/history/2')).status,404);
  const old=await req('snapshot/history/4');assert.deepEqual(old.data.payload,payloads[3]);
  assert.equal((await req('snapshot','PUT',{expectedUsername:'historyuser',expectedRevision:7,payload:old.data.payload})).status,409);
  assert.deepEqual((await req('snapshot/history')).data.items,list.data.items);
  assert.equal((await req('snapshot','PUT',{expectedUsername:'historyuser',expectedRevision:8,payload:old.data.payload})).data.revision,9);
  assert.deepEqual((await req('snapshot')).data.payload,payloads[3]);
  assert.deepEqual((await req('snapshot/history/8')).data.payload,payloads[7]);
  assert.deepEqual((await req('snapshot/history')).data.items.map(x=>x.revision),[8,7,6,5,4]);
 }finally{await new Promise(r=>s.close(r))}
});
