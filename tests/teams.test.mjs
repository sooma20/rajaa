import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createRajaaServer} from '../server/index.mjs';
test('team membership, targeted invitations, role management and access isolation',async()=>{
 const origin='http://localhost:8080',s=createRajaaServer({dbPath:':memory:',origin,registration:true});
 await new Promise(r=>s.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+s.address().port+'/api/';
 async function req(path,method='GET',value,cookie){const r=await fetch(base+path,{method,headers:{Origin:origin,'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{})},...(value?{body:JSON.stringify(value)}:{})});return {status:r.status,data:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0]}}
 try{
  const alice=await req('register','POST',{username:'alice',password:'alice-test-password'});
  const bob=await req('register','POST',{username:'bob',password:'bob-test-password'});
  const eve=await req('register','POST',{username:'eve',password:'eve-test-password'});
  assert.equal(alice.status,201);assert.equal(bob.status,201);assert.equal(eve.status,201);
  assert.equal((await req('teams')).status,401);
  const created=await req('teams','POST',{expectedUsername:'alice',name:'Maintenance'},alice.cookie);assert.equal(created.status,201);
  const path='teams/'+created.data.id;
  assert.equal((await req(path,'GET',undefined,eve.cookie)).status,404);
  assert.equal((await req(path+'/invite','POST',{expectedUsername:'alice',username:'bob',role:'owner'},alice.cookie)).status,400);
  assert.equal((await req(path+'/invite','POST',{expectedUsername:'alice',username:'bob',role:'viewer'},alice.cookie)).status,200);
  assert.equal((await req('teams','GET',undefined,bob.cookie)).data.items[0].state,'pending');
  assert.equal((await req(path,'GET',undefined,bob.cookie)).status,403);
  assert.equal((await req(path+'/accept','POST',{expectedUsername:'eve'},eve.cookie)).status,404);
  assert.equal((await req(path+'/accept','POST',{expectedUsername:'alice'},bob.cookie)).status,409);
  assert.equal((await req(path+'/accept','POST',{expectedUsername:'bob'},bob.cookie)).status,200);
  assert.equal((await req(path,'GET',undefined,bob.cookie)).data.role,'viewer');
  assert.equal((await req(path+'/invite','POST',{expectedUsername:'bob',username:'eve',role:'viewer'},bob.cookie)).status,403);
  assert.equal((await req(path+'/role','POST',{expectedUsername:'alice',username:'bob',role:'editor'},alice.cookie)).status,200);
  assert.equal((await req(path,'GET',undefined,bob.cookie)).data.role,'editor');
  assert.equal((await req(path+'/remove','POST',{expectedUsername:'bob',username:'alice'},bob.cookie)).status,403);
  assert.equal((await req(path+'/leave','POST',{expectedUsername:'alice'},alice.cookie)).status,403);
  assert.equal((await req(path+'/remove','POST',{expectedUsername:'alice',username:'alice'},alice.cookie)).status,403);
  assert.equal((await req(path+'/remove','POST',{expectedUsername:'alice',username:'bob'},alice.cookie)).status,200);
  assert.equal((await req(path,'GET',undefined,bob.cookie)).status,404);
  assert.equal((await req('teams','GET',undefined,bob.cookie)).data.items.length,0);
  assert.equal((await req(path+'/invite','POST',{expectedUsername:'alice',username:'eve',role:'viewer'},alice.cookie)).status,200);
  assert.equal((await req(path+'/decline','POST',{expectedUsername:'eve'},eve.cookie)).status,200);
  assert.equal((await req('teams','GET',undefined,eve.cookie)).data.items.length,0);
  assert.equal((await req(path+'/invite','POST',{expectedUsername:'alice',username:'bob',role:'editor'},alice.cookie)).status,200);
  assert.equal((await req(path+'/accept','POST',{expectedUsername:'bob'},bob.cookie)).status,200);
  assert.equal((await req(path+'/leave','POST',{expectedUsername:'bob'},bob.cookie)).status,200);
  assert.equal((await req(path,'GET',undefined,bob.cookie)).status,404);
  assert.equal((await req(path,'GET',undefined,alice.cookie)).data.members.length,1);
 }finally{await new Promise(r=>s.close(r))}
});
