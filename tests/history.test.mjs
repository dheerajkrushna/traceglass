import assert from"node:assert/strict";
import{readFile}from"node:fs/promises";
import test from"node:test";
import vm from"node:vm";

test("completed cases are archived immediately and can be restored",async()=>{
  const source=await readFile(new URL("../extension/background.js",import.meta.url),"utf8");const storage={};let listener;
  const chrome={runtime:{onMessage:{addListener(value){listener=value}}},storage:{local:{get(defaults,callback){callback(Object.fromEntries(Object.entries(defaults).map(([key,value])=>[key,storage[key]??value])))},set(values,callback){Object.assign(storage,values);callback?.()}}},action:{setBadgeBackgroundColor(){},setBadgeText(){}}};
  vm.runInNewContext(source,{chrome,crypto});
  const send=message=>new Promise(resolve=>listener(message,null,resolve));
  await send({type:"START_CASE"});
  const base={scenario:"Token exposure",outcome:"Contained"};
  await send({type:"ADD_EVENT",event:{id:"case-1",type:"navigation",...base}});
  await send({type:"ADD_EVENT",event:{id:"case-2",type:"mitigation",...base}});
  const result=await send({type:"GET_HISTORY"});
  assert.equal(result.history.length,1);assert.equal(result.history[0].scenario,"Token exposure");assert.equal(result.history[0].events.length,2);
  await send({type:"CLEAR_EVENTS"});
  const restored=await send({type:"RESTORE_CASE",id:result.history[0].id});
  assert.equal(restored.events.length,2);assert.equal(restored.events[0].id,"case-1");
});

test("site audits are stored locally and newest audit is returned",async()=>{
  const source=await readFile(new URL("../extension/background.js",import.meta.url),"utf8");const storage={};let listener;
  const chrome={runtime:{onMessage:{addListener(value){listener=value}}},storage:{local:{get(defaults,callback){callback(Object.fromEntries(Object.entries(defaults).map(([key,value])=>[key,storage[key]??value])))},set(values,callback){Object.assign(storage,values);callback?.()}}},action:{setBadgeBackgroundColor(){},setBadgeText(){}}};
  vm.runInNewContext(source,{chrome,crypto});
  const send=message=>new Promise(resolve=>listener(message,null,resolve));
  const audit={id:"audit-1",origin:"http://localhost:3000",findings:[{severity:"medium"}]};
  await send({type:"SAVE_AUDIT",audit});
  const latest=await send({type:"GET_LATEST_AUDIT"});
  const history=await send({type:"GET_AUDIT_HISTORY"});
  assert.equal(latest.audit.id,"audit-1");assert.equal(history.auditHistory.length,1);
  const cleared=await send({type:"CLEAR_AUDITS"});assert.equal(cleared.audit,null);assert.equal(cleared.auditHistory.length,0);
});
