import assert from"node:assert/strict";
import{spawn}from"node:child_process";
import test from"node:test";

test("local receiver records only delivered synthetic requests",async t=>{
  const port=4197;const child=spawn(process.execPath,["receiver/server.mjs"],{cwd:new URL("../",import.meta.url),env:{...process.env,TRACEGLASS_RECEIVER_PORT:String(port)},stdio:["ignore","pipe","pipe"]});t.after(()=>child.kill());
  await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(new Error("receiver startup timed out")),5000);child.stdout.on("data",data=>{if(String(data).includes("receiver ready")){clearTimeout(timer);resolve()}});child.once("error",reject)});
  const base=`http://127.0.0.1:${port}`;
  const health=await fetch(`${base}/health`).then(response=>response.json());assert.equal(health.status,"ok");assert.equal(health.events,0);
  const preflight=await fetch(`${base}/collect`,{method:"OPTIONS",headers:{origin:"http://localhost:3000"}});assert.equal(preflight.status,204);assert.equal(preflight.headers.get("access-control-allow-origin"),"http://localhost:3000");
  const cors=await fetch(`${base}/cors-data`);assert.equal(cors.headers.get("access-control-allow-origin"),"*");assert.equal(cors.headers.get("access-control-expose-headers"),"access-control-allow-origin");assert.equal((await cors.json()).synthetic,true);
  await fetch(`${base}/collect?scenario=test`);const delivered=await fetch(`${base}/events`).then(response=>response.json());assert.equal(delivered.events.length,1);assert.equal(delivered.events[0].query.scenario,"test");
  const oversized=await fetch(`${base}/collect`,{method:"POST",body:"x".repeat(10_001)});assert.equal(oversized.status,413);const afterOversized=await fetch(`${base}/health`).then(response=>response.json());assert.equal(afterOversized.status,"ok");
  await fetch(`${base}/events`,{method:"DELETE"});const cleared=await fetch(`${base}/events`).then(response=>response.json());assert.equal(cleared.events.length,0);
});
