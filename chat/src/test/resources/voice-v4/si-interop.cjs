#!/usr/bin/env node
// Isolated execution of the original SI TypeScript functions. No network sockets.
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const crypto=require('node:crypto');
const {EventEmitter}=require('node:events');
const {createRequire}=require('node:module');
const siRoot=path.resolve(__dirname,'../../../CoNET-SI');
const sourcePath=path.join(siRoot,'src/util/voiceForward.ts');
const siRequire=createRequire(path.join(siRoot,'package.json'));
const ts=siRequire('typescript');
const {Wallet}=siRequire('ethers');
const source=fs.readFileSync(sourcePath,'utf8');
const fixedNow=1796256002000;
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;
const siExports={};
const requireForSource=(name)=>{
  if(name==='./logger')return {logger:()=>{}};
  if(name==='./htmlResponse')return {distorySocket:()=>{},response200Html:(sock,data)=>{sock.responses.push(JSON.parse(data));}};
  if(name==='./util')return {isLivenessListenSocketStale:()=>false};
  return siRequire(name);
};
vm.runInNewContext(js,{exports:siExports,require:requireForSource,Buffer,Uint8Array,Date:class extends Date {static now(){return fixedNow}},setTimeout:()=>1,clearTimeout:()=>{},console},{filename:sourcePath});
class MemorySocket extends EventEmitter {
  constructor(){super();this.writes=[];this.responses=[];this.destroyed=false;}
  write(s){this.writes.push(s);return true;}
  setTimeout(){}
  destroy(){this.destroyed=true;this.emit('close');return this;}
}
const fixture=JSON.parse(fs.readFileSync(path.join(__dirname,'vectors/wire/offer-accept.json')));
const listenVec=JSON.parse(fs.readFileSync(path.join(__dirname,'vectors/wire/listen-pay.json')));
const media=JSON.parse(fs.readFileSync(path.join(__dirname,'vectors/lifecycle/cvc2-bytes.json')));
const roles=['cv','cV','ev','eV'];
const cases=[];
const listeners={};
(async()=>{
  const nodeWallet=new Wallet('0x'+'77'.repeat(32));
  for(let i=0;i<roles.length;i++){
    const role=roles[i],ch=fixture.offer[role]||fixture.accept[role];
    // r7 (P1'): every listener signs its own pay; the command, relay key ID and clock come from vectors/wire/listen-pay.json, nothing is taken from accept.
    const lv=listenVec.listen[role],relayKeyId=lv.relayKeyId,command=lv.command;
    if(lv.nowMs!==fixedNow||command.pay.payer!==(role==='cv'||role==='cV'?fixture.offer.from:fixture.accept.from))throw Error(`${role} listen vector clock or payer`);
    const verified=siExports.verifyVoiceListenV3(command,relayKeyId);
    if(!verified.ok)throw Error(`${role} listen: ${verified.error}`);
    const listen=new MemorySocket();await siExports.handleVoiceListen(listen,command,nodeWallet,relayKeyId);listeners[role]=listen;
    const readyLine=listen.writes.join('').match(/data: (\{[^\r]+\})\r\n\r\n/);
    if(!readyLine)throw Error(`${role} ready missing`);
    const ready=JSON.parse(readyLine[1]);
    if(ready.type!=='voice_ready'||ready.ok!==true||ready.listen!==3||ready.v!==2||ready.sessionId!==ch.sid)throw Error(`${role} ready mismatch`);
    const vector=media.cases.find(x=>x.channel===role);
    const literal=Buffer.from(vector.literalHex,'hex');
    if(!siExports.isVoiceChunk(literal))throw Error('chunk detector');
    const post=new MemorySocket();siExports.handleVoiceChunk(post,literal);
    if(post.responses.at(-1)?.ok!==true)throw Error(`${role} POST ${JSON.stringify(post.responses)}`);
    const frames=listen.writes.join('').match(/data: (\{[^\r]+\})\r\n\r\n/g)||[];
    const last=JSON.parse(frames.at(-1).slice(6));
    if(last.t!=='c'||!Buffer.from(last.d,'base64').equals(Buffer.from(vector.blobHex,'hex')))throw Error(`${role} SSE differs`);
    cases.push({role,listen:'ok',post:'ok',sseBlobExact:true,blobBytes:vector.blobBytes});
  }
  for(const id of ['bucket-256','bucket-512','maximum-8960']){
    const vector=media.cases.find(x=>x.id===id), listen=listeners.ev, post=new MemorySocket();
    siExports.handleVoiceChunk(post,Buffer.from(vector.literalHex,'hex'));
    const frames=listen.writes.join('').match(/data: (\{[^\r]+\})\r\n\r\n/g)||[];
    const last=JSON.parse(frames.at(-1).slice(6));
    if(post.responses.at(-1)?.ok!==true||last.t!=='c'||!Buffer.from(last.d,'base64').equals(Buffer.from(vector.blobHex,'hex')))throw Error(id+' forward mismatch');
    cases.push({role:'ev',vector:id,post:'ok',sseBlobExact:true,blobBytes:vector.blobBytes});
  }
  const base=media.cases[0],ch=fixture.accept.ev;
  const old=Buffer.from(base.literalHex,'hex');
  const oldMac=crypto.createHmac('sha256',Buffer.from(ch.wk,'base64')).update(old.subarray(36)).digest().subarray(0,16);oldMac.copy(old,20);
  const badMac=new MemorySocket();siExports.handleVoiceChunk(badMac,old);
  if(badMac.responses.at(-1)?.error!=='voice_chunk_auth')throw Error('old MAC accepted');
  const wrong=Buffer.from(base.literalHex,'hex');wrong[4]=0xff;
  const badSid=new MemorySocket();siExports.handleVoiceChunk(badSid,wrong);
  if(badSid.responses.at(-1)?.error!=='target_voice_session_not_found')throw Error('wrong sid accepted');
  const result={source:'original CoNET-SI/src/util/voiceForward.ts transpiled in memory',payBy:'each listener signs its own pay (r7 P1\u2032, vectors/wire/listen-pay.json); accept carries no pay',sourceSha256:crypto.createHash('sha256').update(source).digest('hex'),isolation:'vm with memory Socket, no network and no SI file mutation',cases,oldMac:'voice_chunk_auth',wrongSid:'target_voice_session_not_found',scope:'original verifyVoiceListenV3, handleVoiceListen, isVoiceChunk, handleVoiceChunk; transport HTTP/PGP and live deployed binary not tested'};
  const dest=path.join(__dirname,'vectors/relay/si-interop-result.json');fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,JSON.stringify(result,null,2)+'\n');
  console.log(`SI original functions: 4 listen, ${cases.length} POST/SSE exact; old MAC and wrong sid rejected`);
})().catch(e=>{console.error(e);process.exitCode=1});
