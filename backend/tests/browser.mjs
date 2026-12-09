import { spawn } from 'node:child_process'
import { readFile, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { once } from 'node:events'

const profile=await mkdtemp(join(tmpdir(),'qfids-edge-'))
const browser=spawn(process.env.QFIDS_EDGE,['--headless','--disable-gpu','--no-first-run','--remote-debugging-port=0','--user-data-dir='+profile,process.argv[2]+'/index.html'],{stdio:'ignore',windowsHide:true})
let ws
async function until(fn,label){
  for(let i=0;i<80;i++){const result=await fn();if(result)return result;await delay(150)}
  throw Error('Timed out waiting for '+label)
}
try{
  const port=await until(async()=>{try{return (await readFile(join(profile,'DevToolsActivePort'),'utf8')).split(/\r?\n/)[0]}catch{return null}},'Edge')
  const tab=await until(async()=>(await (await fetch('http://127.0.0.1:'+port+'/json')).json()).find(t=>t.url.endsWith('/index.html')),'dashboard tab')
  ws=new WebSocket(tab.webSocketDebuggerUrl)
  await once(ws,'open')
  let id=0;const pending=new Map()
  ws.onmessage=e=>{const m=JSON.parse(e.data);if(pending.has(m.id)){pending.get(m.id)(m);pending.delete(m.id)}}
  async function evaluate(expression){
    const n=++id;const reply=new Promise(resolve=>pending.set(n,resolve))
    ws.send(JSON.stringify({id:n,method:'Runtime.evaluate',params:{expression,returnByValue:true}}))
    const m=await reply;if(m.error||m.result.exceptionDetails)throw Error('Browser evaluation failed')
    return m.result.result.value
  }
  await until(()=>evaluate("!!document.querySelector('input[type=password]')"),'operator form')
  await evaluate("(()=>{const i=document.querySelector('input[type=password]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(i,"+JSON.stringify(process.env.QFIDS_OPERATOR_KEY)+");i.dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('form').requestSubmit()})()")
  await until(()=>evaluate("document.body.innerText.includes('Stream live') && document.querySelectorAll('.trace').length===4"),'four live channel traces')
  for (const name of ['Live Monitoring','Fingerprint Analysis','Threat Detection','Incident Management','Quantum Security','Dataset & Experiments','System Settings','Overview']) {
    await evaluate("[...document.querySelectorAll('nav button')].find(b=>b.textContent==="+JSON.stringify(name)+").click()")
    await until(()=>evaluate("document.querySelector('main h1')?.textContent==="+JSON.stringify(name)),name)
  }
  await evaluate("[...document.querySelectorAll('nav button')].find(b=>b.textContent==='Incident Management').click()")
  await until(()=>evaluate("document.body.innerText.includes('192.0.2.8')"),'recorded incident')
  await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Mark investigated').click()")
  await until(()=>evaluate("document.body.innerText.includes('Recorded: investigate')"),'review acknowledgement')
  console.log('Edge passed sign-in, live overview, incident display and investigation')
}catch(error){
  if(ws?.readyState===1){
    const id=1000000;const state=await new Promise(resolve=>{ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id===id)resolve(m.result?.result?.value)};ws.send(JSON.stringify({id,method:'Runtime.evaluate',params:{expression:"JSON.stringify({heading:document.querySelector('h1')?.textContent,status:document.querySelector('header strong')?.textContent,error:document.querySelector('[role=alert]')?.textContent})",returnByValue:true}}))});console.error(state)
  }
  throw error
}finally{
  ws?.close()
  const exited=browser.exitCode===null?once(browser,'exit'):Promise.resolve()
  browser.kill();await exited
  await rm(profile,{recursive:true,force:true,maxRetries:6,retryDelay:200})
}
