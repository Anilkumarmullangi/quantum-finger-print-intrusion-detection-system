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
    ws.send(JSON.stringify({id:n,method:'Runtime.evaluate',params:{expression,returnByValue:true,awaitPromise:true}}))
    const m=await reply;if(m.error||m.result.exceptionDetails)throw Error('Browser evaluation failed')
    return m.result.result.value
  }
  await until(()=>evaluate("!!document.querySelector('input[type=password]')"),'operator form')
  await evaluate("(()=>{const i=document.querySelector('input[type=password]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(i,"+JSON.stringify(process.env.QFIDS_OPERATOR_KEY)+");i.dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('form').requestSubmit()})()")
  await until(()=>evaluate("document.body.innerText.includes('Stream live') && document.querySelectorAll('.trace').length===4"),'four live channel traces')
  if (process.argv[3] === 'capture') {
    await evaluate("[...document.querySelectorAll('nav button')].find(b=>b.textContent==='Fingerprint Analysis').click()")
    await until(()=>evaluate("[...document.querySelectorAll('details')].some(d=>d.innerText.includes('Channel D') && d.innerText.includes('Awaiting packets') && d.innerText.includes('Last scored') && d.querySelectorAll('code').length===7)"),'retained timestamped live fingerprint')
    console.log('Edge verified synthetic Channel D gap and seven retained features')
  } else if (process.argv[3] === 'honeypot') {
    await verifyHoneypot()
  } else {
    await evaluate("location.reload()")
    await until(()=>evaluate("document.body.innerText.includes('Stream live')"),'session restored on refresh')
    await evaluate("window.originalFetch=window.fetch;window.fetch=(url,...args)=>{if(url==='/api/operator/session'){window.checkedUnavailable=true;return Promise.resolve(new Response('',{status:503}))}return window.originalFetch(url,...args)}")
    for(let i=0;i<100 && !await evaluate('!!window.checkedUnavailable');i++) await delay(200)
    if(!await evaluate("!!window.checkedUnavailable && !document.querySelector('input[type=password]')")) {
      throw Error('Temporary session-service failure lost the signed-in workspace')
    }
    await evaluate("window.fetch=window.originalFetch")
    for (const name of ['Live Monitoring','Fingerprint Analysis','Threat Detection','Incident Management','Quantum Security','Dataset & Experiments','System Settings','Overview']) {
      await evaluate("[...document.querySelectorAll('nav button')].find(b=>b.textContent==="+JSON.stringify(name)+").click()")
      await until(()=>evaluate("document.querySelector('main h1')?.textContent==="+JSON.stringify(name)),name)
    }
    await evaluate("[...document.querySelectorAll('nav button')].find(b=>b.textContent==='Incident Management').click()")
    await until(()=>evaluate("document.body.innerText.includes('192.0.2.8')"),'recorded incident')
    await evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Mark investigated').click()")
    await until(()=>evaluate("document.body.innerText.includes('Recorded: investigate')"),'review acknowledgement')
    const actionButton = label => "[...document.querySelectorAll('button')].find(b=>b.textContent==="+JSON.stringify(label)+")"
    const block = actionButton('Block test source')
    const unblock = actionButton('Unblock test source')
    await evaluate(block+'.click()')
    await until(()=>evaluate("document.body.innerText.includes('Recorded: block')"),'test source blocked')
    await evaluate("window.confirm=message=>{window.unblockPrompt=message;return false}")
    await evaluate(unblock+'.click()')
    if (!(await evaluate("window.unblockPrompt?.includes('192.0.2.8') && document.body.innerText.includes('Recorded: block')"))) {
      throw Error('Unblock confirmation did not identify the test source or preserve the action on cancellation')
    }
    await evaluate("window.confirm=()=>true")
    await evaluate(unblock+'.click()')
    await until(()=>evaluate("document.body.innerText.includes('Unblocked test source 192.0.2.8.')"),'test source unblocked')
    await evaluate(unblock+'.click()')
    await until(()=>evaluate("document.body.innerText.includes('Test source 192.0.2.8 was already off the blocklist.')"),'repeat unblock acknowledgement')
    console.log('Edge passed sign-in, navigation, investigation, blocking, unblock confirmation and repeat unblock')
  }

  async function verifyHoneypot(){
    const page = await fetch(process.argv[2]+'/attacker')
    if (!page.ok || (await page.text()).includes('src="https://cdnjs')) {
      throw Error('Build the local attacker console before running Edge verification')
    }
    await evaluate("location.assign('/attacker')")
    const contains = s => evaluate("document.body.innerText.includes("+JSON.stringify(s)+")")
    await until(()=>evaluate("!!document.querySelector('.shell-input')"),'diverted console')
    await evaluate("(()=>{const i=document.querySelector('.shell-input');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(i,'unknown-command');i.dispatchEvent(new Event('input',{bubbles:true}))})()")
    await evaluate("document.querySelector('.shell-input').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}))")
    await until(()=>contains('command not found'),'unknown command feedback')
    await evaluate("document.querySelector('.shell-input').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowUp',bubbles:true}))")
    await until(()=>evaluate("document.querySelector('.shell-input').value==='unknown-command'"),'typed command history')
    await until(()=>contains('Ubuntu 22.04.3 LTS'),'synthetic server operating system')

    for (const [cmd,text] of [['services','/tcp open'],['ls','-rw-'],['creds','sk_decoy_']]){
      await evaluate("[...document.querySelectorAll('.cmd-btn')].find(b=>b.querySelector('b').textContent==="+JSON.stringify(cmd)+").click()")
      await until(()=>contains(text),'decoy output for '+cmd)
    }
    await until(()=>contains('SYSTEM BLOCKED'),'console locked')
    if (!(await contains('profiled as:')) || await evaluate("!!document.querySelector('.shell-input')")) {
      throw Error('Missing profiling result or shell still enabled')
    }
    await evaluate("location.assign('/index.html')")
    const intelNav = "[...document.querySelectorAll('nav button')].find(b=>b.textContent==='Honeypot Intelligence')"
    await until(()=>evaluate("!!"+intelNav),'intelligence navigation')
    await evaluate(intelNav+".click()")
    const sourceButton = "[...document.querySelectorAll('table button')].find(b=>b.textContent==='198.51.100.7')"
    await until(()=>evaluate("!!"+sourceButton),'live attacker table')
    await evaluate(sourceButton+".click()")
    await until(async()=>await contains('Credential discovery')&&await contains('Decoy served; application block')&&await contains('Possible MITRE'),'live timeline and classification')
    if (!(await contains('BLOCKED'))) throw Error('Operator dashboard did not reflect the block')
    await evaluate("location.assign('/attacker')")
    await until(()=>contains('SYSTEM BLOCKED'),'persistent console lockout')
    await evaluate("fetch('/api/blocklist/remove',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:'198.51.100.7'})}).then(r=>r.json())")
    await until(()=>evaluate("!!document.querySelector('.fire-btn')"),'console recovery after operator unblock')
    await evaluate("document.querySelector('.fire-btn').click()")
    await until(()=>evaluate("!!document.querySelector('.shell-input')"),'new simulated console launch')
    await evaluate("[...document.querySelectorAll('.cmd-btn')].find(b=>b.querySelector('b').textContent==='db').click()")
    await until(()=>contains(' rows'),'database decoy rows')
    console.log('Edge passed local console launch, decoy commands, profile lockout and recovery')
  }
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
