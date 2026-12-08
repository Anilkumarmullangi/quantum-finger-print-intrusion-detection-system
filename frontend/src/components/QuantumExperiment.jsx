import React,{useState} from 'react'
import {seal,openReport} from '../lib/quantumReport'
const fields=[['seed','Random seed',0,4294967295,1],['pulses','Photon pulses',1,10000,1],['noise','Bit flip probability',0,.5,.001],['interception','Interception fraction',0,1,.01]]
export default function QuantumExperiment(){
  const [settings,set]=useState({seed:42,pulses:1000,noise:.015,interception:1})
  const [report,show]=useState(null),[password,secret]=useState(''),[busy,wait]=useState(false),[error,fail]=useState('')
  async function perform(work){wait(true);fail('');try{await work()}catch(e){fail(e.message || 'Unable to authenticate the report.')}finally{wait(false)}}
  async function run(e){e.preventDefault();await perform(async()=>{
    const r=await fetch('/api/quantum/experiment',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(settings)})
    if(!r.ok)throw Error('Experiment failed (HTTP '+r.status+')')
    show(await r.json())
  })}
  async function save(){await perform(async()=>{
    const box=await seal(report,password)
    const url=URL.createObjectURL(new Blob([JSON.stringify(box)],{type:'application/json'}))
    const a=document.createElement('a');a.href=url;a.download='bb84-report.encrypted.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)
  })}
  return <section className="surface"><h2>BB84 experiment</h2><p>A classical simulation of preparation, measurement and public basis comparison. Noise and interception can both increase the measured error rate.</p>
    <form onSubmit={run}><fieldset disabled={busy}>{fields.map(([k,label,min,max,step])=><label key={k} style={{display:'inline-grid',margin:8}}>{label}<input type="number" required min={min} max={max} step={step} value={settings[k]} onChange={e=>set({...settings,[k]:e.target.value===''?'':Number(e.target.value)})}/></label>)}<button className="btn">Run experiment</button></fieldset></form>
    {report && <><h3>Simulated pulse counts</h3><p>Seed {report.settings.seed} · noise {report.settings.noise} · interception {report.settings.interception}</p>{['sent','received','sifted','revealed','errors'].map(k=><div className="qdline" key={k}><span>{k}</span><meter min="0" max={report.sent} value={report[k]}></meter><strong>{report[k]}</strong></div>)}
    <p>Sampled QBER <strong>{report.qber===null?'Insufficient sifted detections':(100*report.qber).toFixed(2)+'%'}</strong> · {report.errors} disagreements among {report.revealed} revealed bits.</p></>}
    <h3>Encrypted experiment report</h3><p>AES-256-GCM protects the downloaded report. Keep its passphrase to reopen it.</p><label>Report passphrase <input type="password" value={password} onChange={e=>secret(e.target.value)}/></label>
    <button className="btn" disabled={busy||!report||password.length<12} onClick={save}>Save encrypted report (12+ characters)</button>
    <label>Open encrypted report <input type="file" accept=".json" disabled={busy||!password} onChange={e=>{const file=e.target.files[0];e.target.value='';if(file)perform(async()=>{if(file.size>65536)throw Error('Report exceeds 64 KiB');show(await openReport(JSON.parse(await file.text()),password))})}}/></label>
    {error && <p role="alert">{error}</p>}</section>
}
