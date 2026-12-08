import React,{useState} from 'react'
export default function SavedExperiments(){
  const [rows,setRows]=useState(null),[error,fail]=useState('')
  async function load(){try{const r=await fetch('/api/operator/history/experiment');if(!r.ok)throw Error('History unavailable');setRows(await r.json());fail('')}catch(e){fail(e.message)}}
  return <section className="surface"><h2>Saved experiments</h2><button className="btn" onClick={load}>Load history</button>{error && <p role="alert">{error}</p>}{rows?.length===0 && <p>No experiments saved yet.</p>}{rows?.map((r,i)=><details key={i}><summary>{r.kind} · {new Date(r.timestamp*1000).toLocaleString()}</summary><pre style={{overflow:'auto'}}>{JSON.stringify(r.report,null,2)}</pre></details>)}</section>
}
