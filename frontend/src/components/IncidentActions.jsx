import React,{useEffect,useState} from 'react'

export default function IncidentActions({incident}){
  const [message,show]=useState(''),[busy,setBusy]=useState(false)
  async function apply(action){
    if(action==='terminate' && !window.confirm('Stop monitoring '+incident.channel_id+'? Reset this channel to resume.'))return
    setBusy(true)
    try{
      const r=await fetch('/api/incidents/'+encodeURIComponent(incident.incident_id)+'/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action})})
      if(!r.ok)throw Error((await r.json()).detail)
      show('Recorded: '+action)
    }catch(e){show(e.message)}
    finally{setBusy(false)}
  }
  return <div><p>{incident.severity} severity · {incident.source_mode} · {new Date(incident.started_at*1000).toLocaleString()} · {incident.investigated_at?'Investigated':'Awaiting review'}</p>
  {Object.entries({investigate:'Mark investigated',terminate:'Stop channel',divert:'Divert test source',block:'Block test source',alert:'Raise alert'}).map(([action,label])=><button className="btn tiny" key={action} disabled={busy || (action==='investigate' && !!incident.investigated_at) || (['block','divert'].includes(action) && incident.source_mode!=='simulated')} onClick={()=>apply(action)}>{label}</button>)}<span role="status">{message}</span></div>
}

export function AuditTrail(){
  const [rows,setRows]=useState([]),[error,fail]=useState('')
  useEffect(()=>{let active=true;async function load(){try{const r=await fetch('/api/operator/audit');if(!r.ok)throw Error('Audit unavailable');const data=await r.json();if(active){setRows(data);fail('')}}catch(e){if(active)fail(e.message)}}load();const t=setInterval(load,3000);return()=>{active=false;clearInterval(t)}},[])
  return <section className="surface"><h2>Operator audit</h2>{error || (!rows.length && 'No operator actions recorded.')}
  {rows.slice(0,30).map((r,i)=><div className="qdline" key={i}><time>{new Date(r.timestamp*1000).toLocaleTimeString()}</time><span>{r.action} · {r.target}</span><span>{r.result}</span></div>)}</section>
}
