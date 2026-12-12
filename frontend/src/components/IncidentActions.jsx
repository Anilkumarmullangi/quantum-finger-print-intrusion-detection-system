import React,{useEffect,useState} from 'react'
import { api } from '../lib/api'

export default function IncidentActions({incident}){
  const [message,show]=useState(''),[busy,setBusy]=useState(false)
  // Current incident responses call the source address attacker_ip.
  const sourceIp=incident.source_ip ?? incident.attacker_ip
  const simulated=incident.source_mode==='simulated'
  const actions={investigate:'Mark investigated',terminate:'Stop channel',divert:'Divert test source',block:'Block test source',...(simulated?{unblock:'Unblock test source'}:{}),alert:'Raise alert'}
  async function apply(action){
    if(action==='terminate' && !window.confirm('Stop monitoring '+incident.channel_id+'? Reset this channel to resume.'))return
    if(action==='unblock' && (!simulated || !sourceIp || !window.confirm('Unblock test source '+sourceIp+'?')))return
    setBusy(true)
    if(action==='unblock')show('')
    try{
      if(action==='unblock'){
        const result=await api.unblock(sourceIp)
        if(result.removed){
          show('Unblocked test source '+sourceIp+'.')
        }else if(result.status_cleared){
          show('Test source '+sourceIp+' was already off the blocklist. Its blocked status was cleared.')
        }else{
          show('Test source '+sourceIp+' was already off the blocklist.')
        }
        return
      }
      const r=await fetch('/api/incidents/'+encodeURIComponent(incident.incident_id)+'/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action})})
      if(!r.ok)throw Error((await r.json()).detail)
      show('Recorded: '+action)
    }catch(e){show(action==='unblock'?'Could not unblock '+sourceIp+'. '+e.message:e.message)}
    finally{setBusy(false)}
  }
  return <div><p>{incident.severity} severity · {incident.source_mode} · {new Date(incident.started_at*1000).toLocaleString()} · {incident.investigated_at?'Investigated':'Awaiting review'}</p>
  {Object.entries(actions).map(([action,label])=><button className="btn tiny" key={action} disabled={busy || (action==='investigate' && !!incident.investigated_at) || (['block','divert'].includes(action) && !simulated) || (action==='unblock' && !sourceIp)} onClick={()=>apply(action)}>{label}</button>)}<span role="status">{message}</span></div>
}

export function AuditTrail(){
  const [rows,setRows]=useState([]),[error,fail]=useState('')
  useEffect(()=>{let active=true;async function load(){try{const r=await fetch('/api/operator/audit');if(!r.ok)throw Error('Audit unavailable');const data=await r.json();if(active){setRows(data);fail('')}}catch(e){if(active)fail(e.message)}}load();const t=setInterval(load,3000);return()=>{active=false;clearInterval(t)}},[])
  return <section className="surface"><h2>Operator audit</h2>{error || (!rows.length && 'No operator actions recorded.')}
  {rows.slice(0,30).map((r,i)=><div className="qdline" key={i}><time>{new Date(r.timestamp*1000).toLocaleTimeString()}</time><span>{r.action} · {r.target}</span><span>{r.result}</span></div>)}</section>
}
