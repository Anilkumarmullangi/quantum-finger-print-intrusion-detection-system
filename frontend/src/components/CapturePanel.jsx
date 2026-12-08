import React, {useEffect, useState} from 'react'

export default function CapturePanel({channels}) {
  const [hardware, setHardware] = useState(null)
  const [channel, setChannel] = useState('ch-a')
  const [adapter, setAdapter] = useState('')
  const [authorized, permit] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    let active = true
    async function poll() {
      try {
        const response = await fetch('/api/capture')
        if (!response.ok) throw Error()
        const data = await response.json()
        if (active) setHardware(data)
      } catch { if (active) setHardware(null) }
    }
    poll()
    const timer = setInterval(poll, 2500)
    return () => { active = false; clearInterval(timer) }
  }, [])
  const session = hardware?.sessions[channel]
  async function change(start) {
    setBusy(true); setError('')
    try {
      const response = await fetch(start ? '/api/capture/'+channel : '/api/mode/'+channel, {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify(start ? {interface_id:adapter, authorized} : {mode:'simulated'})
      })
      const data = await response.json()
      if (!response.ok) throw Error(data.detail || 'Capture request failed')
      permit(false)
      const status = await fetch('/api/capture')
      setHardware(await status.json())
    } catch (e) { setError(e.message) }
    finally { setBusy(false) }
  }
  return <section className="surface"><h2>Local network capture</h2>
    <p>{hardware?.reason || (hardware ? 'Select an interface you have permission to monitor.' : 'Capture service unavailable or loading.')}</p>
    <label>Channel <select value={channel} onChange={e=>{setChannel(e.target.value);permit(false)}}>{channels.map(c=><option key={c.channel_id} value={c.channel_id}>{c.label}</option>)}</select></label>{' '}
    <label>Network interface <select value={adapter} disabled={!!session} onChange={e=>{setAdapter(e.target.value);permit(false)}}><option value="">Choose interface</option>{hardware?.interfaces.map(d=><option key={d.id} value={d.id} disabled={!d.eligible}>{d.name}{d.eligible?'':' (unavailable)'}</option>)}</select></label>
    {session ? <><p>{session.error || 'Capture open'} · {session.interface} · {session.packets_seen} IP packets · {session.recent_bytes} bytes in latest {session.recent_packets} packets</p><button disabled={busy} onClick={()=>change(false)}>Stop capture and resume simulation</button></> :
    <><p><label><input type="checkbox" checked={authorized} disabled={!adapter} onChange={e=>permit(e.target.checked)}/> I am authorized to monitor this interface.</label></p><button disabled={busy || !authorized || !adapter || !hardware || !!hardware.reason || !channels.length} onClick={()=>change(true)}>Start capture</button></>}
    {error && <p role="alert">{error}</p>}</section>
}
