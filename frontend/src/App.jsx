import CaptureObservation from "./components/CaptureObservation"
import React, { useState, useRef, useEffect, useLayoutEffect, useCallback } from 'react'
import { createPortal } from 'react-dom'
import { useLiveStream } from './hooks/useLiveStream'
import { useTheme } from './hooks/useTheme'
import { api } from './lib/api'
import ChannelCard from './components/ChannelCard'
import ChannelDetail from './components/ChannelDetail'
import IncidentList from './components/IncidentList'
import BlockList from './components/BlockList'
import AttackersPanel from './components/AttackersPanel'
import EventLog from './components/EventLog'
import HoneypotIntelligence from "./components/HoneypotIntelligence"
import HoneypotPanel from './components/HoneypotPanel'
import QuantumExperiment from './components/QuantumExperiment'
import HQNNPanel from './components/HQNNPanel'
import IntelligencePanel from './components/IntelligencePanel'
import IntroSequence from './components/IntroSequence'
import { QFIDSMark, QFIDSWordmark } from './components/Logo'

import SavedExperiments from './components/SavedExperiments'
import DatasetExperiment from './components/DatasetExperiment'
import { AuditTrail } from './components/IncidentActions'
import CapturePanel from './components/CapturePanel'
import './workspace.css'

const pages = ['Overview','Live Monitoring','Fingerprint Analysis','Threat Detection','Incident Management','Quantum Security','Dataset & Experiments','System Settings','Honeypot Intelligence']
const sources = {simulated:'Simulated traffic', dataset:'Simulated photon replay', cicids:'CICIDS-format replay', bb84:'BB84 simulation', pcap:'Network capture', pcap_file:'Capture file replay', anu_qrng:'ANU randomness source'}
function Panel({title,children}) {
  return <section className="surface"><h2>{title}</h2>{children}</section>
}
function Signal({values}) {
  const v = values.filter(Number.isFinite)
  if (v.length < 2) return <span>Awaiting samples</span>
  const low = Math.min(...v), span = Math.max(...v)-low
  const points = v.map((n,i)=>[i*300/(v.length-1),span ? 40-36*(n-low)/span : 22].join(',')).join(' ')
  return <svg viewBox="0 0 300 44" preserveAspectRatio="none" role="img" aria-label={'Recent signal, range '+low.toFixed(2)+' to '+Math.max(...v).toFixed(2)}><polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke"/></svg>
}
export default function App() {
  const {connected,channels,globalState,log,incidents}=useLiveStream()
  const {theme,toggle}=useTheme()
  const [page,go]=useState(pages[0])
  const [selected,select]=useState(null)
  const [error,setError]=useState('')
  const ready=connected && channels.length>0
  const modeNames=[...new Set(channels.map(c=>sources[c.mode] || c.mode))]
  const cards=<div className="channel-grid">{channels.map(c=><ChannelCard key={c.channel_id} channel={c} onSelect={select}/>)}</div>
  const sourcePanel=<Panel title="Monitoring sources">{channels.map(c=><div className="qdline" key={c.channel_id}><strong>{c.label}</strong><span>{sources[c.mode] || c.mode}</span></div>)}<GlobalModeControl channels={channels}/></Panel>
  return <div className="station"><aside><div className="identity"><QFIDSMark size={32}/> QF-IDS</div><nav aria-label="Workspace">{pages.map(n=><button key={n} aria-current={n===page?'page':undefined} onClick={()=>{go(n);setError('')}}>{n}</button>)}</nav></aside><main>
    <header><span>QF-IDS / Workspace</span><strong className={ready?'live':''}>{ready?'● Stream live':connected?'Awaiting telemetry':'Stream offline · reconnecting'}</strong></header>
    <h1>{page}</h1>
    {!ready && <p role="status">{channels.length?'Showing the last received samples.':'Waiting for the first channel snapshot from the backend.'}</p>}
    {error && <p role="alert">{error}</p>}
    {page===pages[0] && <><p className="source-caption">{modeNames.join(' · ') || 'Monitoring source pending'}</p><div className="metrics-row">{[['Monitored channels',channels.length],['Active incidents',globalState.active_incidents],['Total incidents',globalState.total_incidents],['Application blocks',globalState.blocked_ips]].map(([k,v])=><div key={k}><small>{k}</small><b>{ready?v:'—'}</b></div>)}</div>
    <Panel title="Channel activity"><p>Recent source samples · each trace uses its own scale</p>{channels.map(c=><button className="trace" key={c.channel_id} onClick={()=>select(c.channel_id)}><strong>{c.label}</strong><Signal values={c.history || []}/><span>{c.status}</span><CaptureObservation channel={c}/></button>)}</Panel>
    <div className="overview-pair"><Panel title="Recent incidents">{incidents.length?<IncidentList incidents={incidents.slice(0,3)}/>:<p>{ready?'No incidents recorded this session.':'Awaiting incident data.'}</p>}<button onClick={()=>go(pages[4])}>Open incident history →</button></Panel><Panel title="System health"><div className="qdline">Telemetry service <strong>{ready?'Receiving samples':'Waiting'}</strong></div><div className="qdline">Channels under alert <strong>{ready?channels.filter(c=>c.status==='ATTACK').length:'—'}</strong></div><button onClick={()=>go(pages[1])}>Inspect live channels →</button></Panel></div></>}
    {page===pages[1] && <><CapturePanel channels={channels}/>{sourcePanel}{cards}<Panel title="Operations log"><EventLog entries={log}/><button onClick={()=>api.downloadLog(null)}>Download log</button></Panel></>}
    {page===pages[2] && <Panel title="Latest fingerprint features">{channels.map(c=><details key={c.channel_id} open><summary>{c.label} · {c.status}</summary><CaptureObservation channel={c}/><p>{Object.keys(c.features || {}).length ? <>Anomaly score {c.score.toFixed(3)} · Warning {c.thresholds?.warning} · Alert {c.thresholds?.alert}<br/>{c.reasons?.join(" · ") || "No individual feature exceeds one baseline standard deviation."}</> : "Awaiting a complete scored window."}</p>{Object.entries(c.features || {}).map(([key,v])=><div key={key} className="qdline">{key}<code>{Number(v).toFixed(3)}</code></div>)}</details>)}</Panel>}
    {page===pages[3] && <><IntelligencePanel channels={channels}/><AttackersPanel/><BlockList/></>}
    {page===pages[4] && <><IncidentList incidents={incidents}/><AuditTrail/><HoneypotPanel/></>}
    {page===pages[5] && <><p>BB84 and the four-qubit circuit run as software simulations. The custom cipher is experimental.</p><QuantumExperiment/><HQNNPanel/></>}
    {page===pages[6] && <><DatasetExperiment/><SavedExperiments/><p>The bundled network flows and photon counts are generated samples. Select a replay source to inspect its channel measurements.</p>{sourcePanel}{cards}</>}
    {page===pages[7] && <Panel title="Workspace controls"><ThemeToggle theme={theme} onToggle={toggle}/><button disabled={!ready} onClick={async()=>{if(window.confirm('Clear incidents, application blocks and reset all channels?'))try{await api.resetAll()}catch(e){setError(e.message)}}}>Reset session</button></Panel>}
    {page===pages[8] && <HoneypotIntelligence/>}
    {selected && <ChannelDetail channel={channels.find(c=>c.channel_id===selected)} incidents={incidents} onClose={()=>select(null)}/>}
  </main></div>
}
function ThemeToggle({ theme, onToggle }) {
  const isDark = theme === 'dark'
  return (
    <button className="theme-toggle" onClick={onToggle} aria-label={isDark ? 'Switch to light' : 'Switch to dark'}>
      {isDark ? (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <circle cx="12" cy="12" r="4"/>
          <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" strokeLinecap="round"/>
        </svg>
      ) : (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" strokeLinejoin="round"/>
        </svg>
      )}
    </button>
  )
}

function GlobalModeControl({ channels }) {
  const [failure, setFailure] = useState('')
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState(false)
  const triggerRef = useRef(null)
  const menuRef    = useRef(null)
  const [coords, setCoords] = useState({ top: 0, left: 0 })

  const counts = (channels || []).reduce((acc, c) => { acc[c.mode] = (acc[c.mode] || 0) + 1; return acc }, {})
  const modes = Object.keys(counts)
  const summary = modes.length === 1 ? modes[0].toUpperCase() : 'MIXED'

  const positionMenu = () => {
    const t = triggerRef.current
    if (!t) return
    const r = t.getBoundingClientRect()
    const menuW = 260
    const margin = 8
    let left = r.right - menuW
    if (left < margin) left = margin
    if (left + menuW > window.innerWidth - margin) left = window.innerWidth - menuW - margin
    setCoords({ top: r.bottom + 6, left })
  }

  useLayoutEffect(() => {
    if (!open) return
    positionMenu()
    const handler = () => positionMenu()
    window.addEventListener('resize', handler)
    window.addEventListener('scroll', handler, true)
    return () => {
      window.removeEventListener('resize', handler)
      window.removeEventListener('scroll', handler, true)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const onDocClick = (e) => {
      if (triggerRef.current?.contains(e.target)) return
      if (menuRef.current?.contains(e.target)) return
      setOpen(false)
    }
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDocClick)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDocClick)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  const switchAll = async (mode) => {
    setBusy(true)
    try {
      setFailure(''); const reply = await fetch('/api/mode', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode }) })
    const data = await reply.json(); if (!reply.ok || Object.values(data.results || {}).some(r => !r.ok)) throw new Error('Source unavailable on one or more channels.') } catch (e) { setFailure(e.message) }
    setBusy(false); setOpen(false)
  }

  const SOURCES = [
    ['simulated', 'Simulated',         'Synthetic Gaussian baseline + 4 attack classes'],
    ['dataset',   'Quantum dataset',   'Physics-grounded photon-detector replay'],
    ['cicids',    'CICIDS-format replay', 'Labelled flows; bundled sample is reconstructed'],
    ['anu_qrng',  'ANU QRNG · live',   'Real quantum random numbers from ANU API'],
    ['bb84',      'BB84 simulation',   'Software pulse exchange and QBER monitoring'],
  ]

  return (
    <div className="status-pill" style={{ position: 'relative' }}>
      <span style={{ fontSize: 9, color: 'var(--text-3)', letterSpacing: '0.12em', fontWeight: 600 }}>ALL · SOURCE</span>
      {failure && <span role="alert">{failure}</span>}<span className="mono" style={{ marginLeft: 4 }}>{summary}</span>
      <button
        ref={triggerRef}
        className="btn tiny"
        onClick={(e) => { e.stopPropagation(); setOpen(!open) }}
        disabled={busy}
        style={{ marginLeft: 8, padding: '2px 7px' }}
      >
        {open ? '×' : '⇄'}
      </button>
      {open && createPortal(
        <div
          ref={menuRef}
          className="mode-menu mode-menu-portal"
          style={{ top: coords.top, left: coords.left }}
        >
          <div className="mode-menu-hd">SET ALL CHANNELS · SOURCE</div>
          {SOURCES.map(([id, label, desc]) => (
            <button key={id} className="opt" disabled={busy} onClick={() => switchAll(id)}>
              <span>{label}</span>
              <span className="desc">{desc}</span>
            </button>
          ))}
        </div>,
        document.body
      )}
    </div>
  )
}







