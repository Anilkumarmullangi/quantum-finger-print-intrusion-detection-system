import React, { useEffect, useState } from 'react'
import './honeypot-intelligence.css'

const labels = {
  registered: 'Registered identities', active: 'Active sessions', diverted: 'Diverted',
  blocked: 'Application blocked', interactions: 'Recorded interactions',
  bytes_served: 'Recorded synthetic bytes',
}
const number = value => Number(value ?? 0).toLocaleString()
const time = seconds => seconds ? new Date(seconds * 1000).toLocaleString() : '—'

async function read(url, signal) {
  const response = await fetch(url, { signal })
  if (!response.ok) throw new Error('Request returned HTTP ' + response.status)
  return response.json()
}
const state = value => <strong className="hp-state" data-state={value}>{value || '—'}</strong>

export default function HoneypotIntelligence() {
  const [snapshot, setSnapshot] = useState(null)
  const [source, setSource] = useState('')
  const [failure, setFailure] = useState('')
  const [intel, setIntel] = useState(null)
  const [intelError, setIntelError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    let timer
    async function update() {
      try {
        const data = await read('/api/honeypot/deception/overview', controller.signal)
        if (!controller.signal.aborted) {
          setSnapshot(data)
          setFailure('')
        }
      } catch (error) {
        if (!controller.signal.aborted) setFailure(error.message)
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(update, 2500)
      }
    }
    update()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [])

  const actor = snapshot?.attackers.find(item => item.ip === source)
  const session = snapshot?.sessions.find(item => item.session_id === actor?.honeypot_session)
  const sessionId = session?.session_id
  const interactions = session?.interactions
  useEffect(() => {
    setIntel(null)
    setIntelError('')
    if (!sessionId) return
    const controller = new AbortController()
    read('/api/honeypot/deception/intel/' + encodeURIComponent(source), controller.signal)
      .then(result => { if (!controller.signal.aborted && result.session?.session_id === sessionId) setIntel(result) })
      .catch(error => { if (!controller.signal.aborted) setIntelError(error.message) })
    return () => controller.abort()
  }, [source, sessionId, interactions])

  const events = (snapshot?.activity ?? []).filter(event => !source || event.source_ip === source)
    .sort((a, b) => a.timestamp - b.timestamp)

  return <div className="hp-intelligence">
    <p>Local simulation. Application blocks and generated decoys are scoped to QF-IDS.</p>
    {failure && <p role="alert">Overview unavailable. {failure}{snapshot ? ' Showing the last snapshot.' : ''}</p>}
    {!snapshot && !failure && <p role="status">Loading honeypot snapshot…</p>}
    {snapshot && <>
      <section className="surface"><h2>Overview</h2>
        <div className="hp-metrics">{Object.entries(labels).map(([key, label]) =>
          <div key={key}><small>{label}</small><strong>{number(snapshot.metrics[key])}</strong></div>)}</div>
      </section>
      <section className="surface"><h2>Attacker Monitoring</h2>
        {source && <button type="button" onClick={() => setSource('')}>Show all activity</button>}
        {!snapshot.attackers.length ? <p>No registered identities.</p> : <div className="hp-scroll"><table>
          <thead><tr>{['Source IP','Fingerprint','Last attack','Channel','First seen','State','Interactions'].map(label => <th key={label} scope="col">{label}</th>)}</tr></thead>
          <tbody>{snapshot.attackers.map(item => {
            const current = snapshot.sessions.find(row => row.session_id === item.honeypot_session)
            return <tr key={item.ip}><td><button type="button" aria-pressed={source === item.ip} onClick={() => setSource(item.ip)}>{item.ip}</button></td>
              <td><code>{item.fingerprint}</code></td><td>{item.latest_attempt?.attack_type ?? '—'}</td>
              <td>{item.latest_attempt?.channel_id ?? '—'}</td><td>{time(item.first_seen)}</td>
              <td>{state(item.status)}</td><td>{number(current?.interactions)}</td></tr>
          })}</tbody>
        </table></div>}
      </section>
      <section className="surface"><h2>Attacker Activity Timeline</h2>
        <p>{source ? 'Source: ' + source : 'All sources'} · Recent accepted commands, oldest first.</p>
        {!events.length ? <p>No recorded commands for this view.</p> : <ol className="hp-events">{events.map(event =>
          <li key={event.session_id + ':' + event.interaction}><time>{time(event.timestamp)}</time>
            <strong><code>{event.command}</code> · {event.category}</strong>
            <span>{event.source_ip} · {event.tier} · {event.result}</span></li>)}</ol>}
      </section>
      <div className="hp-detail">
        <section className="surface"><h2>Session Details</h2>
          {!source ? <p>Select a source in Attacker Monitoring.</p> : <>
            <p>{source} · {state(actor?.status)}</p>
            {!session ? <p>No retained session for this source.</p> : <dl>
              {[
                ['Session ID', session.session_id], ['Started', time(session.started_at)],
                ['Duration', session.duration_sec + ' s'], ['Interactions', number(session.interactions)],
                ['Tiers explored', session.tiers_touched.join(', ') || 'None'],
                ['Synthetic bytes', number(session.bytes_served)], ['Engagement', session.engagement_score],
                ['Inferred classification', session.classification],
              ].map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}
            </dl>}
          </>}
        </section>
        <section className="surface"><h2>Threat Intelligence</h2>
          {intelError && <p role="alert">Intelligence unavailable. {intelError}</p>}
          {!session ? <p>Select a source with a retained session.</p> : <>
            <p><strong>Observed:</strong> {number(session.interactions)} interactions; {session.tiers_touched.join(', ') || 'no tiers yet'}.</p>
            <p><strong>Final application state:</strong> {state(actor?.status)}</p>
            <p><strong>Inferred behaviour:</strong> {intel?.attacker_classification ?? session.classification}</p>
            {intel && <><h3>Possible MITRE ATT&amp;CK techniques</h3>
              {intel.mitre_ttps.length ? <ul>{intel.mitre_ttps.map(item => <li key={item.id}>{item.id} · {item.name}</li>)}</ul> : <p>No techniques inferred yet.</p>}
              <p><strong>Recommendation:</strong> {intel.recommendation}</p>
              <small>Generated {time(intel.generated_at)}. Inferences apply to this simulation.</small></>}
          </>}
        </section>
      </div>
    </>}
  </div>
}
