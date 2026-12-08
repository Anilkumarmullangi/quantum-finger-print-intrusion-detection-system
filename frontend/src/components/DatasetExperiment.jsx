import React, { useState } from 'react'

export default function DatasetExperiment() {
  const [file, choose] = useState(null)
  const [seed, setSeed] = useState('42')
  const [busy, setBusy] = useState(false)
  const [result, show] = useState(null)
  const [error, fail] = useState('')
  async function run(event) {
    event.preventDefault()
    show(null); fail(''); setBusy(true)
    try {
      const data = new FormData()
      if (file) data.append('file', file)
      const response = await fetch('/api/datasets/evaluate?seed='+seed, { method:'POST',body:data })
      const report = await response.json()
      if (!response.ok) throw Error(typeof report.detail === 'string' ? report.detail : 'Dataset validation failed')
      show(report)
    } catch (e) { fail(e.message) }
    finally { setBusy(false) }
  }
  return <section className="surface"><h2>Offline flow evaluation</h2>
    <p>Use the reconstructed sample or select a local CICIDS-format CSV (up to 64 MiB). This experiment scores individual flows.</p>
    <form onSubmit={run}><fieldset disabled={busy}><label>CSV <input type="file" accept=".csv" onChange={e=>{choose(e.target.files[0]);show(null)}}/></label>
    <label> Random seed <input type="number" required min="0" max="4294967295" value={seed} onChange={e=>{setSeed(e.target.value);show(null)}}/></label>
    <button type="submit">{busy?'Evaluating…':'Run evaluation'}</button></fieldset></form>
    {error && <p role="alert">{error}</p>}
    {result && <><h3>{result.provenance}</h3><p>{result.filename} · {result.training} training flows · {result.testing} held out</p>
    {['accuracy','precision','recall','f1'].map(k=><div className="qdline" key={k}>{k}<strong>{result[k] == null ? 'Undefined' : (100*result[k]).toFixed(1)+'%'}</strong></div>)}
    <details><summary>Validation, labels and reproducibility</summary><pre style={{overflow:'auto'}}>{JSON.stringify(result,null,2)}</pre></details></>}
  </section>
}
