import React,{useEffect,useRef,useState} from 'react'
import App from '../App'

export default function OperatorWorkspace(){
  const checkId=useRef(0)
  const [sessionError,setSessionError]=useState('')
  const [active,setActive]=useState(null), [key,setKey]=useState(''), [error,fail]=useState('')
  useEffect(()=>{
    let mounted=true
    async function check(){
      const id=++checkId.current
      try {
        const r=await fetch('/api/operator/session')
        if (!mounted || id!==checkId.current) return
        if (r.ok || r.status===401) {
          setActive(r.ok)
          setSessionError('')
        } else {
          setSessionError('Session check unavailable (HTTP '+r.status+'). Retrying…')
        }
      } catch {
        if (mounted && id===checkId.current) setSessionError('Backend unavailable. Retrying…')
      }
    }
    check();const timer=setInterval(check,15000)
    return ()=>{mounted=false;clearInterval(timer)}
  },[])
  async function login(e){
    e.preventDefault()
    try{const r=await fetch('/api/operator/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key})})
      if(!r.ok)throw Error((await r.json()).detail)
      ++checkId.current;setKey('');fail('');setSessionError('');setActive(true)
    }catch(err){fail(err.message)}
  }
  if(active===null)return <main role="status">{sessionError || "Checking operator session…"}</main>
  if(active)return <><App/><button className="btn" onClick={async()=>{try{const r=await fetch('/api/operator/logout',{method:'POST'});if(!r.ok)throw Error('Sign-out failed');++checkId.current;setSessionError('');setActive(false)}catch(e){fail(e.message)}}}>Sign out of operator workspace</button>{sessionError && <p role="status">{sessionError}</p>}{error && <p role="alert">{error}</p>}</>
  return <main className="surface" style={{maxWidth:480,margin:'12vh auto'}}><h1>Operator sign-in</h1><p>Enter the password for the local operator account.</p><form onSubmit={login}><label>Operator password <input required type="password" value={key} onChange={e=>setKey(e.target.value)}/></label> <button className="btn">Sign in</button></form>{error && <p role="alert">{error}</p>}</main>
}
