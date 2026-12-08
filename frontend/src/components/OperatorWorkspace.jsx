import React,{useEffect,useState} from 'react'
import App from '../App'

export default function OperatorWorkspace(){
  const [active,setActive]=useState(false), [key,setKey]=useState(''), [error,fail]=useState('')
  useEffect(()=>{
    let mounted=true
    async function check(){
      try{const r=await fetch('/api/operator/session');if(mounted)setActive(r.ok)}
      catch{if(mounted)fail('Backend unavailable.')}
    }
    check();const timer=setInterval(check,15000)
    return ()=>{mounted=false;clearInterval(timer)}
  },[])
  async function login(e){
    e.preventDefault()
    try{const r=await fetch('/api/operator/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key})})
      if(!r.ok)throw Error((await r.json()).detail)
      setKey('');fail('');setActive(true)
    }catch(err){fail(err.message)}
  }
  if(active)return <><App/><button className="btn" onClick={async()=>{try{const r=await fetch('/api/operator/logout',{method:'POST'});if(!r.ok)throw Error('Sign-out failed');setActive(false)}catch(e){fail(e.message)}}}>Sign out of operator workspace</button>{error && <p role="alert">{error}</p>}</>
  return <main className="surface" style={{maxWidth:480,margin:'12vh auto'}}><h1>Operator sign-in</h1><p>Enter the operator key configured on your local backend.</p><form onSubmit={login}><label>Operator key <input required type="password" value={key} onChange={e=>setKey(e.target.value)}/></label> <button className="btn">Sign in</button></form>{error && <p role="alert">{error}</p>}</main>
}
