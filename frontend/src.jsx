import React,{useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
const API=import.meta.env.VITE_API_URL||'http://localhost:8000';
function App(){
 const [me,setMe]=useState(null),[repos,setRepos]=useState([]),[reports,setReports]=useState([]),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 async function call(path,opts={}){const r=await fetch(API+path,{credentials:'include',...opts});if(!r.ok)throw Error((await r.text())||r.statusText);return r.json()}
 async function load(){try{const u=await call('/me');setMe(u);if(u.authenticated){setRepos(await call('/repos'));setReports(await call('/reports'))}}catch(e){setError(e.message)}}
 useEffect(()=>{load()},[]);
 async function scan(id){setBusy(true);setError('');try{await call('/scan/'+id,{method:'POST'});setReports(await call('/reports'))}catch(e){setError(e.message)}finally{setBusy(false)}}
 async function logout(){await call('/logout',{method:'POST'});location.reload()}
 return <main><header><h2>🤖 ReviewBot</h2>{me?.authenticated?<button onClick={logout}>Log out</button>:<a className="btn" href={API+'/login'}>Sign in with GitHub</a>}</header>
 <h1>Automated Java code review</h1><p>Review your connected repositories for potential bugs and security issues.</p>
 {error&&<p className="high">{error}</p>}
 {me?.authenticated?<><section><h2>Connected repositories</h2><a className="btn" href={me.install_url}>Install ReviewBot</a><button onClick={load}>Refresh</button>{repos.length===0&&<p>Install the app on a repository, then refresh.</p>}{repos.map(r=><article key={r.id}><b>{r.full_name}</b><br/><button disabled={busy} onClick={()=>scan(r.id)}>Review now</button></article>)}</section>
 <section><h2>Review reports</h2>{reports.length===0&&<p>No reports yet.</p>}{reports.map(r=><article key={r.id}><b>{r.repo}</b><br/><small>{r.created_at} · {r.sha}</small><p>{r.findings.length} findings</p>{r.findings.map((f,i)=><div key={i}><b className="high">{f.severity}: {f.issue}</b><p>{f.file}:{f.line} — {f.reason}</p><p>Fix: {f.fix}</p></div>)}</article>)}</section></>:<section><h2>Get started</h2><p>Sign in with GitHub, install the app on your repositories, then review Java code automatically on pull requests.</p></section>}</main>
}
createRoot(document.getElementById('root')).render(<App/>);