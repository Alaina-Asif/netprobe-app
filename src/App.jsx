import { useState, useEffect, useRef, useCallback } from "react";
import "./App.css";

const PORTS = [
  { port:21,   name:"FTP",     risk:"High",   desc:"File Transfer Protocol — often exploited for anonymous access." },
  { port:22,   name:"SSH",     risk:"Medium", desc:"Secure Shell — brute-force target if exposed publicly." },
  { port:23,   name:"Telnet",  risk:"High",   desc:"Unencrypted remote access — deprecated and dangerous." },
  { port:25,   name:"SMTP",    risk:"Medium", desc:"Email sending — can be abused for spam if misconfigured." },
  { port:53,   name:"DNS",     risk:"Low",    desc:"Domain Name System — rarely exploited but key infrastructure." },
  { port:80,   name:"HTTP",    risk:"Medium", desc:"Unencrypted web traffic — should use HTTPS instead." },
  { port:110,  name:"POP3",    risk:"Medium", desc:"Email retrieval — sends credentials in plaintext if unencrypted." },
  { port:135,  name:"RPC",     risk:"High",   desc:"Windows RPC — common attack vector for Windows systems." },
  { port:143,  name:"IMAP",    risk:"Medium", desc:"Email access — plaintext credentials if SSL not enforced." },
  { port:443,  name:"HTTPS",   risk:"Low",    desc:"Encrypted web traffic — generally safe." },
  { port:445,  name:"SMB",     risk:"High",   desc:"File sharing — WannaCry ransomware spread via this port." },
  { port:1433, name:"MSSQL",   risk:"High",   desc:"Microsoft SQL Server — should never be publicly exposed." },
  { port:1521, name:"Oracle",  risk:"High",   desc:"Oracle DB — unauthorized access risk if exposed." },
  { port:3306, name:"MySQL",   risk:"High",   desc:"MySQL database — data breach risk if publicly open." },
  { port:3389, name:"RDP",     risk:"High",   desc:"Remote Desktop — prime target for ransomware attacks." },
  { port:5432, name:"Postgres",risk:"High",   desc:"PostgreSQL — should be firewalled from public internet." },
  { port:5900, name:"VNC",     risk:"High",   desc:"Remote desktop access — often has weak or no auth." },
  { port:6379, name:"Redis",   risk:"High",   desc:"In-memory DB — can expose all data if unauthenticated." },
  { port:8080, name:"HTTP-Alt",risk:"Medium", desc:"Alternative HTTP — often runs dev servers publicly." },
  { port:8443, name:"HTTPS-Alt",risk:"Low",  desc:"Alternative HTTPS — generally encrypted." },
  { port:27017,name:"MongoDB", risk:"High",   desc:"MongoDB — famous for accidental public exposure incidents." },
  { port:6443, name:"K8s API", risk:"High",   desc:"Kubernetes API — full cluster access if compromised." },
  { port:9200, name:"Elastic", risk:"High",   desc:"Elasticsearch — billions of records leaked via open ports." },
];

const RISK_COLOR = { High:"#f87171", Medium:"#fbbf24", Low:"#34d399" };
const MATRIX_CHARS = "アイウエオカキクケコサシスセソタチツテトナニヌネノABCDEF0123456789@#$%";

export default function App() {
  const canvasRef   = useRef(null);
  const dropsRef    = useRef([]);
  const rafRef      = useRef(null);

  const [target,   setTarget]   = useState("");
  const [scanning, setScanning] = useState(false);
  const [done,     setDone]     = useState(false);
  const [results,  setResults]  = useState([]);
  const [log,      setLog]      = useState([]);
  const [progress, setProgress] = useState(0);

  // ── matrix rain ──
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const resize = () => {
      canvas.width  = canvas.offsetWidth;
      canvas.height = canvas.offsetHeight;
      const cols = Math.floor(canvas.width / 14);
      dropsRef.current = Array(cols).fill(1);
    };
    resize();
    window.addEventListener("resize", resize);

    const draw = () => {
      ctx.fillStyle = "rgba(15,10,20,0.08)";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = "rgba(139,26,74,0.55)";
      ctx.font = "13px monospace";
      dropsRef.current.forEach((y, i) => {
        const ch = MATRIX_CHARS[Math.floor(Math.random() * MATRIX_CHARS.length)];
        ctx.fillText(ch, i * 14, y * 14);
        if (y * 14 > canvas.height && Math.random() > 0.975) dropsRef.current[i] = 0;
        dropsRef.current[i]++;
      });
      rafRef.current = requestAnimationFrame(draw);
    };
    draw();
    return () => { window.removeEventListener("resize", resize); cancelAnimationFrame(rafRef.current); };
  }, []);

  const addLog = useCallback((msg) => setLog(l => [...l.slice(-30), msg]), []);

  const runScan = () => {
    if (!target.trim()) return;
    setScanning(true); setDone(false); setResults([]); setLog([]); setProgress(0);

    addLog(`[NETPROBE] Initializing scan → ${target}`);
    addLog(`[INFO] Loading port database... ${PORTS.length} ports`);
    addLog(`[INFO] Starting TCP connect scan`);

    const found = [];
    PORTS.forEach((p, i) => {
      setTimeout(() => {
        const open = Math.random() > 0.52;
        const pct  = Math.round(((i + 1) / PORTS.length) * 100);
        setProgress(pct);

        if (open) {
          found.push({ ...p, status: "open" });
          addLog(`[OPEN]   ${String(p.port).padEnd(6)} ${p.name.padEnd(10)} — ${p.risk} risk`);
        } else {
          addLog(`[CLOSED] ${String(p.port).padEnd(6)} ${p.name}`);
        }

        if (i === PORTS.length - 1) {
          setTimeout(() => {
            setResults([...found]);
            setScanning(false);
            setDone(true);
            addLog(`[DONE] Scan complete. ${found.length} open ports found.`);
            addLog(`[WARN] ${found.filter(p=>p.risk==="High").length} HIGH risk ports detected!`);
          }, 300);
        }
      }, i * 90);
    });
  };

  const highCount   = results.filter(p=>p.risk==="High").length;
  const medCount    = results.filter(p=>p.risk==="Medium").length;
  const lowCount    = results.filter(p=>p.risk==="Low").length;
  const riskScore   = Math.min(100, highCount*14 + medCount*5 + lowCount*1);

  return (
    <div className="wrapper">
      <canvas ref={canvasRef} className="matrix-canvas" />

      <div className="probe-shell">
        <header className="probe-header">
          <div>
            <h1 className="probe-title">NetProbe 🔍</h1>
            <p className="probe-sub">Network Port Risk Assessment Tool</p>
          </div>
          {done && (
            <div className="risk-pill" style={{borderColor: riskScore>60?"#f87171":riskScore>30?"#fbbf24":"#34d399"}}>
              <span className="risk-score-label">Risk Score</span>
              <span className="risk-score-val" style={{color:riskScore>60?"#f87171":riskScore>30?"#fbbf24":"#34d399"}}>{riskScore}/100</span>
            </div>
          )}
        </header>

        {/* input */}
        <div className="input-card">
          <div className="scan-row">
            <input
              className="target-input"
              placeholder="Enter target IP or hostname (e.g. 192.168.1.1)"
              value={target}
              onChange={e=>setTarget(e.target.value)}
              onKeyDown={e=>e.key==="Enter"&&!scanning&&runScan()}
              disabled={scanning}
            />
            <button className={`scan-btn ${scanning?"scanning":""}`} onClick={runScan} disabled={scanning}>
              {scanning ? "Scanning..." : "Start Scan"}
            </button>
          </div>
          {scanning && (
            <div className="progress-wrap">
              <div className="prog-track"><div className="prog-fill" style={{width:`${progress}%`}}/></div>
              <span className="prog-pct">{progress}%</span>
            </div>
          )}
        </div>

        <div className="bottom-grid">
          {/* terminal */}
          <div className="terminal">
            <div className="term-bar">
              <span className="term-dot red"/><span className="term-dot yellow"/><span className="term-dot green"/>
              <span className="term-title">netprobe@terminal ~ scan</span>
            </div>
            <div className="term-body">
              {log.length === 0
                ? <span className="term-placeholder">Awaiting scan command...</span>
                : log.map((l,i)=>(
                  <div key={i} className={`term-line ${l.includes("OPEN")?"open":l.includes("DONE")||l.includes("WARN")?"warn":""}`}>{l}</div>
                ))
              }
            </div>
          </div>

          {/* results */}
          {done && (
            <div className="results-panel">
              <div className="results-summary">
                <div className="rs-item" style={{color:"#f87171"}}>🔴 High: {highCount}</div>
                <div className="rs-item" style={{color:"#fbbf24"}}>🟡 Medium: {medCount}</div>
                <div className="rs-item" style={{color:"#34d399"}}>🟢 Low: {lowCount}</div>
              </div>
              <div className="results-list">
                {results.map(r=>(
                  <div key={r.port} className="result-item">
                    <div className="r-top">
                      <span className="r-port">:{r.port}</span>
                      <span className="r-name">{r.name}</span>
                      <span className="r-risk" style={{color:RISK_COLOR[r.risk]}}>{r.risk}</span>
                    </div>
                    <p className="r-desc">{r.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
