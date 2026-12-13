import React, { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { LABELS } from '../util'
import { Spinner } from './ui'

const STAGE_LABEL = {
  recon: 'Recon', 'initial-access': 'Initial access', execution: 'Execution',
  'credential-access': 'Credential access', 'privilege-escalation': 'Privilege escalation',
  collection: 'Collection', impact: 'Impact',
}
const COLS = ['host', 'endpoint', 'param', 'threat']
const COL_TITLE = { host: 'Host', endpoint: 'Endpoint', param: 'Parameter', threat: 'Threat' }
const MAX_THREATS = 40 // keep the graph readable on large scans
const ROW_H = 26, COL_W = 230, NODE_W = 200

function useLoad(fn, deps) {
  const [data, setData] = useState(null)
  const [err, setErr] = useState('')
  useEffect(() => {
    setData(null); setErr('')
    fn().then(setData).catch(e => setErr(e.message || 'Could not load'))
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return { data, err }
}

/* Attack map: ordered attack paths first (what an attacker could chain), then
   the host → endpoint → parameter → threat surface graph for the worst threats. */
export function AttackMap({ id }) {
  const { data, err } = useLoad(() => api.attackMap(id), [id])
  if (err) return <div className="no-data">{err}</div>
  if (!data) return <Spinner label="Building attack map…" />
  if (!data.nodes.length) return <div className="no-data">No findings to map.</div>
  return (
    <div className="insight-page">
      <section>
        <h3 className="insight-h">Attack paths <span className="group-count">{data.paths.length}</span></h3>
        <p className="insight-sub">Per host, the strongest finding at each attack stage, in chain order. A host needs findings at two or more stages to form a path.</p>
        {data.paths.length === 0
          ? <div className="no-data">No multi-stage chain found — findings sit at a single stage per host.</div>
          : data.paths.map(p => (
            <div key={p.host} className="path-card">
              <div className="path-head"><span className="mono">{p.host}</span><span className="risk-pill">risk {Math.round(p.score)}</span></div>
              <div className="path-steps">
                {p.steps.map((s, i) => (
                  <React.Fragment key={i}>
                    {i > 0 && <span className="path-arrow">→</span>}
                    <div className={`path-step ${s.severity}`} title={s.url}>
                      <div className="ps-stage">{STAGE_LABEL[s.stage] || s.stage}</div>
                      <div className="ps-title">{s.title}</div>
                      <div className="ps-meta mono">{s.parameter ? `${s.parameter} · ` : ''}{s.technique}</div>
                    </div>
                  </React.Fragment>
                ))}
              </div>
            </div>
          ))}
      </section>
      <section>
        <h3 className="insight-h">Attack surface</h3>
        <p className="insight-sub">Top {MAX_THREATS} threats by risk, with the endpoints and parameters that lead to them. Colour = severity.</p>
        <SurfaceGraph map={data} />
      </section>
    </div>
  )
}

function SurfaceGraph({ map }) {
  const layout = useMemo(() => {
    const byId = Object.fromEntries(map.nodes.map(n => [n.id, n]))
    const parent = {}
    map.edges.forEach(e => { parent[e.to] = e.from })
    const threats = map.nodes.filter(n => n.kind === 'threat').sort((a, b) => b.risk - a.risk).slice(0, MAX_THREATS)
    const keep = new Set()
    threats.forEach(t => { for (let id = t.id; id; id = parent[id]) keep.add(id) })
    const cols = {}
    COLS.forEach(c => { cols[c] = map.nodes.filter(n => n.kind === c && keep.has(n.id)).sort((a, b) => b.risk - a.risk || a.id.localeCompare(b.id)) })
    const pos = {}
    COLS.forEach((c, ci) => cols[c].forEach((n, i) => { pos[n.id] = { x: ci * COL_W, y: 28 + i * ROW_H } }))
    const edges = map.edges.filter(e => keep.has(e.from) && keep.has(e.to))
    const rows = Math.max(...COLS.map(c => cols[c].length), 1)
    return { cols, pos, edges, byId, height: 40 + rows * ROW_H, hidden: map.nodes.filter(n => n.kind === 'threat').length - threats.length }
  }, [map])
  const width = COL_W * COLS.length

  return (
    <div className="graph-wrap">
      <svg width={width} height={layout.height} role="img" aria-label="Attack surface graph">
        {COLS.map((c, ci) => <text key={c} x={ci * COL_W} y={14} className="graph-colhead">{COL_TITLE[c]}</text>)}
        {layout.edges.map((e, i) => {
          const a = layout.pos[e.from], b = layout.pos[e.to]
          const x1 = a.x + NODE_W, y1 = a.y + 9, x2 = b.x, y2 = b.y + 9
          return <path key={i} d={`M${x1},${y1} C${x1 + 18},${y1} ${x2 - 18},${y2} ${x2},${y2}`} className="graph-edge" />
        })}
        {COLS.flatMap(c => layout.cols[c]).map(n => {
          const p = layout.pos[n.id]
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`}>
              <title>{`${n.label} — ${LABELS[n.severity] || n.severity}, risk ${Math.round(n.risk)}, ${n.count} finding(s)`}</title>
              <rect width={NODE_W} height={18} rx="4" className="graph-node" style={{ stroke: `var(--${n.severity || 'info'})` }} />
              <text x={8} y={13} className="graph-label">{n.label.length > 28 ? n.label.slice(0, 27) + '…' : n.label}</text>
              {n.count > 1 && <text x={NODE_W - 6} y={13} textAnchor="end" className="graph-count">{n.count}</text>}
            </g>
          )
        })}
      </svg>
      {layout.hidden > 0 && <p className="insight-sub">{layout.hidden} lower-risk threat node(s) not drawn.</p>}
    </div>
  )
}

/* Threat model: STRIDE coverage, assets ranked by risk, and the threat list. */
export function ThreatModel({ id }) {
  const { data, err } = useLoad(() => api.threatModel(id), [id])
  if (err) return <div className="no-data">{err}</div>
  if (!data) return <Spinner label="Building threat model…" />
  if (!data.threats.length) return <div className="no-data">No findings to model.</div>
  return (
    <div className="insight-page">
      <section>
        <h3 className="insight-h">STRIDE</h3>
        <p className="insight-sub">Findings counted under each threat category a vulnerability class can enable.</p>
        <div className="stride-grid">
          {data.stride.map(b => (
            <div key={b.category} className={`stride-card ${b.count ? b.severity : 'none'}`}>
              <div className="sc-name">{b.category}</div>
              <div className="sc-count">{b.count}</div>
              <div className="sc-classes">{b.classes.length ? b.classes.join(' · ') : 'no findings'}</div>
            </div>
          ))}
        </div>
      </section>
      <section>
        <h3 className="insight-h">Assets <span className="group-count">{data.assets.length}</span></h3>
        <table className="compliance-table">
          <thead><tr><th>Host</th><th style={{ width: 100, textAlign: 'right' }}>Endpoints</th><th style={{ width: 100, textAlign: 'right' }}>Findings</th><th style={{ width: 90, textAlign: 'right' }}>Risk</th></tr></thead>
          <tbody>{data.assets.map(a => (
            <tr key={a.host}><td className="mono">{a.host}</td><td style={{ textAlign: 'right' }}>{a.endpoints}</td><td style={{ textAlign: 'right' }}>{a.findings}</td><td style={{ textAlign: 'right' }}><span className="risk-pill">{Math.round(a.risk)}</span></td></tr>
          ))}</tbody>
        </table>
      </section>
      <section>
        <h3 className="insight-h">Threats <span className="group-count">{data.threats.length}</span></h3>
        {data.threats.map((t, i) => (
          <div key={i} className="threat-card">
            <div className="tc-head">
              <span className={`badge ${t.severity}`}>{LABELS[t.severity] || t.severity}</span>
              <b>{t.class}</b><span className="mono tc-host">{t.host}</span>
              <span className="tc-right">{t.count} finding{t.count > 1 ? 's' : ''} · risk <span className="risk-pill">{Math.round(t.risk)}</span></span>
            </div>
            <div className="tags">
              {t.stride.map(s => <span key={s} className="tag">{s}</span>)}
              <span className="tag">{t.technique}</span>
              <span className="tag">{STAGE_LABEL[t.stage] || t.stage}</span>
              {(t.cwe || []).slice(0, 4).map(c => <span key={c} className="tag">{c}</span>)}
            </div>
            <div className="tc-line"><b>Seen as</b> {t.types.join(', ')}</div>
            <div className="tc-line"><b>Where</b> <span className="mono">{t.urls.join('  ')}</span></div>
            <div className="tc-line"><b>Mitigation</b> {t.mitigation}</div>
          </div>
        ))}
      </section>
    </div>
  )
}
