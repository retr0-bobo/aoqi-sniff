import { useEffect, useMemo, useState } from 'react';

type FrameView = {
  start: number;
  end: number;
  editable: boolean;
  amf: string | null; // AMF3 JSON text (editable) for downlink cmd 1 frames
  json: Record<string, unknown>; // frame.rs decoded line
};
type Held = { id: number; dir: 'tx' | 'rx'; t: number; s: number; len: number; head: number; frames: FrameView[]; hex: string };
type LogEntry = { id: number; dir: 'tx' | 'rx'; action: 'forward' | 'drop'; t: number; len: number; detail: string };
type State = { tx: boolean; rx: boolean; held: Held[]; log: LogEntry[] };

const post = async (path: string, body: unknown): Promise<{ ok: boolean; error?: string }> => {
  try {
    const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return (await r.json()) as { ok: boolean; error?: string };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
};

const fmtTime = (t: number) => {
  const d = new Date(t * 1000);
  return d.toTimeString().slice(0, 8) + '.' + String(d.getMilliseconds()).padStart(3, '0');
};

function cmdOf(f: FrameView): string {
  const j = f.json as { name?: unknown; cmd?: unknown; upcmd?: unknown };
  return String(j.name ?? j.cmd ?? j.upcmd ?? '');
}

export function Intercept() {
  const [st, setSt] = useState<State>({ tx: false, rx: false, held: [], log: [] });
  const [sel, setSel] = useState<number | null>(null);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [error, setError] = useState('');

  useEffect(() => {
    const load = () => fetch('/intercept').then((r) => r.json() as Promise<State>).then(setSt).catch(() => undefined);
    void load();
    const es = new EventSource('/events');
    es.onmessage = (e) => {
      const m = JSON.parse(e.data) as { type?: string; state?: State };
      if (m.type === 'intercept' && m.state) setSt(m.state);
    };
    return () => es.close();
  }, []);

  const held = st.held;
  const current = useMemo(() => held.find((h) => h.id === sel) ?? held[0] ?? null, [held, sel]);
  useEffect(() => {
    if (!current) return;
    setEdits((prev) => {
      const next: Record<string, string> = {};
      for (const [k, v] of Object.entries(prev)) {
        const i = Number(k);
        if (current.frames[i]?.amf != null && v !== current.frames[i].amf) next[k] = v;
      }
      return next;
    });
  }, [current]);

  const toggle = (k: 'tx' | 'rx') => post('/intercept/toggle', { tx: k === 'tx' ? !st.tx : st.tx, rx: k === 'rx' ? !st.rx : st.rx });
  const decide = async (action: 'forward' | 'drop') => {
    if (!current) return;
    setError('');
    const changes: { frame: number; amf: string }[] = [];
    if (action === 'forward') {
      current.frames.forEach((f, i) => {
        const txt = edits[String(i)];
        if (f.amf != null && txt != null && txt !== f.amf) changes.push({ frame: i, amf: txt });
      });
    }
    const r = await post('/intercept/decide', { id: current.id, action, edits: changes });
    if (!r.ok) setError(r.error ?? '操作失败');
    else {
      setSel(null);
      setEdits({});
    }
  };

  return (
    <div className="intercept">
      <div className="statusbar">
        <span className="muted">拦截开关：</span>
        <label className="check">
          <input type="checkbox" checked={st.tx} onChange={() => toggle('tx')} /> ↑ 上行（仅 放行 / 丢弃）
        </label>
        <label className="check">
          <input type="checkbox" checked={st.rx} onChange={() => toggle('rx')} /> ↓ 下行（可编辑后放行）
        </label>
        <span className={`badge ${held.length ? 'badge-err' : 'badge-paused'}`}>{held.length ? `⏸ 挂起 ${held.length} 条` : '无挂起'}</span>
        <span className="spacer" />
        <button className="btn sm" onClick={() => post('/intercept/release', {})} disabled={!held.length}>全部放行</button>
        <span className="muted small">挂起期间游戏网络线程会停住；丢弃上行可能被服务器断开</span>
      </div>
      <div className="ic-main">
        <div className="card ic-list">
          <div className="ic-head">挂起的流量</div>
          {held.length === 0 && <div className="empty">{st.tx || st.rx ? '等待流量…（进入游戏后出现）' : '拦截未开启'}</div>}
          {held.map((h) => (
            <div key={h.id} className={`ic-row ${current?.id === h.id ? 'sel' : ''}`} onClick={() => setSel(h.id)}>
              <span className={`dir-${h.dir}`}>{h.dir === 'tx' ? '→' : '←'}</span>
              <span className="mono">#{h.id}</span>
              <span className="muted mono">{fmtTime(h.t)}</span>
              <span className="ellipsis">{h.frames.map(cmdOf).join(', ') || '(partial)'}</span>
              <span className="mono muted">{h.len}B</span>
            </div>
          ))}
          <div className="ic-head">已处理</div>
          {st.log.slice(0, 60).map((l) => (
            <div key={l.id} className="ic-row log">
              <span className={`dir-${l.dir}`}>{l.dir === 'tx' ? '→' : '←'}</span>
              <span className="mono">#{l.id}</span>
              <span className={`tag-${l.action}`}>{l.action === 'drop' ? '丢弃' : '放行'}</span>
              {l.detail && <span className="muted">{l.detail}</span>}
              <span className="mono muted">{l.len}B</span>
            </div>
          ))}
        </div>
        <div className="card ic-detail">
          {!current ? (
            <div className="empty">选择一条挂起的流量</div>
          ) : (
            <>
              <div className="detail-head">
                <span className="muted">
                  #{current.id} {current.dir === 'tx' ? '→ 上行' : '← 下行'} · {current.len} bytes · {current.frames.length} 帧
                  {current.head > 0 ? ` · 前 ${current.head} 字节为跨块残余` : ''}
                </span>
                <div className="row-group">
                  <button className="btn sm primary" onClick={() => decide('forward')}>放行</button>
                  <button className="btn sm danger" onClick={() => decide('drop')}>丢弃</button>
                </div>
              </div>
              {error && <div className="ic-error">{error}</div>}
              {current.frames.map((f, i) => (
                <div className="ic-frame" key={i}>
                  <div className="ic-frame-head">
                    <b className="mono">{cmdOf(f) || 'frame'}</b>
                    <span className="muted mono">{f.end - f.start} bytes</span>
                    <span className="muted small">{f.editable ? 'AMF3 可编辑' : '不可编辑（原样放行）'}</span>
                    {edits[String(i)] != null && <span className="tag-forward">已修改</span>}
                  </div>
                  {f.amf != null ? (
                    <textarea
                      className="ic-edit mono"
                      spellCheck={false}
                      defaultValue={f.amf}
                      onChange={(e) => setEdits((p) => ({ ...p, [String(i)]: e.target.value }))}
                    />
                  ) : (
                    <pre className="code small">{JSON.stringify(f.json, null, 2)}</pre>
                  )}
                </div>
              ))}
              {current.frames.length === 0 && <pre className="code small">{current.hex}</pre>}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
