import { useEffect, useMemo, useRef, useState } from 'react';
import { Intercept } from './Intercept';

// One `ev:"frame"` / `ev":"policy"` line produced by frame.rs (see README "Wire format").
type Item = {
  id?: number; // running number assigned by the server (Burp-style "#")
  t: number;
  ev: 'frame' | 'policy' | 'garbage';
  s: number;
  dir: 'tx' | 'rx';
  cmd?: number | string; // rx: frame cmd byte; tx xtReq: command name
  upcmd?: number; // tx: numeric UpCmd
  name?: string;
  len?: number;
  pkt?: number;
  flag?: number;
  room?: number;
  ext?: number;
  seq?: number;
  amf?: unknown;
  sys?: unknown;
  raw?: string;
  enc?: string;
  text?: string;
};

type Snapshot = { type: 'snapshot'; running: boolean; total: number; items: Item[] };
type Msg = Snapshot | { type: 'item'; item: Item } | { type: 'control'; running: boolean } | { type: 'skipped'; n: number };

const MAX = 500;

/** Column "cmd": what the game calls this message. */
function cmdOf(it: Item): string {
  if (it.ev === 'policy') return 'policy';
  if (it.ev === 'garbage') return 'garbage';
  if (it.dir === 'tx') {
    if (typeof it.cmd === 'string') return it.cmd; // xtReq command name
    return it.name ?? String(it.upcmd ?? '');
  }
  return it.name ?? (it.amf && typeof it.amf === 'object' ? String((it.amf as { _cmd?: unknown })._cmd ?? '') : '') ?? String(it.cmd ?? '');
}

/** Column "type": xtReq / xtRes / login ... */
function kindOf(it: Item): string {
  if (it.ev !== 'frame') return it.ev;
  if (it.dir === 'tx') return it.name ?? String(it.upcmd ?? '');
  const n = Number(it.cmd);
  return n === 1 ? 'xtRes' : `cmd ${it.cmd ?? ''}`;
}

function fieldsOf(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function fmtVal(v: unknown): string {
  if (typeof v === 'string') return v.length > 40 ? `${v.slice(0, 40)}…` : v;
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    if (typeof o.$bytes === 'string') return `<bytes ${o.$bytes.length / 2}>`;
    return Array.isArray(v) ? `[${v.length}]` : `{${Object.keys(o).length}}`;
  }
  return String(v);
}

/** Column "summary": the interesting part of the payload. */
function summaryOf(it: Item): string {
  if (it.ev === 'policy') return it.text?.startsWith('<policy') ? 'policy request' : 'policy file';
  if (it.ev === 'garbage') return '';
  if (it.text) return it.text;
  const a = fieldsOf(it.amf);
  if (!a) return it.enc ? `encrypted ${it.enc.split(' ').length}+ bytes` : it.raw ? `${it.len} bytes (undecoded)` : '';
  const entries = Object.entries(a).filter(([k]) => k !== '_cmd' && k !== ':ext_seq;');
  if (it.dir === 'rx' && typeof a._cmd === 'string' && entries.length === 0) return 'no data';
  if (it.name === 'login' && typeof a.user === 'string') return `user ${a.user}`;
  return entries.map(([k, v]) => `${k}=${fmtVal(v)}`).join('  ') || 'no params';
}

const narrow = () => typeof window !== 'undefined' && window.innerWidth <= 640;
function fmtTime(t: number, t0: number): string {
  const ms = Math.max(0, t - t0) * 1000;
  if (narrow()) {
    const m = Math.floor(ms / 60000);
    const sec = Math.floor(ms / 1000) % 60;
    return `${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
  }
  const m = Math.floor(ms / 60000);
  const s = Math.floor(ms / 1000) % 60;
  const r = Math.floor(ms % 1000);
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}.${String(r).padStart(3, '0')}`;
}

function hexDump(hex: string): string {
  const bytes = hex.split(/\s+/).filter(Boolean).map((h) => parseInt(h, 16));
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const left = chunk.map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(48, ' ');
    const right = chunk.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
    out.push(`${i.toString(16).padStart(8, '0')}  ${left} ${right}`);
  }
  return out.join('\n');
}

/** Everything except the transport bookkeeping fields, pretty printed. */
function decodedOf(it: Item): string {
  const { t: _t, ev: _ev, s: _s, dir: _dir, raw: _raw, enc: _enc, ...rest } = it;
  void _t; void _ev; void _s; void _dir; void _raw; void _enc;
  return JSON.stringify(rest, null, 2);
}

/** Detail pane: decoded JSON, or the frame's bytes on the wire as a hex dump. */
function bodyOf(it: Item, rawHex: string | null): string {
  if (it.ev === 'policy') return it.text ?? '';
  if (rawHex !== null) return rawHex ? hexDump(rawHex) : '（这一帧没有可显示的原始字节）';
  return decodedOf(it);
}

/** Export record: one JSON object per line (same shape as the UI detail pane). */
function exportRecord(it: Item) {
  const { t, dir, len, raw: _r, enc: _e, ...decoded } = it;
  void _r; void _e;
  return { at_ms: Math.round(t * 1000), direction: dir === 'tx' ? 'out' : 'in', cmd: cmdOf(it), bytes: len ?? 0, summary: summaryOf(it), body: decoded };
}

const exportLine = (it: Item) => JSON.stringify(exportRecord(it));

function download(name: string, text: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

const stamp = () => new Date().toISOString().replace(/[:.]/g, '-');

export function App() {
  const [items, setItems] = useState<Item[]>([]);
  const [running, setRunning] = useState(true);
  const [total, setTotal] = useState(0);
  const [skipped, setSkipped] = useState(0);
  const [connected, setConnected] = useState(false);
  const [follow, setFollow] = useState(true);
  const [showRaw, setShowRaw] = useState(false);
  const [rawHex, setRawHex] = useState<string | null>(null);
  const [dir, setDir] = useState<'all' | 'tx' | 'rx'>('all');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Item | null>(null);
  const [split, setSplit] = useState(0.6);
  const [tab, setTab] = useState<'history' | 'intercept'>('history');
  const listRef = useRef<HTMLDivElement>(null);
  const appRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const es = new EventSource('/events');
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.onmessage = (e) => {
      const m = JSON.parse(e.data) as Msg;
      if (m.type === 'snapshot') {
        setItems(m.items.slice(-MAX));
        setRunning(m.running);
        setTotal(m.total);
        setSkipped(0);
        setSelected(null); // a snapshot is a fresh list (page load or 清空): nothing is selected in it
      } else if (m.type === 'item') {
        setItems((prev) => [...prev, m.item].slice(-MAX));
        setTotal((n) => n + 1);
      } else if (m.type === 'control') {
        setRunning(m.running);
      } else if (m.type === 'skipped') {
        setSkipped(m.n);
      }
    };
    return () => es.close();
  }, []);

  // follow: keep the newest row selected / the list scrolled to the top (newest first)
  useEffect(() => {
    if (follow) {
      setSelected(items[items.length - 1] ?? null);
      const el = listRef.current;
      if (el) el.scrollTop = 0;
    }
  }, [items, follow]);

  const t0 = items.length ? items[0].t : 0;
  const counts = useMemo(() => {
    let tx = 0;
    let rx = 0;
    let undecoded = 0;
    let bytes = 0;
    for (const it of items) {
      if (it.dir === 'tx') tx++;
      else rx++;
      bytes += it.len ?? 0;
      if (it.ev === 'frame' && !it.amf && it.cmd !== 0) undecoded++;
    }
    return { tx, rx, undecoded, bytes };
  }, [items]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((it) => {
      if (dir !== 'all' && it.dir !== dir) return false;
      if (!q) return true;
      return (
        cmdOf(it).toLowerCase().includes(q) ||
        kindOf(it).toLowerCase().includes(q) ||
        summaryOf(it).toLowerCase().includes(q) ||
        JSON.stringify(it.amf ?? it.raw ?? '').toLowerCase().includes(q)
      );
    });
  }, [items, dir, query]);

  const post = async (path: string, body: unknown) => {
    await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  };

  // Raw view: the bytes live server-side (never mixed into the records), fetched per frame.
  useEffect(() => {
    if (!showRaw || !selected || selected.id === undefined) {
      setRawHex(null);
      return;
    }
    const id = selected.id;
    let alive = true;
    fetch(`/raw?id=${id}`)
      .then((r) => r.json())
      .then((m: { hex?: string }) => {
        if (alive) setRawHex(m.hex ?? '');
      })
      .catch(() => {
        if (alive) setRawHex('');
      });
    return () => {
      alive = false;
    };
  }, [showRaw, selected]);

  const body = selected ? bodyOf(selected, showRaw ? rawHex : null) : '';
  const clearAll = () => {
    // Optimistic: drop the local list at once; the server answers with an empty snapshot too.
    setItems([]);
    setTotal(0);
    setSkipped(0);
    setSelected(null);
    void post('/clear', {});
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
  };

  // Drag handle for the list / body split.
  const startDrag = (e: React.PointerEvent) => {
    e.preventDefault();
    const rect = appRef.current?.getBoundingClientRect();
    if (!rect) return;
    const move = (ev: PointerEvent) => setSplit(Math.min(0.85, Math.max(0.2, (ev.clientY - rect.top) / rect.height)));
    const up = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', up);
    };
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', up);
  };

  return (
    <div className="app" ref={appRef}>
      <header className="toolbar">
        <div className="title">
          <span className="dot" data-on={connected} />
          <strong>air-hook</strong>
          <span className="muted">游戏封包监控</span>
          <span className={`badge ${running ? 'badge-rec' : 'badge-paused'}`}>{running ? '● 记录中' : '❚❚ 已暂停'}</span>
          {!connected && <span className="badge badge-err">未连接</span>}
          <div className="tabs">
            <button className={`tab ${tab === 'history' ? 'on' : ''}`} onClick={() => setTab('history')}>History</button>
            <button className={`tab ${tab === 'intercept' ? 'on' : ''}`} onClick={() => setTab('intercept')}>Intercept</button>
          </div>
        </div>
        {tab === 'history' && <div className="row-group">
          <button className={`btn ${running ? '' : 'primary'}`} onClick={() => post('/control', { running: !running })}>
            {running ? '暂停记录' : '开始记录'}
          </button>
          <button className="btn" onClick={() => download(`air-hook-${stamp()}.jsonl`, items.map(exportLine).join('\n'))} disabled={!items.length}>
            导出当前流量
          </button>
          <button className="btn" onClick={clearAll}>清空</button>
        </div>}
      </header>

      {tab === 'intercept' ? (
        <Intercept />
      ) : (
      <>

      <div className="statusbar">
        <span className="chip">共 <b>{total}</b> 条{filtered.length !== items.length && ` · 筛选 ${filtered.length} 条`}</span>
        <span className="chip chip-tx">↑ 发出 <b>{counts.tx}</b></span>
        <span className="chip chip-rx">↓ 收到 <b>{counts.rx}</b></span>
        <span className="chip">流量 <b>{(counts.bytes / 1024).toFixed(1)} KB</b></span>
        {counts.undecoded ? <span className="chip chip-warn">{counts.undecoded} 未解码</span> : null}
        {skipped ? <span className="chip" title="包含 channel=WORLD 的帧不记录">已过滤 {skipped}</span> : null}
        <span className="spacer" />
        <label className="check">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> 跟随最新
        </label>
        <select className="input" value={dir} onChange={(e) => setDir(e.target.value as 'all' | 'tx' | 'rx')}>
          <option value="all">全部方向</option>
          <option value="tx">→ 发出</option>
          <option value="rx">← 收到</option>
        </select>
        <input className="input" placeholder="筛选：命令 / 字段 / 关键词" value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>

      <div className="list card" ref={listRef} style={{ flex: `${split} 1 0%` }}>
        <table>
          <thead>
            <tr>
              <th className="w-id">#</th>
              <th className="w-time">时间</th>
              <th className="w-dir">方向</th>
              <th className="w-kind">类型</th>
              <th className="w-cmd">cmd</th>
              <th className="w-bytes">bytes</th>
              <th>summary</th>
            </tr>
          </thead>
          <tbody>
            {[...filtered].reverse().map((it, i) => {
              const sel = selected !== null && it === selected;
              return (
                <tr key={it.id ?? `${it.t}-${it.s}-${it.pkt ?? ''}-${it.dir}-${i}`} className={sel ? 'sel' : ''} onClick={() => { setFollow(false); setSelected(it); }}>
                  <td className="mono num w-id">{it.id ?? ''}</td>
                  <td className="mono w-time">{fmtTime(it.t, t0)}</td>
                  <td className="w-dir"><span className={it.dir === 'tx' ? 'dir-tx' : 'dir-rx'}><span className="dir-full">{it.dir === 'tx' ? '→ 发出' : '← 收到'}</span><span className="dir-short">{it.dir === 'tx' ? '→' : '←'}</span></span></td>
                  <td className="muted w-kind">{kindOf(it)}</td>
                  <td className="mono w-cmd" title={cmdOf(it)}>{cmdOf(it)}</td>
                  <td className="mono num w-bytes">{it.len ?? ''}</td>
                  <td className="ellipsis" title={summaryOf(it)}>{summaryOf(it)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {filtered.length === 0 && <div className="empty">{running ? (connected ? '等待游戏流量…（登录并进入游戏后出现）' : '插件未注入或游戏未运行') : '已暂停记录'}</div>}
      </div>

      <div className="splitter" onPointerDown={startDrag} />

      <div className="detail card" style={{ flex: `${1 - split} 1 0%` }}>
        <div className="detail-head">
          <span className="muted ellipsis">
            {selected
              ? `#${selected.id ?? '?'} ${selected.dir === 'tx' ? '→' : '←'} ${kindOf(selected)} ${cmdOf(selected)} · ${selected.len ?? 0} bytes` +
                (selected.ext !== undefined ? ` · ext ${selected.ext}` : '') +
                (selected.room !== undefined ? ` · room ${selected.room}` : '') +
                (selected.pkt !== undefined ? ` · pkt ${selected.pkt}` : '') +
                (selected.seq !== undefined ? ` · seq ${selected.seq}` : '')
              : '未选择消息'}
          </span>
          <div className="row-group">
            <label className="check">
              <input type="checkbox" checked={showRaw} onChange={(e) => setShowRaw(e.target.checked)} /> 原始数据
            </label>
            <button className="btn sm" onClick={() => download(`message-${stamp()}-${selected ? cmdOf(selected) : ''}.json`, JSON.stringify(exportRecord(selected!), null, 2))} disabled={!selected}>导出</button>
            <button className="btn sm" onClick={() => copy(body)} disabled={!body}>复制</button>
          </div>
        </div>
        <pre className="code">{body}</pre>
      </div>
      </>
      )}
    </div>
  );
}
