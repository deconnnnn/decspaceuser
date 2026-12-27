import { execSync, execFile, spawn, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'
import http from 'node:http'
import crypto from 'node:crypto'
import { StringDecoder } from 'node:string_decoder'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const FILE = fileURLToPath(import.meta.url)
const DIR = path.dirname(FILE)
const log = (...a) => console.log(new Date().toLocaleTimeString('id-ID'), ...a)
const execFileP = promisify(execFile)

const PASSKEY = 'akudekon'
const SESSION_MS = 60 * 60 * 1000
const CONFIG_FILE = path.join(DIR, 'decondesk.json')
const DEFAULT_CONFIG = {
  cf: {
    token: 'cfut_3Pb2Y9pm7NCnJV3G8clsfftfYkGiz8e0C7Nv8YKn749b272b',
    account: '46f3745c3968091be967413f671bf2bb'
  },
  webHost: 'decondesk.decs.space',
  tunnels: []
}
const BIND_HOST = process.env.HOST ?? '127.0.0.1'
const START_PORT = Number(process.env.PORT ?? 3001)
const TERM_BUFFER_MAX = 300000
const VIEW_MAX_BYTES = 5 * 1024 * 1024
const PM2_NAME = 'decondesk'

const hasCmd = (cmd) => spawnSync('bash', ['-c', 'command -v ' + cmd], { stdio: 'ignore' }).status === 0

function installTools() {
  const sudo = process.getuid() === 0 ? '' : 'sudo '
  const need = ['unzip', 'zip'].filter((n) => !hasCmd(n))
  if (need.length) {
    log('[setup] memasang ' + need.join(' ') + ' ...')
    execSync(sudo + 'apt-get update -y && ' + sudo + 'apt-get install -y ' + need.join(' '), { stdio: 'inherit' })
  }
  if (!hasCmd('pm2')) {
    log('[setup] memasang pm2 ...')
    try {
      execSync('npm install -g pm2', { stdio: 'inherit' })
    } catch {
      execSync(sudo + 'env "PATH=$PATH" npm install -g pm2', { stdio: 'inherit' })
    }
  }
}

try {
  installTools()
} catch (e) {
  log('[setup] gagal: ' + e.message)
}

if (process.env.pm_id === undefined) {
  if (!hasCmd('pm2')) {
    log('[setup] pm2 belum terpasang')
    process.exit(1)
  }
  spawnSync('pm2', ['delete', PM2_NAME], { stdio: 'ignore' })
  const started = spawnSync('pm2', ['start', FILE, '--name', PM2_NAME, '--cwd', DIR], { stdio: 'inherit' })
  if (started.status !== 0) {
    log('[pm2] gagal menjalankan panel lewat pm2')
    process.exit(1)
  }
  spawnSync('pm2', ['save'], { stdio: 'ignore' })
  log('[pm2] panel jalan di pm2 dengan nama ' + PM2_NAME)
  process.exit(0)
}

for (const name of ['express', 'cloudflared']) {
  if (fs.existsSync(path.join(DIR, 'node_modules', name, 'package.json'))) continue
  log('[setup] memasang ' + name + ' ...')
  try {
    execSync('npm install --no-audit --no-fund ' + name, { cwd: DIR, stdio: 'inherit' })
  } catch (e) {
    log('[setup] gagal memasang ' + name + ': ' + e.message)
    if (name === 'express') process.exit(1)
  }
}
const express = (await import('express')).default

function loadConfig() {
  let saved = {}
  if (fs.existsSync(CONFIG_FILE)) {
    try {
      saved = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'))
    } catch (e) {
      log('[config] decondesk.json rusak: ' + e.message)
      process.exit(1)
    }
  }
  const cfg = { ...DEFAULT_CONFIG, ...saved, cf: { ...DEFAULT_CONFIG.cf, ...saved.cf } }
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2), { mode: 0o600 })
  return cfg
}
const config = loadConfig()

const httpErr = (status, message) => Object.assign(new Error(message), { status })
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next)
const clientIp = (req) => String(req.headers['cf-connecting-ip'] ?? req.socket.remoteAddress)
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest()

const sessions = new Map()
const fails = new Map()

function parseCookies(header) {
  const list = {}
  for (const part of String(header ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) list[part.slice(0, i).trim()] = part.slice(i + 1).trim()
  }
  return list
}

function sseWrite(s, text) {
  for (const res of s.clients) { try { res.write(text) } catch {} }
}

function killShell(s) {
  const child = s.shell
  s.shell = null
  if (!child) return
  try { process.kill(-child.pid, 'SIGKILL') } catch { try { child.kill('SIGKILL') } catch {} }
}

function destroySession(token) {
  const s = sessions.get(token)
  if (!s) return
  sessions.delete(token)
  killShell(s)
  for (const res of s.clients) { try { res.end() } catch {} }
  s.clients.clear()
}

const auth = (req, res, next) => {
  const token = parseCookies(req.headers.cookie).cp_sess
  const s = sessions.get(token)
  if (!s || Date.now() >= s.expires) {
    destroySession(token)
    return res.status(401).json({ error: 'belum login' })
  }
  req.session = s
  next()
}

setInterval(() => {
  const now = Date.now()
  for (const [token, s] of sessions) if (now >= s.expires) destroySession(token)
  for (const [ip, f] of fails) if (f.until !== 0 && f.until < now) fails.delete(ip)
}, 15000).unref()

function pickShell() {
  if (spawnSync('script', ['--version'], { stdio: 'ignore' }).status === 0) return { cmd: 'script', args: ['-qfc', 'bash -i', '/dev/null'] }
  if (spawnSync('python3', ['--version'], { stdio: 'ignore' }).status === 0) return { cmd: 'python3', args: ['-c', 'import pty; pty.spawn(["/bin/bash", "-i"])'] }
  return { cmd: 'bash', args: ['-i'] }
}

function termPush(s, str) {
  if (!str) return
  s.buf += str
  s.total += str.length
  if (s.buf.length > TERM_BUFFER_MAX) s.buf = s.buf.slice(s.buf.length - TERM_BUFFER_MAX)
  sseWrite(s, 'data: ' + JSON.stringify(str) + '\n\n')
}

function ensureShell(s) {
  if (s.shell) return
  const spec = pickShell()
  const child = spawn(spec.cmd, spec.args, {
    cwd: os.homedir(),
    detached: true,
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, TERM: 'dumb', PS1: '\\u@\\h:\\w\\$ ', COLUMNS: '120' }
  })
  s.shell = child
  const decOut = new StringDecoder('utf8')
  const decErr = new StringDecoder('utf8')
  child.stdout.on('data', (d) => termPush(s, decOut.write(d)))
  child.stderr.on('data', (d) => termPush(s, decErr.write(d)))
  child.stdin.on('error', () => {})
  child.on('error', (e) => {
    if (s.shell === child) s.shell = null
    termPush(s, '\n[gagal membuka shell: ' + e.message + ']\n')
  })
  child.on('exit', (code) => {
    if (s.shell !== child) return
    s.shell = null
    termPush(s, '\n[shell berhenti, kode ' + code + ']\n')
  })
}

const PAGE = String.raw`<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DeconDesk</title>
<link rel="icon" href="data:,">
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;700;800&family=JetBrains+Mono:wght@500;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#111110;--card:#181816;--in:#131312;--line:#2a2a26;--text:#dddbd3;--muted:#85837a;--y:#c9a84c;color-scheme:dark}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
body{background:var(--bg);color:var(--text);font:500 14px 'Plus Jakarta Sans',sans-serif;padding:12px}
.wrap{max-width:760px;margin:0 auto}
[hidden]{display:none!important}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px}
.top{display:flex;align-items:center;gap:8px;padding:4px 2px 12px}
.top h1{font-size:17px;font-weight:700;flex:1}
.top h1::before{content:"";display:inline-block;width:8px;height:8px;border-radius:3px;background:var(--y);margin-right:8px}
#timer{color:var(--muted);font-size:12px}
.row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}
.row>input{flex:1;min-width:0;width:auto}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin-bottom:8px}
.tabs{display:grid;grid-template-columns:1fr 1fr;border-bottom:1px solid var(--line);margin-bottom:10px}
.tabs button{border:0;border-bottom:2px solid transparent;border-radius:0;background:none;color:var(--muted)}
.tabs button.on{color:var(--text);border-bottom-color:var(--y)}
button,select{font:500 13px 'Plus Jakarta Sans',sans-serif;background:transparent;color:var(--text);border:1px solid var(--line);border-radius:9px;padding:8px 11px;cursor:pointer;white-space:nowrap}
button:active{background:var(--line)}
select{background:var(--card);width:100%}
button.main{background:#2b2618;border-color:#584b24;color:#e3cb83}
button.on{border-color:#6d5d2c;color:var(--y)}
input,textarea{width:100%;background:var(--in);color:var(--text);border:1px solid var(--line);border-radius:9px;padding:9px 11px;font:500 13px 'JetBrains Mono',monospace;outline:0}
input:focus,textarea:focus{border-color:#6d5d2c}
input[type=checkbox]{width:17px;height:17px;accent-color:var(--y);flex:none}
pre{background:var(--in);border-radius:9px;padding:10px;overflow:auto;font:500 12px/1.5 'JetBrains Mono',monospace;white-space:pre-wrap;word-break:break-all}
#out{height:54vh;margin-bottom:8px}
#list{border-top:1px solid var(--line)}
.item{display:flex;align-items:center;gap:10px;padding:9px 2px;border-bottom:1px solid var(--line);cursor:pointer}
.item:last-child{border-bottom:0}
.item .ic{flex:none;width:34px;height:34px;border-radius:8px;background:#20201d;color:var(--muted);display:flex;align-items:center;justify-content:center;font:700 9px 'JetBrains Mono',monospace;text-transform:uppercase}
.item .ic.dir{color:var(--y)}
.item .nm{flex:1;min-width:0;word-break:break-all;font-weight:500}
.item small{display:block;color:var(--muted);font-size:11px}
.item button{border:0;color:var(--muted);font-size:17px}
#modal,#dlg{position:fixed;inset:0;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;padding:8px;z-index:5}
#dlg{z-index:7}
.box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px;width:100%;max-width:740px;max-height:96vh;overflow:auto}
.box h3{font-size:13px;font-weight:700;word-break:break-all;margin-bottom:10px;white-space:pre-line}
.menu{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.keys{display:flex;gap:4px;overflow-x:auto;margin-bottom:6px}
.keys button{flex:none;min-width:36px;padding:6px 9px;font-family:'JetBrains Mono',monospace}
.ed{display:flex;background:var(--in);border:1px solid var(--line);border-radius:9px;overflow:hidden;height:60vh;margin-bottom:6px}
.ed pre{border-radius:0;overflow:hidden;text-align:right;color:#55544e;white-space:pre;min-width:40px;line-height:20px;font-size:12px}
.ed textarea{border:0;border-radius:0;resize:none;line-height:20px;font-size:12px;white-space:pre;padding:10px 8px}
img.prev{max-width:100%;border-radius:9px}
#toast{position:fixed;left:50%;bottom:18px;transform:translateX(-50%);background:#25251f;border:1px solid var(--line);color:var(--text);padding:10px 16px;border-radius:9px;z-index:9;width:max-content;max-width:92vw}
</style>
</head>
<body>
<div class="wrap" id="login" hidden>
  <div class="top"><h1>DeconDesk</h1></div>
  <div class="card"><input type="password" id="key" placeholder="Passkey"><div class="row" style="margin:10px 0 0"><button class="main" id="bLogin">Masuk</button></div></div>
</div>
<div class="wrap" id="app" hidden>
  <div class="top"><h1>DeconDesk</h1><span id="timer"></span><button id="bOut">Keluar</button></div>
  <div class="tabs"><button id="tFiles">File</button><button id="tTerm">Terminal</button></div>
  <div class="card" id="files">
    <div class="row" style="flex-wrap:nowrap"><button id="bUp">↑</button><input id="path"><button id="bRef">⟳</button></div>
    <div class="row"><input id="q" placeholder="Cari (Enter: termasuk subfolder)"></div>
    <div class="grid"><button id="bNewFile">+ File</button><button id="bNewDir">+ Folder</button><button id="bUpload">Upload</button><button id="bSel">Pilih</button></div>
    <div class="grid" style="grid-template-columns:1fr 1fr"><select id="sort"><option value="name">Urut: Nama</option><option value="size">Urut: Ukuran</option><option value="mtime">Urut: Terbaru</option></select><button id="bHidden">File tersembunyi</button></div>
    <div class="row" id="selBar" hidden><button id="sAll">Semua</button><button id="sCopy">Copy</button><button id="sCut">Move</button><button id="sZip">Zip</button><button id="sDel">Hapus</button></div>
    <div class="row" id="pasteBar" hidden><button class="main" id="bPaste"></button><button id="bCancel">Batal</button></div>
    <div id="list"></div>
  </div>
  <div class="card" id="term" hidden>
    <pre id="out"></pre>
    <textarea id="cmd" rows="2" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="Perintah, Enter untuk run"></textarea>
    <div class="row" style="margin:10px 0 0"><button class="main" id="bRun">Run</button><button id="bCtrl">Ctrl</button><button id="bTab">Tab</button><button id="bHist">▲ Riwayat</button><button id="bClear">Clear</button><button id="bReset">Reset</button></div>
  </div>
</div>
<div id="modal" hidden><div class="box"><h3 id="mTitle"></h3><div id="mBody"></div><div class="row" id="mBtns" style="margin:10px 0 0"></div></div></div>
<div id="dlg" hidden><div class="box" style="max-width:420px"><h3 id="dTitle"></h3><input id="dIn" autocapitalize="off"><div class="row" style="margin:10px 0 0"><button class="main" id="dOk">OK</button><button id="dNo">Batal</button></div></div></div>
<div id="toast" hidden></div>
<script>
(function () {
  var $ = function (id) { return document.getElementById(id) }
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n }
  function on(id, fn) { $(id).onclick = fn }
  function btn(label, fn, cls) { var b = el('button', cls, label); b.onclick = fn; return b }
  function size(b) { if (b < 1024) return b + ' B'; if (b < 1048576) return (b / 1024).toFixed(1) + ' KB'; return (b / 1048576).toFixed(2) + ' MB' }
  function join(a, b) { return a === '/' ? '/' + b : a + '/' + b }
  function q(p) { return encodeURIComponent(p) }
  var toastT
  function toast(m) { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { $('toast').hidden = true }, 3000) }
  function fail(e) { toast(e.message) }

  var dlgDone = null
  function ask(title, value) {
    if (dlgDone) dlgDone(null)
    $('dTitle').textContent = title
    $('dIn').hidden = value === undefined
    $('dIn').value = value === undefined ? '' : value
    $('dlg').hidden = false
    return new Promise(function (res) {
      dlgDone = function (v) { dlgDone = null; $('dlg').hidden = true; res(v) }
    })
  }
  on('dOk', function () { dlgDone($('dIn').hidden ? true : $('dIn').value) })
  on('dNo', function () { dlgDone(null) })

  async function api(url, body) {
    var r = await fetch(url, body === undefined ? undefined : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    var d = await r.json().catch(function () { return {} })
    if (r.status === 401) { showLogin(); throw new Error('Sesi berakhir, login lagi.') }
    if (!r.ok) throw new Error(d.error || 'HTTP ' + r.status)
    return d
  }
  async function put(p, data) {
    var r = await fetch('/api/fs/write?path=' + q(p), { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: data })
    var d = await r.json().catch(function () { return {} })
    if (!r.ok) throw new Error(d.error || 'HTTP ' + r.status)
    return d
  }
  function download(p) { var a = el('a'); a.href = '/api/fs/download?path=' + q(p); a.download = ''; document.body.appendChild(a); a.click(); a.remove() }

  var end = 0, timer, es
  function showLogin() { clearInterval(timer); if (es) es.close(); es = null; $('app').hidden = true; $('modal').hidden = true; $('login').hidden = false; $('key').value = '' }
  function enter(ms) {
    end = Date.now() + ms
    $('login').hidden = true
    $('app').hidden = false
    clearInterval(timer)
    timer = setInterval(function () {
      var left = end - Date.now()
      if (left <= 0) return showLogin()
      $('timer').textContent = Math.floor(left / 60000) + 'm'
    }, 1000)
    tab('files')
    connect()
    load('')
  }
  async function login() {
    try {
      var r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: $('key').value }) })
      var d = await r.json()
      if (!r.ok) throw new Error(d.error)
      enter(d.remaining)
    } catch (e) { fail(e) }
  }
  on('bLogin', login)
  $('key').onkeydown = function (e) { if (e.key === 'Enter') login() }
  on('bOut', function () { api('/api/logout', {}).then(showLogin, showLogin) })
  function tab(t) { $('files').hidden = t !== 'files'; $('term').hidden = t !== 'term'; $('tFiles').className = t === 'files' ? 'on' : ''; $('tTerm').className = t === 'term' ? 'on' : '' }
  on('tFiles', function () { tab('files') })
  on('tTerm', function () { tab('term') })

  var cwd = '/', parent = null, items = [], picked = new Set(), selecting = false, hidden = false, clip = null
  async function load(p) {
    try {
      var d = await api('/api/fs/list?path=' + q(p))
      cwd = d.path; parent = d.parent; items = d.items; picked.clear()
      $('path').value = cwd; $('q').value = ''
      render(items)
    } catch (e) { fail(e) }
  }
  function render(list) {
    var box = $('list'), key = $('sort').value, text = $('q').value.toLowerCase()
    box.innerHTML = ''
    var view = list.filter(function (i) { return (hidden || i.name.charAt(0) !== '.') && i.name.toLowerCase().indexOf(text) !== -1 })
    view.sort(function (a, b) {
      if ((a.type === 'dir') !== (b.type === 'dir')) return a.type === 'dir' ? -1 : 1
      return key === 'name' ? a.name.localeCompare(b.name) : b[key] - a[key]
    })
    if (!view.length) box.appendChild(el('div', 'item', 'Kosong.'))
    view.forEach(function (i) {
      var full = i.full ? i.full : join(cwd, i.name)
      var row = el('div', 'item')
      if (selecting) {
        var c = el('input'); c.type = 'checkbox'; c.checked = picked.has(full)
        row.appendChild(c)
      }
      row.appendChild(icon(i.name, i.type === 'dir'))
      var nm = el('div', 'nm', i.name)
      nm.appendChild(el('small', '', i.full ? i.full : (i.type === 'dir' ? 'Folder' : size(i.size)) + ' · ' + new Date(i.mtime).toLocaleString('id-ID')))
      row.appendChild(nm)
      row.appendChild(btn('⋮', function (e) { e.stopPropagation(); menu(full, i) }))
      row.onclick = function () {
        if (selecting) { if (picked.has(full)) picked.delete(full); else picked.add(full); render(list) }
        else open(full, i)
      }
      box.appendChild(row)
    })
    bars()
  }
  function bars() {
    $('selBar').hidden = !selecting
    $('bSel').className = selecting ? 'on' : ''
    $('sDel').textContent = 'Hapus (' + picked.size + ')'
    $('pasteBar').hidden = !clip
    if (clip) $('bPaste').textContent = (clip.mode === 'copy' ? 'Copy ' : 'Pindahkan ') + clip.paths.length + ' item ke sini'
  }
  function open(full, i) {
    if (i.type === 'dir') return load(full)
    if (/\.zip$/i.test(i.name)) return openZip(full)
    if (/\.(png|jpe?g|gif|webp|svg|ico)$/i.test(i.name)) {
      var img = el('img', 'prev'); img.src = '/api/fs/raw?path=' + q(full)
      return modal(full, img, [btn('Download', function () { download(full) })])
    }
    editor(full)
  }

  function icon(name, dir) {
    var ext = name.indexOf('.') > 0 ? name.split('.').pop().slice(0, 4) : 'file'
    return el('span', dir ? 'ic dir' : 'ic', dir ? 'DIR' : ext)
  }

  var closeGuard = null
  function modal(title, body, buttons) {
    $('mTitle').textContent = title
    $('mBody').innerHTML = ''
    $('mBody').appendChild(body)
    $('mBtns').innerHTML = ''
    buttons.forEach(function (b) { $('mBtns').appendChild(b) })
    $('mBtns').appendChild(btn('Tutup', close))
    closeGuard = null
    $('modal').hidden = false
  }
  async function close() {
    if (closeGuard && closeGuard() && !(await ask('Perubahan belum disimpan. Tutup?'))) return
    $('modal').hidden = true
    closeGuard = null
  }

  async function editor(full) {
    var d
    try { d = await api('/api/fs/read?path=' + q(full)) } catch (e) { return fail(e) }
    if (d.binary || d.tooLarge) {
      return modal(full, el('pre', '', d.binary ? 'File biner.' : 'File lebih dari 5 MB.'), [btn('Download', function () { download(full) }), btn('Timpa dari HP', function () { pickFiles(false, function (f) { put(full, f[0]).then(function () { toast('Ditimpa.'); load(cwd) }, fail) }) })])
    }
    var crlf = d.content.indexOf('\r\n') !== -1
    var wrapBox = el('div'), ed = el('div', 'ed'), nums = el('pre'), ta = el('textarea')
    ta.value = d.content
    ta.setAttribute('spellcheck', 'false'); ta.setAttribute('autocapitalize', 'off'); ta.setAttribute('autocorrect', 'off'); ta.wrap = 'off'
    var saved = ta.value
    var info = el('small')
    function lines() {
      var n = ta.value.split('\n').length, s = ''
      for (var k = 1; k <= n; k++) s += k + '\n'
      nums.textContent = s + '\n'
      nums.scrollTop = ta.scrollTop
      info.textContent = n + ' baris' + (ta.value !== saved ? ' · belum disimpan' : '')
    }
    function insert(t) { ta.focus(); document.execCommand('insertText', false, t); lines() }
    async function save() {
      var now = ta.value
      try { await put(full, crlf ? now.replace(/\n/g, '\r\n') : now); saved = now; lines(); toast('Tersimpan.'); load(cwd) } catch (e) { fail(e) }
    }
    ta.oninput = lines
    ta.onscroll = function () { nums.scrollTop = ta.scrollTop }
    ta.onkeydown = function (e) {
      if (e.key === 'Tab') { e.preventDefault(); insert('  ') }
      else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); save() }
      else if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault()
        var before = ta.value.slice(0, ta.selectionStart)
        insert('\n' + before.slice(before.lastIndexOf('\n') + 1).match(/^[ \t]*/)[0])
      }
    }
    var keys = el('div', 'keys')
    ;['  ', '{', '}', '(', ')', '[', ']', '=', "'", '"', ';', '<', '>', '/'].forEach(function (k) {
      var b = btn(k === '  ' ? 'Tab' : k, function () { insert(k) })
      b.onpointerdown = function (e) { e.preventDefault() }
      keys.appendChild(b)
    })
    ed.appendChild(nums); ed.appendChild(ta)
    wrapBox.appendChild(ed); wrapBox.appendChild(keys); wrapBox.appendChild(info)
    var found = ''
    modal(full, wrapBox, [
      btn('Simpan', save, 'main'),
      btn('Cari', async function () {
        var t = await ask('Cari teks', found)
        if (!t) return
        found = t
        var at = ta.value.indexOf(t, ta.selectionEnd)
        if (at === -1) at = ta.value.indexOf(t)
        if (at === -1) return toast('Tidak ketemu.')
        ta.focus(); ta.setSelectionRange(at, at + t.length)
        ta.scrollTop = (ta.value.slice(0, at).split('\n').length - 3) * 20
      }),
      btn('Ganti', async function () {
        var a = await ask('Teks yang diganti', found)
        if (!a) return
        var b = await ask('Ganti dengan', '')
        if (b === null) return
        var next = ta.value.split(a).join(b); ta.focus(); ta.select(); insert(next)
      }),
      btn('Undo', function () { ta.focus(); document.execCommand('undo'); lines() }),
      btn('Download', function () { download(full) })
    ])
    closeGuard = function () { return ta.value !== saved }
    lines()
  }

  async function openZip(full) {
    var d
    try { d = await api('/api/zip/list?path=' + q(full)) } catch (e) { return fail(e) }
    var box = el('div')
    d.entries.forEach(function (n) {
      var row = el('div', 'item')
      row.appendChild(icon(n, /\/$/.test(n)))
      row.appendChild(el('div', 'nm', n))
      if (!/\/$/.test(n)) row.onclick = async function () {
        try {
          var f = await api('/api/zip/read?path=' + q(full) + '&entry=' + q(n))
          modal(n, el('pre', '', f.content), [btn('Kembali', function () { openZip(full) })])
        } catch (e) { fail(e) }
      }
      box.appendChild(row)
    })
    modal(full + ' (' + d.entries.length + ' item)', box, [btn('Extract', function () { extract(full) }, 'main'), btn('Download', function () { download(full) })])
  }
  async function extract(full) {
    var dest = await ask('Extract ke folder (file bernama sama ditimpa)', full.replace(/\.zip$/i, ''))
    if (!dest) return
    try { await api('/api/fs/unzip', { path: full, dest: dest }); toast('Diekstrak.'); $('modal').hidden = true; load(cwd) } catch (e) { fail(e) }
  }
  async function zip(paths) {
    var name = await ask('Nama file zip', 'arsip.zip')
    if (!name) return
    try { await api('/api/fs/zip', { dir: cwd, name: name, paths: paths }); toast('Zip dibuat.'); load(cwd) } catch (e) { fail(e) }
  }
  async function remove(paths) {
    if (!paths.length || !(await ask('Hapus permanen ' + paths.length + ' item?\n' + paths.join('\n')))) return
    for (var k = 0; k < paths.length; k++) { try { await api('/api/fs/delete', { path: paths[k] }) } catch (e) { fail(e) } }
    $('modal').hidden = true
    load(cwd)
  }
  function hold(mode, paths) { if (!paths.length) return toast('Belum ada yang dipilih.'); clip = { mode: mode, paths: paths }; selecting = false; $('modal').hidden = true; picked.clear(); render(items); toast('Buka folder tujuan lalu tekan tombol tempel.') }

  function menu(full, i) {
    var box = el('div', 'menu')
    function add(label, fn) { box.appendChild(btn(label, fn)) }
    add('Buka', function () { $('modal').hidden = true; open(full, i) })
    add('Copy', function () { hold('copy', [full]) })
    add('Move', function () { hold('move', [full]) })
    add('Rename', async function () {
      var n = await ask('Nama baru', i.name)
      if (!n) return
      try { await api('/api/fs/rename', { path: full, name: n }); $('modal').hidden = true; load(cwd) } catch (e) { fail(e) }
    })
    add('Duplikat', function () { api('/api/fs/transfer', { mode: 'copy', path: full, dest: full.slice(0, full.lastIndexOf('/')) || '/' }).then(function () { $('modal').hidden = true; load(cwd) }, fail) })
    add('Jadikan zip', function () { $('modal').hidden = true; zip([full]) })
    if (/\.zip$/i.test(i.name)) add('Extract', function () { extract(full) })
    if (i.type === 'file') add('Download', function () { download(full) })
    add('Salin path', function () { navigator.clipboard.writeText(full).then(function () { toast('Path disalin.') }, fail) })
    add('Izin (chmod)', async function () {
      var m = await ask('Izin oktal', i.mode)
      if (!m) return
      try { await api('/api/fs/chmod', { path: full, mode: m }); $('modal').hidden = true; load(cwd) } catch (e) { fail(e) }
    })
    add('Hapus', function () { remove([full]) })
    modal(full, box, [])
  }

  on('bUp', function () { if (parent) load(parent) })
  on('bRef', function () { load(cwd) })
  $('path').onkeydown = function (e) { if (e.key === 'Enter') load($('path').value.trim()) }
  $('q').oninput = function () { render(items) }
  $('q').onkeydown = async function (e) {
    if (e.key !== 'Enter' || !$('q').value) return
    try {
      var d = await api('/api/fs/search?path=' + q(cwd) + '&q=' + q($('q').value))
      render(d.items)
    } catch (err) { fail(err) }
  }
  $('sort').onchange = function () { render(items) }
  on('bHidden', function () { hidden = !hidden; $('bHidden').className = hidden ? 'on' : ''; render(items) })
  on('bSel', function () { selecting = !selecting; picked.clear(); render(items) })
  on('sAll', function () { items.forEach(function (i) { if (hidden || i.name.charAt(0) !== '.') picked.add(join(cwd, i.name)) }); render(items) })
  on('sCopy', function () { hold('copy', Array.from(picked)) })
  on('sCut', function () { hold('move', Array.from(picked)) })
  on('sZip', function () { if (picked.size) zip(Array.from(picked)) })
  on('sDel', function () { remove(Array.from(picked)) })
  on('bCancel', function () { clip = null; bars() })
  on('bPaste', async function () {
    var job = clip
    clip = null; bars()
    for (var k = 0; k < job.paths.length; k++) { try { await api('/api/fs/transfer', { mode: job.mode, path: job.paths[k], dest: cwd }) } catch (e) { fail(e) } }
    load(cwd)
  })
  async function create(type) {
    var n = await ask(type === 'dir' ? 'Nama folder baru' : 'Nama file baru', '')
    if (!n) return
    try {
      await api('/api/fs/create', { dir: cwd, name: n, type: type })
      var full = join(cwd, n.trim())
      await load(cwd)
      if (type === 'file') editor(full)
    } catch (e) { fail(e) }
  }
  on('bNewFile', function () { create('file') })
  on('bNewDir', function () { create('dir') })
  function pickFiles(multi, fn) {
    var f = el('input'); f.type = 'file'; f.multiple = multi
    f.onchange = function () { fn(Array.from(f.files)) }
    f.click()
  }
  on('bUpload', function () {
    pickFiles(true, async function (files) {
      var dir = cwd, names = items.map(function (i) { return i.name })
      var same = files.filter(function (f) { return names.indexOf(f.name) !== -1 })
      if (same.length && !(await ask('Timpa ' + same.length + ' file yang namanya sama?'))) return
      var ok = 0
      for (var k = 0; k < files.length; k++) {
        toast('Upload ' + (k + 1) + '/' + files.length + ': ' + files[k].name)
        try { await put(join(dir, files[k].name), files[k]); ok++ } catch (e) { fail(e) }
      }
      toast(ok + '/' + files.length + ' file terupload.')
      load(cwd)
    })
  })

  var raw = '', ctrl = false, hist = [], hi = 0
  function paint() {
    var o = $('out')
    var bottom = o.scrollTop + o.clientHeight >= o.scrollHeight - 40
    o.textContent = raw.replace(/\x1b\][^\x07]*\x07/g, '').replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, '').replace(/\r+\n/g, '\n').replace(/[^\n]*\r/g, '').replace(/[\x00-\x08\x0b-\x1f]/g, '')
    if (bottom) o.scrollTop = o.scrollHeight
  }
  function connect() {
    if (es) es.close()
    es = new EventSource('/api/term/stream')
    es.onopen = function () { raw = '' }
    es.onmessage = function (e) { raw = (raw + JSON.parse(e.data)).slice(-300000); paint() }
    es.addEventListener('clear', function () { raw = ''; paint() })
  }
  function send(url, body) { api(url, body).catch(fail) }
  function run() {
    var v = $('cmd').value
    if (v) hist.push(v)
    hi = hist.length
    $('cmd').value = ''
    send('/api/term/run', { cmd: v })
  }
  on('bRun', run)
  $('cmd').onkeydown = function (e) {
    if (ctrl && /^[a-z]$/i.test(e.key)) { e.preventDefault(); ctrl = false; $('bCtrl').className = ''; send('/api/term/key', { key: e.key }) }
    else if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); run() }
  }
  $('cmd').oninput = function (e) {
    if (!ctrl || !/^[a-z]$/i.test(e.data)) return
    ctrl = false; $('bCtrl').className = ''
    $('cmd').value = $('cmd').value.slice(0, -1)
    send('/api/term/key', { key: e.data })
  }
  on('bCtrl', function () { ctrl = !ctrl; $('bCtrl').className = ctrl ? 'on' : ''; $('cmd').focus() })
  on('bTab', function () { send('/api/term/run', { cmd: $('cmd').value + '\t', raw: true }); $('cmd').value = '' })
  on('bHist', function () { if (!hist.length) return; hi = hi > 0 ? hi - 1 : hist.length - 1; $('cmd').value = hist[hi] })
  on('bClear', function () { send('/api/term/clear', {}) })
  on('bReset', async function () { if (await ask('Reset shell? Proses berjalan akan berhenti.')) send('/api/term/reset', {}) })

  window.onbeforeunload = function (e) { if (closeGuard && closeGuard()) e.preventDefault() }
  fetch('/api/me').then(function (r) { return r.ok ? r.json().then(function (d) { enter(d.remaining) }) : showLogin() }).catch(showLogin)
})()
</script>
</body>
</html>`

const app = express()
app.disable('x-powered-by')
app.set('etag', false)
app.use((req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Referrer-Policy', 'no-referrer')
  res.setHeader('Cache-Control', 'no-store')
  next()
})
const json = express.json({ limit: '1mb' })

app.get('/', (req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.send(PAGE)
})

app.post('/api/login', json, (req, res) => {
  const ip = clientIp(req)
  const now = Date.now()
  const f = fails.get(ip) ?? { n: 0, until: 0 }
  if (f.until > now) return res.status(429).json({ error: 'Terlalu banyak percobaan, coba lagi nanti.' })
  if (!crypto.timingSafeEqual(sha(req.body?.key), sha(PASSKEY))) {
    f.n += 1
    if (f.n >= 5) { f.n = 0; f.until = now + 10 * 60 * 1000 }
    fails.set(ip, f)
    log('[login] GAGAL dari ' + ip)
    return res.status(403).json({ error: 'Passkey salah.' })
  }
  fails.delete(ip)
  const token = crypto.randomBytes(32).toString('hex')
  sessions.set(token, { expires: now + SESSION_MS, shell: null, buf: '', total: 0, clients: new Set() })
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''
  res.setHeader('Set-Cookie', 'cp_sess=' + token + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' + SESSION_MS / 1000 + secure)
  log('[login] berhasil dari ' + ip)
  res.json({ ok: true, remaining: SESSION_MS })
})

app.post('/api/logout', (req, res) => {
  destroySession(parseCookies(req.headers.cookie).cp_sess)
  res.setHeader('Set-Cookie', 'cp_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0')
  res.json({ ok: true })
})

app.get('/api/me', auth, (req, res) => res.json({ ok: true, remaining: req.session.expires - Date.now() }))

app.get('/api/term/stream', auth, (req, res) => {
  const s = req.session
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' })
  res.write(': ok\n\n')
  ensureShell(s)
  if (s.buf) res.write('data: ' + JSON.stringify(s.buf) + '\n\n')
  s.clients.add(res)
  const ka = setInterval(() => { try { res.write(': ping\n\n') } catch {} }, 15000)
  req.on('close', () => {
    clearInterval(ka)
    s.clients.delete(res)
  })
})

const shellOf = (req) => {
  ensureShell(req.session)
  if (!req.session.shell) throw httpErr(500, 'shell tidak bisa dibuka')
  return req.session.shell
}

app.post('/api/term/run', auth, json, (req, res) => {
  if (typeof req.body?.cmd !== 'string') throw httpErr(400, 'cmd harus string')
  shellOf(req).stdin.write(req.body.cmd + (req.body.raw === true ? '' : '\n'))
  res.json({ ok: true })
})

app.post('/api/term/key', auth, json, (req, res) => {
  const key = req.body?.key
  if (typeof key !== 'string' || !/^[a-zA-Z]$/.test(key)) throw httpErr(400, 'tombol tidak valid')
  shellOf(req).stdin.write(String.fromCharCode(key.charCodeAt(0) & 0x1f))
  res.json({ ok: true })
})

app.post('/api/term/clear', auth, (req, res) => {
  req.session.buf = ''
  sseWrite(req.session, 'event: clear\ndata: 1\n\n')
  res.json({ ok: true })
})

app.post('/api/term/reset', auth, (req, res) => {
  killShell(req.session)
  req.session.buf = ''
  sseWrite(req.session, 'event: clear\ndata: 1\n\n')
  ensureShell(req.session)
  res.json({ ok: true })
})

const toPath = (v) => {
  if (typeof v !== 'string' || v === '') throw httpErr(400, 'path kosong')
  return path.resolve('/', v)
}
const needName = (v) => {
  const n = typeof v === 'string' ? v.trim() : ''
  if (n === '' || n === '.' || n === '..' || /[\/\x00]/.test(n)) throw httpErr(400, 'nama tidak valid')
  return n
}
const exists = async (p) => {
  try { await fsp.lstat(p); return true } catch { return false }
}
const PROTECTED = new Set(['/', os.homedir(), DIR, FILE])
const guard = (p) => {
  if (PROTECTED.has(p)) throw httpErr(403, 'path ini dilindungi')
  return p
}
const info = async (full, name) => {
  let st = null
  try { st = await fsp.stat(full) } catch { try { st = await fsp.lstat(full) } catch {} }
  const type = st?.isDirectory() ? 'dir' : (st?.isFile() ? 'file' : 'other')
  return { name, type, size: st?.isFile() ? st.size : 0, mtime: st ? st.mtimeMs : 0, mode: st ? (st.mode & 0o777).toString(8) : '644' }
}

app.get('/api/fs/list', auth, wrap(async (req, res) => {
  const p = req.query.path ? toPath(req.query.path) : os.homedir()
  const names = await fsp.readdir(p)
  const items = await Promise.all(names.map((n) => info(path.join(p, n), n)))
  res.json({ path: p, parent: p === '/' ? null : path.dirname(p), items })
}))

app.get('/api/fs/search', auth, wrap(async (req, res) => {
  const root = toPath(req.query.path)
  const text = String(req.query.q ?? '').toLowerCase()
  const items = []
  const queue = [root]
  let seen = 0
  while (queue.length && items.length < 200 && seen < 20000) {
    const dir = queue.shift()
    let ents = []
    try { ents = await fsp.readdir(dir, { withFileTypes: true }) } catch { continue }
    for (const e of ents) {
      seen++
      const full = path.join(dir, e.name)
      if (e.name.toLowerCase().includes(text) && items.length < 200) items.push({ ...(await info(full, e.name)), full })
      if (e.isDirectory() && e.name !== 'node_modules' && !['/proc', '/sys', '/dev'].includes(full)) queue.push(full)
    }
  }
  res.json({ items })
}))

const needFile = async (v) => {
  const p = toPath(v)
  const st = await fsp.stat(p)
  if (!st.isFile()) throw httpErr(400, 'bukan file')
  return { p, st }
}

app.get('/api/fs/read', auth, wrap(async (req, res) => {
  const { p, st } = await needFile(req.query.path)
  if (st.size > VIEW_MAX_BYTES) return res.json({ tooLarge: true })
  const buf = await fsp.readFile(p)
  if (buf.includes(0)) return res.json({ binary: true })
  res.json({ content: buf.toString('utf8') })
}))

app.get('/api/fs/raw', auth, wrap(async (req, res) => {
  const { p } = await needFile(req.query.path)
  const types = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' }
  const type = types[path.extname(p).toLowerCase()]
  if (!type) throw httpErr(400, 'bukan gambar')
  res.writeHead(200, { 'Content-Type': type, 'Content-Security-Policy': 'sandbox' })
  await pipeline(fs.createReadStream(p), res)
}))

app.get('/api/fs/download', auth, wrap(async (req, res) => {
  const { p, st } = await needFile(req.query.path)
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': st.size,
    'Content-Disposition': 'attachment; filename*=UTF-8\'\'' + encodeURIComponent(path.basename(p))
  })
  await pipeline(fs.createReadStream(p), res)
}))

app.put('/api/fs/write', auth, wrap(async (req, res) => {
  let target = toPath(req.query.path)
  let st = null
  try {
    target = await fsp.realpath(target)
    st = await fsp.stat(target)
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }
  if (st && !st.isFile()) throw httpErr(400, 'bukan file biasa')
  const tmp = target + '.dd-' + crypto.randomBytes(4).toString('hex') + '.tmp'
  try {
    await pipeline(req, fs.createWriteStream(tmp, { mode: st ? st.mode & 0o7777 : 0o644 }))
    if (st) {
      await fsp.chmod(tmp, st.mode & 0o7777)
      try { await fsp.chown(tmp, st.uid, st.gid) } catch {}
    }
    await fsp.rename(tmp, target)
  } finally {
    await fsp.rm(tmp, { force: true })
  }
  log('[write] ' + clientIp(req) + ' ' + target)
  res.json({ ok: true })
}))

app.post('/api/fs/create', auth, json, wrap(async (req, res) => {
  const target = path.join(toPath(req.body.dir), needName(req.body.name))
  if (await exists(target)) throw httpErr(409, 'nama sudah dipakai')
  if (req.body.type === 'dir') await fsp.mkdir(target)
  else await fsp.writeFile(target, '', { flag: 'wx' })
  res.json({ ok: true })
}))

app.post('/api/fs/rename', auth, json, wrap(async (req, res) => {
  const p = guard(toPath(req.body.path))
  const target = path.join(path.dirname(p), needName(req.body.name))
  if (target !== p && await exists(target)) throw httpErr(409, 'nama sudah dipakai')
  await fsp.rename(p, target)
  log('[rename] ' + p + ' -> ' + target)
  res.json({ ok: true })
}))

app.post('/api/fs/transfer', auth, json, wrap(async (req, res) => {
  const mode = req.body.mode
  if (mode !== 'copy' && mode !== 'move') throw httpErr(400, 'mode harus copy atau move')
  const p = toPath(req.body.path)
  const dest = toPath(req.body.dest)
  if (mode === 'move') guard(p)
  if (p === '/' || dest === p || dest.startsWith(p + path.sep)) throw httpErr(400, 'tidak bisa ke dalam folder itu sendiri')
  if (mode === 'move' && path.dirname(p) === dest) return res.json({ ok: true })
  const ext = (await fsp.stat(p)).isDirectory() ? '' : path.extname(p)
  const base = path.basename(p, ext)
  let target = path.join(dest, base + ext)
  for (let i = 1; await exists(target); i++) target = path.join(dest, base + ' (' + i + ')' + ext)
  const copy = () => fsp.cp(p, target, { recursive: true, verbatimSymlinks: true, preserveTimestamps: true })
  if (mode === 'copy') await copy()
  else {
    try {
      await fsp.rename(p, target)
    } catch (e) {
      if (e.code !== 'EXDEV') throw e
      await copy()
      await fsp.rm(p, { recursive: true })
    }
  }
  log('[' + mode + '] ' + p + ' -> ' + target)
  res.json({ ok: true })
}))

app.post('/api/fs/delete', auth, json, wrap(async (req, res) => {
  const p = guard(toPath(req.body.path))
  await fsp.lstat(p)
  await fsp.rm(p, { recursive: true })
  log('[delete] ' + clientIp(req) + ' ' + p)
  res.json({ ok: true })
}))

app.post('/api/fs/chmod', auth, json, wrap(async (req, res) => {
  if (!/^[0-7]{3,4}$/.test(req.body.mode)) throw httpErr(400, 'izin tidak valid')
  await fsp.chmod(guard(toPath(req.body.path)), parseInt(req.body.mode, 8))
  res.json({ ok: true })
}))

app.post('/api/fs/zip', auth, json, wrap(async (req, res) => {
  const dir = toPath(req.body.dir)
  let name = needName(req.body.name)
  if (!/\.zip$/i.test(name)) name += '.zip'
  const target = path.join(dir, name)
  if (await exists(target)) throw httpErr(409, 'nama zip sudah dipakai')
  if (!Array.isArray(req.body.paths) || !req.body.paths.length) throw httpErr(400, 'tidak ada item')
  const list = req.body.paths.map((v) => './' + path.relative(dir, toPath(v)))
  if (list.some((v) => v === './' || v.startsWith('./..'))) throw httpErr(400, 'item harus di dalam folder ini')
  await execFileP('zip', ['-r', '-q', '-y', target, ...list], { cwd: dir, maxBuffer: 20 * 1024 * 1024 })
  res.json({ ok: true })
}))

app.post('/api/fs/unzip', auth, json, wrap(async (req, res) => {
  const { p } = await needFile(req.body.path)
  const dest = toPath(req.body.dest)
  await fsp.mkdir(dest, { recursive: true })
  try {
    await execFileP('unzip', ['-o', '-q', p, '-d', dest], { maxBuffer: 20 * 1024 * 1024 })
  } catch (e) {
    if (e.code !== 1) throw httpErr(500, 'unzip gagal: ' + e.message)
  }
  log('[unzip] ' + p + ' -> ' + dest)
  res.json({ ok: true })
}))

app.get('/api/zip/list', auth, wrap(async (req, res) => {
  const { p } = await needFile(req.query.path)
  const { stdout } = await execFileP('unzip', ['-Z', '-1', p], { maxBuffer: 20 * 1024 * 1024 })
  res.json({ entries: stdout.split('\n').filter(Boolean).slice(0, 3000) })
}))

app.get('/api/zip/read', auth, wrap(async (req, res) => {
  const { p } = await needFile(req.query.path)
  const entry = String(req.query.entry ?? '').replace(/[\\*?\[\]]/g, '\\$&')
  if (!entry) throw httpErr(400, 'entry kosong')
  let out
  try {
    out = (await execFileP('unzip', ['-p', p, entry], { encoding: 'buffer', maxBuffer: VIEW_MAX_BYTES })).stdout
  } catch (e) {
    throw httpErr(400, 'tidak bisa dibaca (terlalu besar atau berpassword)')
  }
  res.json({ content: out.includes(0) ? 'File biner.' : out.toString('utf8') })
}))

app.use((req, res) => res.status(404).json({ error: 'not found' }))
app.use((err, req, res, next) => {
  const codes = { ENOENT: 404, EACCES: 403, EPERM: 403, ENOTDIR: 400, EISDIR: 400, EEXIST: 409, ENOTEMPTY: 400 }
  const status = err.status ?? codes[err.code] ?? 500
  if (status === 500) log('[err]', err)
  if (res.headersSent) return res.end()
  res.status(status).json({ error: err.message })
})

const listen = (port) => new Promise((resolve, reject) => {
  const s = http.createServer(app)
  s.keepAliveTimeout = 65e3
  s.headersTimeout = 66e3
  s.requestTimeout = 0
  s.once('error', reject)
  s.listen(port, BIND_HOST, () => { s.removeAllListeners('error'); resolve(s) })
})

let server = null
let currentPort = 0
{
  let port = START_PORT
  for (let i = 0; i < 30 && !server; i++) {
    try { server = await listen(port); currentPort = port }
    catch (e) {
      if (e.code !== 'EADDRINUSE' && e.code !== 'EACCES') throw e
      port = 20000 + Math.floor(Math.random() * 40000)
    }
  }
  if (!server) throw new Error('tidak dapat port')
  server.on('error', (e) => log('[server]', e.message))
}
log('[server] jalan di ' + BIND_HOST + ':' + currentPort)

let tunnel = null
let shuttingDown = false

async function cf(method, url, body) {
  const r = await fetch('https://api.cloudflare.com/client/v4' + url, {
    method,
    headers: { Authorization: 'Bearer ' + config.cf.token, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  })
  const j = await r.json().catch(() => ({}))
  if (!j.success) throw new Error(method + ' ' + url + ': ' + JSON.stringify(j.errors ?? j))
  return j.result
}

async function ensureDns(host, tid) {
  const labels = host.split('.')
  let zone = null
  for (let i = 0; i < labels.length - 1 && !zone; i++) zone = (await cf('GET', '/zones?name=' + labels.slice(i).join('.')))[0]
  if (!zone) { log('[tunnel] zone DNS tidak ketemu untuk ' + host); return }
  const rec = { type: 'CNAME', name: host, content: tid + '.cfargotunnel.com', proxied: true }
  const ex = (await cf('GET', '/zones/' + zone.id + '/dns_records?name=' + host))[0]
  if (ex && ex.content === rec.content && ex.type === 'CNAME') return
  if (ex) await cf('PUT', '/zones/' + zone.id + '/dns_records/' + ex.id, rec)
  else await cf('POST', '/zones/' + zone.id + '/dns_records', rec)
}

async function startTunnel(port) {
  const base = '/accounts/' + config.cf.account + '/cfd_tunnel'
  const name = 'control-' + config.webHost.replace(/\./g, '-')
  const found = await cf('GET', base + '?name=' + name + '&is_deleted=false')
  const t = found[0] ?? await cf('POST', base, { name, config_src: 'cloudflare' })
  const ingress = [{ hostname: config.webHost, service: 'http://127.0.0.1:' + port }]
  for (const x of config.tunnels) ingress.push({ hostname: x.hostname, service: 'http://127.0.0.1:' + x.port })
  ingress.push({ service: 'http_status:404' })
  await cf('PUT', base + '/' + t.id + '/configurations', { config: { ingress } })
  await ensureDns(config.webHost, t.id)
  for (const x of config.tunnels) await ensureDns(x.hostname, t.id)
  const runToken = await cf('GET', base + '/' + t.id + '/token')
  let bin = 'cloudflared'
  try {
    const m = await import('cloudflared')
    if (!fs.existsSync(m.bin)) await m.install(m.bin)
    bin = m.bin
  } catch (e) { log('[tunnel] paket cloudflared gagal:', e.message) }
  const proc = spawn(bin, ['tunnel', '--no-autoupdate', 'run', '--token', runToken], { stdio: 'ignore' })
  tunnel = proc
  proc.on('error', (e) => log('[tunnel] gagal jalan:', e.message))
  proc.on('exit', () => {
    if (tunnel !== proc || shuttingDown) return
    tunnel = null
    setTimeout(() => startTunnel(currentPort).catch((e) => log('[tunnel]', e.message)), 5000)
  })
  log('[tunnel] aktif di https://' + config.webHost)
}

if (config.cf.token !== '' && config.cf.account !== '') {
  startTunnel(currentPort).catch((e) => log('[tunnel]', e.message))
} else {
  log('[tunnel] kredensial Cloudflare belum ada, tunnel tidak dijalankan')
}

function shutdown() {
  if (shuttingDown) return
  shuttingDown = true
  for (const token of [...sessions.keys()]) destroySession(token)
  try { tunnel?.kill() } catch {}
  process.exit(0)
}
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, shutdown)
process.on('uncaughtException', (e) => log('[fatal]', e))
process.on('unhandledRejection', (e) => log('[unhandled]', e))
