"use strict";

const crypto = require("node:crypto");
const { resolvePreset } = require("./presets.js");

function normalizeAttestKey(secret) {
  if (!secret) return null;
  if (Buffer.isBuffer(secret)) {
    return secret.length > 0 ? crypto.createHash("sha256").update(secret).digest() : null;
  }
  const s = String(secret).trim();
  if (!s) return null;
  return crypto.createHash("sha256").update(s, "utf8").digest();
}

function encodeXorKeyParts(keyBuf) {
  if (!keyBuf || keyBuf.length !== 32) return null;
  const mask = crypto.createHmac("sha256", keyBuf).update("VB_XOR_MASK_V1").digest();
  const a = new Array(32);
  const b = new Array(32);
  for (let i = 0; i < 32; i++) {
    a[i] = mask[i];
    b[i] = keyBuf[i] ^ mask[i];
  }
  return { a, b };
}

const pkgVersion = (() => {
  try {
    return require("../package.json").version || "2.5.1";
  } catch {
    return "2.5.1";
  }
})();

function serializeRulesForScript(raw) {
  return (Array.isArray(raw) ? raw : []).map((r) => {
    if (r instanceof RegExp) return { regex: r.source, flags: r.flags.replace(/[gy]/g, "") };
    return r;
  });
}

function escapeInlineJson(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function compactGeneratedJs(src) {
  const s = String(src || "");
  const n = s.length;
  const keepLines = [
    "const POLICY_LOCKED =",
    's === "observe"',
    'redirGetHdr === "1" ||',
    'error === "VEILBREAK_DENIED"',
    "!details.cdpRuntimeEnable || allowDevTools",
    "!deterministicPrivacyFarble && !cleanRfpPlaceholder",
    'mode: hasAtt ? "same-origin" : "cors"',
    'endDispatch(self, meta, opId, "load"',
    '[RegExp.prototype.test, "test"]',
    '[createElFn, "createElement"]',
    '[appendFn, "appendChild"]',
    'if (hk.toLowerCase().startsWith("x-vb-")) continue;',
    "forceCdp: needFreshCdp",
  ];
  const isIdentStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
  const isIdentPart = (c) => isIdentStart(c) || (c >= 48 && c <= 57);
  const regexAllowedAfterKw = new Set([
    "return", "throw", "case", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else",
  ]);
  const controlParenKw = new Set(["if", "while", "for", "with"]);
  const joinBraceKwRe = /^(?:else|catch|finally)(?![A-Za-z0-9_$])/;
  const isKeepLine = (txt) => {
    for (let k = 0; k < keepLines.length; k++) if (txt.includes(keepLines[k])) return true;
    return false;
  };

  const out = []; // { text, keep, multiLineTmpl }
  let cur = "";
  let curLastType = "";
  let curMultiTmpl = false;
  let prevSigType = "punct"; // "ident" | "num" | "str" | "close" | "punct"
  let prevSigVal = "";
  const parenStack = []; // true if "(" followed if/while/for/with
  const tmplStack = []; // brace depth inside active template `${...}` expressions

  const pushTok = (tok, tokType) => {
    if (!tok) return;
    if (cur.length > 0 && !curMultiTmpl) {
      const prev = cur.charCodeAt(cur.length - 1);
      const next = tok.charCodeAt(0);
      const needSpace =
        (isIdentPart(prev) && isIdentPart(next)) ||
        (prev === 43 && next === 43) ||
        (prev === 45 && next === 45) ||
        (prev === 47 && (next === 47 || next === 42)) ||
        (curLastType === "num" && next === 46) ||
        (prev === 60 && next === 33) ||
        (prev === 33 && next === 45) ||
        (isIdentPart(prev) && next === 47) ||
        (prev === 47 && isIdentPart(next));
      if (needSpace) cur += " ";
    }
    cur += tok;
    curLastType = tokType;
  };

  const flushLine = () => {
    const res = curMultiTmpl ? cur : cur.trim();
    const wasMulti = curMultiTmpl;
    cur = "";
    curLastType = "";
    curMultiTmpl = false;
    if (!res) return;
    if (!wasMulti && out.length > 0) {
      const prevObj = out[out.length - 1];
      const prev = prevObj.text;
      if (!prevObj.keep && !prevObj.multiLineTmpl && prev.length + res.length < 16000) {
        const last = prev[prev.length - 1];
        const joinBrace =
          last === "}" &&
          (joinBraceKwRe.test(res) || res[0] === ")" || res[0] === "]" || res[0] === "," || res[0] === ";");
        if (
          last === ";" || last === "{" || last === "," || last === "(" || last === "[" ||
          last === ":" || last === "?" || last === "=" ||
          prev.endsWith("&&") || prev.endsWith("||") || prev.endsWith("=>") || joinBrace
        ) {
          prevObj.text = prev + res;
          return;
        }
      }
    }
    out.push({ text: res, keep: false, multiLineTmpl: wasMulti });
  };

  let i = 0;
  let atLineStart = true;
  while (i < n) {
    if (atLineStart && tmplStack.length === 0) {
      let eol = s.indexOf("\n", i);
      if (eol < 0) eol = n;
      const rawLine = s.slice(i, eol).trim();
      if (rawLine && !rawLine.startsWith("//") && !rawLine.startsWith("/*") && isKeepLine(rawLine)) {
        flushLine();
        out.push({ text: rawLine, keep: true, multiLineTmpl: false });
        const lastCh = rawLine[rawLine.length - 1];
        prevSigType = lastCh === ")" || lastCh === "]" ? "close" : "punct";
        prevSigVal = lastCh;
        i = eol < n ? eol + 1 : n;
        atLineStart = true;
        continue;
      }
      atLineStart = false;
    }

    const ch = s.charCodeAt(i);
    if (ch === 10 || ch === 13) {
      flushLine();
      if (ch === 13 && i + 1 < n && s.charCodeAt(i + 1) === 10) i += 2;
      else i++;
      atLineStart = true;
      continue;
    }
    if (ch === 32 || ch === 9) { i++; continue; }

    // Line comment
    if (ch === 47 && i + 1 < n && s.charCodeAt(i + 1) === 47) {
      i += 2;
      while (i < n && s.charCodeAt(i) !== 10 && s.charCodeAt(i) !== 13) i++;
      continue;
    }
    // Block comment (supports multi-line)
    if (ch === 47 && i + 1 < n && s.charCodeAt(i + 1) === 42) {
      const end = s.indexOf("*/", i + 2);
      i = end >= 0 ? end + 2 : n;
      continue;
    }
    // Single or double-quoted string
    if (ch === 34 || ch === 39) {
      const q = ch, start = i++;
      while (i < n) {
        const c = s.charCodeAt(i++);
        if (c === 92 && i < n) { i++; continue; }
        if (c === q || c === 10 || c === 13) break;
      }
      pushTok(s.slice(start, i), "str");
      prevSigType = "str";
      prevSigVal = "";
      continue;
    }
    // Template literal (`...${...}...`)
    if (ch === 96) {
      const start = i++;
      let hasNl = false;
      while (i < n) {
        const c = s.charCodeAt(i++);
        if (c === 92 && i < n) { if (s.charCodeAt(i) === 10) hasNl = true; i++; continue; }
        if (c === 10) hasNl = true;
        if (c === 36 && i < n && s.charCodeAt(i) === 123) {
          i++;
          tmplStack.push(0);
          break;
        }
        if (c === 96) break;
      }
      if (hasNl) curMultiTmpl = true;
      pushTok(s.slice(start, i), "str");
      if (tmplStack.length > 0) { prevSigType = "punct"; prevSigVal = "${"; }
      else { prevSigType = "str"; prevSigVal = ""; }
      continue;
    }
    // Resume template literal after closing `}` of `${...}`
    if (ch === 125 && tmplStack.length > 0 && tmplStack[tmplStack.length - 1] === 0) {
      tmplStack.pop();
      const start = i++;
      let hasNl = false;
      while (i < n) {
        const c = s.charCodeAt(i++);
        if (c === 92 && i < n) { if (s.charCodeAt(i) === 10) hasNl = true; i++; continue; }
        if (c === 10) hasNl = true;
        if (c === 36 && i < n && s.charCodeAt(i) === 123) {
          i++;
          tmplStack.push(0);
          break;
        }
        if (c === 96) break;
      }
      if (hasNl) curMultiTmpl = true;
      cur += s.slice(start, i);
      curLastType = "str";
      if (tmplStack.length > 0) { prevSigType = "punct"; prevSigVal = "${"; }
      else { prevSigType = "str"; prevSigVal = ""; }
      continue;
    }
    // Regex literal vs division operator
    if (ch === 47) {
      const canBeRegex =
        prevSigType === "punct" ||
        (prevSigType === "ident" && regexAllowedAfterKw.has(prevSigVal));
      if (canBeRegex) {
        const start = i++;
        let inClass = false;
        while (i < n) {
          const c = s.charCodeAt(i++);
          if (c === 92 && i < n) { i++; continue; }
          if (c === 91) { inClass = true; continue; }
          if (c === 93) { inClass = false; continue; }
          if (c === 47 && !inClass) break;
          if (c === 10 || c === 13) break;
        }
        while (i < n && isIdentPart(s.charCodeAt(i))) i++;
        pushTok(s.slice(start, i), "regex");
        prevSigType = "close";
        prevSigVal = "/";
        continue;
      }
    }
    // Identifier
    if (isIdentStart(ch)) {
      const start = i++;
      while (i < n && isIdentPart(s.charCodeAt(i))) i++;
      const ident = s.slice(start, i);
      pushTok(ident, "ident");
      prevSigType = "ident";
      prevSigVal = ident;
      continue;
    }
    // Number (including hex/bin/oct/float/exp/BigInt)
    if ((ch >= 48 && ch <= 57) || (ch === 46 && i + 1 < n && s.charCodeAt(i + 1) >= 48 && s.charCodeAt(i + 1) <= 57)) {
      const start = i++;
      while (i < n) {
        const c = s.charCodeAt(i);
        if (isIdentPart(c) || c === 46) {
          i++;
          if ((c === 101 || c === 69) && i < n && (s.charCodeAt(i) === 43 || s.charCodeAt(i) === 45)) i++;
        } else break;
      }
      pushTok(s.slice(start, i), "num");
      prevSigType = "num";
      prevSigVal = "";
      continue;
    }
    // ++ / -- (postfix is "close" so `a++ / 2` is division, not regex!)
    if ((ch === 43 || ch === 45) && i + 1 < n && s.charCodeAt(i + 1) === ch) {
      const op = ch === 43 ? "++" : "--";
      i += 2;
      pushTok(op, "punct");
      prevSigType = prevSigType === "ident" || prevSigType === "close" ? "close" : "punct";
      prevSigVal = op;
      continue;
    }
    // Single punctuation
    const p = s[i++];
    if (p === "{" && tmplStack.length > 0) tmplStack[tmplStack.length - 1]++;
    else if (p === "}" && tmplStack.length > 0) tmplStack[tmplStack.length - 1]--;
    if (p === "(") parenStack.push(prevSigType === "ident" && controlParenKw.has(prevSigVal));
    pushTok(p, "punct");
    if (p === ")") {
      const isCtrl = parenStack.length > 0 ? parenStack.pop() : false;
      prevSigType = isCtrl ? "punct" : "close";
      prevSigVal = p;
    } else if (p === "]") {
      prevSigType = "close";
      prevSigVal = p;
    } else {
      prevSigType = "punct";
      prevSigVal = p;
    }
  }
  flushLine();
  return out.map((o) => o.text).join("\n");
}

/**
 * Generates the zero-dependency VeilBreak browser SDK (`/__veilbreak/gate.js`):
 *   1. 20 cross-engine physics, graphics, audio, cross-realm, prototype,
 *      geometry, headless-software-WebGL, engine-identity, Client Hints,
 *      runtime-injection, and hardware-spec invariants across Chromium, Gecko & WebKit engines.
 *   2. Stage-2 Biomechanical Interaction Kinematics Guard (WeakMap-cached per event
 *      with linear robotic trajectory detection so capture-phase tracking never blinds explicit `evaluateClick()` calls).
 *   3. `<veil-break mode="strict">...</veil-break>` closed Shadow DOM Web Component (React 18 reconnect-safe).
 *   4. Automatic `fetch()` AND `XMLHttpRequest` instrumentation with per-ticket SHA-256 PoW
 *      + method/path-bound `VB_ATTEST_V2` telemetry envelope.
 */
function buildBrowserGateScript({
  basePath = "/__veilbreak",
  defaultMode = "strict",
  protectedPaths = ["/api"],
  protectedRules = null,
  autoBlockPage = false,
  antiCdp = true,
  allowDevTools = undefined,
  unified = false,
  embedded = false,
  stealthMode = false,
  attestSecret = "",
  blockSoftwareWebgl = false,
  _shareBaseRealm = false,
  includeTicketPow = !unified,
  sri = false,
  policyLocked = false,
  userGestureWindowMs = 15_000,
  allowBlockPageOverridePath = "",
} = {}) {
  const hasExplicitAllowDevTools = allowDevTools !== undefined;
  const effectiveAllowDevTools = hasExplicitAllowDevTools
    ? Boolean(allowDevTools)
    : resolvePreset(defaultMode).allowDevTools;
  const normBase = String(basePath || "/__veilbreak").replace(/\/+$/, "") || "/__veilbreak";
  const normPlayPath = allowBlockPageOverridePath
    ? String(allowBlockPageOverridePath).split("?")[0].replace(/\/+$/, "") || "/"
    : "";
  const susClickTtl = Number.isFinite(userGestureWindowMs) && userGestureWindowMs > 1_500 ? Math.round(userGestureWindowMs) : 15_000;
  const isPolicyLocked = Boolean(policyLocked || unified || sri);
  const isStealthMode = Boolean(stealthMode);
  const effectiveBlockSoftwareWebgl = Boolean(blockSoftwareWebgl || defaultMode === "paranoid");
  const _attestKeyBuf = normalizeAttestKey(attestSecret);
  const _attestKeyParts = _attestKeyBuf ? encodeXorKeyParts(_attestKeyBuf) : null;
  const needFullPathAndPow = !unified || Boolean(includeTicketPow);
  const workerProbeSrc =
    "self.onmessage=()=>{const n=navigator,E=Error,S=String,o={ua:n.userAgent,pl:n.platform,hw:n.hardwareConcurrency,dm:typeof n.deviceMemory==='number'?n.deviceMemory:0,lg:S(n.language||''),tz:'',up:'',es:-1,wd:!!n.webdriver,oc:1,wr:'',cdp:0,sd:1};try{o.tz=S(Intl.DateTimeFormat().resolvedOptions().timeZone||'');}catch(_){}try{if(n.userAgentData?.platform)o.up=S(n.userAgentData.platform);}catch(_){}try{const s=S(new E('x').stack||'').slice(0,4096);o.es=/\\n[ \\t]+at /.test(s)?1:(s.indexOf('@')>=0?0:-1);}catch(_){}try{let t=0;const p=Object.getOwnPropertyDescriptor(E,'prepareStackTrace');if(!p||(p.writable&&!p.get&&!p.set)){const v=p?E.prepareStackTrace:void 0;try{E.prepareStackTrace=()=>{t=1;return '';};console.debug(new E('p'));}finally{try{if(p)E.prepareStackTrace=v;else delete E.prepareStackTrace;}catch(_){}}}o.cdp=t;}catch(_){}try{const d=typeof SubtleCrypto!=='undefined'&&SubtleCrypto.prototype?.decrypt;if(typeof d==='function')o.sd=('prototype' in d)||!/^function\\s+decrypt\\s*\\(\\s*\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/.test(Function.prototype.toString.call(d))?0:1;}catch(_){}try{if(typeof OffscreenCanvas!=='undefined'){const O=OffscreenCanvas,x=new O(32,32).getContext('2d');if(x){x.fillStyle='#808080';x.fillRect(0,0,32,32);const d=x.getImageData(0,0,32,32).data,u=Object.create(null);let k=0;for(let i=0;i<d.length;i+=4){const v=(d[i]<<16)|(d[i+1]<<8)|d[i+2];if(!u[v]){u[v]=1;k++;}}o.oc=k;}const c2=new O(32,32),g=c2.getContext('webgl2')||c2.getContext('webgl');if(g){try{const db=g.getExtension('WEBGL_debug_renderer_info');if(db)o.wr=S(g.getParameter(db.UNMASKED_RENDERER_WEBGL)||'');}finally{try{g.getExtension('WEBGL_lose_context')?.loseContext();}catch(_){}}}}}catch(_){}postMessage(o);};";
  const omitFallbackSha256 = Boolean(unified && embedded && !needFullPathAndPow);
  const rules = serializeRulesForScript(
    Array.isArray(protectedRules) && protectedRules.length > 0 ? protectedRules : protectedPaths
  );
  const standalonePathHelpers = !needFullPathAndPow ? `
  function normalizeClientPath(raw) {
    let s = String(raw || "/").split("?")[0].replace(/\\\\/g, "/");
    if (!s.startsWith("/")) s = "/" + s;
    let end = s.length;
    while (end > 1 && s.charCodeAt(end - 1) === 47) end--;
    return end === s.length ? s : s.slice(0, end);
  }
` : `
  function hexNib(c) {
    if (c >= 48 && c <= 57) return c - 48;
    if (c >= 65 && c <= 70) return c - 55;
    if (c >= 97 && c <= 102) return c - 87;
    return -1;
  }
  function _q4(s, idx) {
    return (hexNib(s.charCodeAt(idx + 1)) << 4) | hexNib(s.charCodeAt(idx + 2));
  }
  function dPS(s) {
    if (s.indexOf("%") < 0) return s;
    return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
      let out = "";
      let i = 0;
      const len = run.length;
      while (i < len) {
        const b = _q4(run, i);
        if (b === 0) { out += "\\0"; i += 3; continue; }
        if (b <= 0x7f) { out += String.fromCharCode(b); i += 3; continue; }
        if (b >= 0xc2 && b <= 0xdf && i + 6 <= len) {
          const b2 = _q4(run, i + 3);
          if ((b2 & 0xc0) === 0x80) { out += String.fromCharCode(((b & 0x1f) << 6) | (b2 & 0x3f)); i += 6; continue; }
        } else if (b >= 0xe0 && b <= 0xef && i + 9 <= len) {
          const b2 = _q4(run, i + 3);
          const b3 = _q4(run, i + 6);
          const ok2 = b === 0xe0 ? (b2 >= 0xa0 && b2 <= 0xbf) : b === 0xed ? (b2 >= 0x80 && b2 <= 0x9f) : ((b2 & 0xc0) === 0x80);
          if (ok2 && (b3 & 0xc0) === 0x80) { out += String.fromCharCode(((b & 0x0f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)); i += 9; continue; }
        } else if (b >= 0xf0 && b <= 0xf4 && i + 12 <= len) {
          const b2 = _q4(run, i + 3);
          const b3 = _q4(run, i + 6);
          const b4 = _q4(run, i + 9);
          const ok2 = b === 0xf0 ? (b2 >= 0x90 && b2 <= 0xbf) : b === 0xf4 ? (b2 >= 0x80 && b2 <= 0x8f) : ((b2 & 0xc0) === 0x80);
          if (ok2 && (b3 & 0xc0) === 0x80 && (b4 & 0xc0) === 0x80) {
            out += String.fromCodePoint(((b & 0x07) << 18) | ((b2 & 0x3f) << 12) | ((b3 & 0x3f) << 6) | (b4 & 0x3f));
            i += 12;
            continue;
          }
        }
        out += run.slice(i, i + 3);
        i += 3;
      }
      return out;
    });
  }

  function d2P(s) {
    let o = s;
    for (let p = 0; p < 2; p++) { const n = dPS(o); if (n === o) break; o = n; }
    return o;
  }
  function nDCP(raw) {
    let s = String(raw || "/").replace(/\\0/g, "").replace(/\\\\/g, "/");
    if (s[0] !== "/") s = "/" + s;
    const segs = s.split("/"), st = [];
    for (let i = 0; i < segs.length; i++) {
      const g = segs[i].split(";")[0];
      if (!g || g === ".") continue;
      if (g === "..") { if (st.length) st.pop(); } else st.push(g);
    }
    return ("/" + st.join("/")).replace(/\\?/g, "%3F").replace(/\\|/g, "%7C");
  }
  function normalizeClientPath(raw) { return nDCP(d2P(String(raw || "/").split("?")[0])); }
`;
  const standaloneRulesAndFetch = unified ? "" : `
  const _qv = ${escapeInlineJson(rules)};
  const RULES = _qv.map((r) => {
    if (r && typeof r === "object" && _isS(r.regex)) {
      try { return new RegExp(r.regex, r.flags || ""); } catch { return null; }
    }
    if (typeof r !== "string") return null;
    const t = r.trim();
    if (t === "*") return "*";
    return normalizeClientPath(t).toLowerCase();
  }).filter(Boolean);
  const _q0 = _isF(window.fetch) ? window.fetch.bind(window) : null;
`;
  const openBaseRealmCode = embedded && _shareBaseRealm
    ? `
  function openBaseFreshRealm() {
    if (typeof __PS_OPEN_BASE_REALM__ === "function") return __PS_OPEN_BASE_REALM__();
    return { ok: false, tampered: true, frame: null, host: null, win: null, fToStr: null, fExec: null, createElFn: null, appendFn: null, cwGet: null, cleanup: () => {} };
  }`
    : `
  function openBaseFreshRealm() {
    let host = null, frame = null, createElFn = null, appendFn = null;
    const cleanup = () => {
      for (const el of [host, frame]) if (el) try { if (_qp) _ra(_qp, el, []); else el.remove(); } catch {}
      host = frame = null;
    };
    const fail = (win = null, fToStr = null, fExec = null, cwGet = null) => ({ ok: false, tampered: true, frame, host, win, fToStr, fExec, createElFn, appendFn, cwGet, cleanup });
    try {
      const parent = _q8 ? (_ra(_q8, document, []) || document.body) : (document.documentElement || document.body);
      const cEl = _dCE || document.createElement;
      const app = _qa || (parent && parent.appendChild);
      if (!parent || typeof cEl !== "function" || typeof app !== "function") return fail();
      createElFn = cEl; appendFn = app;
      if (!isNativeNamed(createElFn, "createElement") || !isNativeNamed(appendFn, "appendChild") || (_eAS && !isNativeNamed(_eAS, "attachShadow"))) return fail();
      frame = _ra(createElFn, document, ["iframe"]);
      if (_eSA && isNativeNamed(_eSA, "setAttribute")) _ra(_eSA, frame, ["sandbox", "allow-same-origin"]);
      if (_eAS) {
        host = _ra(createElFn, document, ["div"]);
        const sd = _oc(null); sd.mode = "closed";
        const shadow = _ra(_eAS, host, [sd]);
        if (!shadow || host.shadowRoot) return fail();
        _ra(appendFn, parent, [host]);
        _ra(appendFn, shadow, [frame]);
      } else _ra(appendFn, parent, [frame]);
      if (_ra(_hO, frame, ["contentWindow"])) return fail();
      if (
        (_q7 && (typeof Document !== "function" || Document !== _q7)) ||
        (_Node && (typeof Node !== "function" || Node !== _Node)) ||
        (_El && (typeof Element !== "function" || Element !== _El)) ||
        (_HIE && (typeof HTMLIFrameElement !== "function" || HTMLIFrameElement !== _HIE))
      ) return fail();
      const frameProto = _gP(frame);
      if (_iP && frameProto !== _iP) return fail();
      const cwDesc = frameProto ? _gopd(frameProto, "contentWindow") : null;
      const cwGet = _qo || (cwDesc && cwDesc.get) || null;
      if (typeof cwGet !== "function" || !cwDesc || cwDesc.get !== cwGet) return fail();
      const win = _ra(cwGet, frame, []);
      const fToStr = win && win.Function && win.Function.prototype && win.Function.prototype.toString;
      const fExec = win && win.RegExp && win.RegExp.prototype && win.RegExp.prototype.exec;
      if (!win || win === window || !_isF(fToStr) || !_isF(fExec) || fToStr === _fTS || fExec === _rE) return fail(win, null, null, cwGet);
      if (
        (win.HTMLIFrameElement && (!_HIE || typeof HTMLIFrameElement !== "function")) ||
        (win.Element && (!_El || typeof Element !== "function")) ||
        (win.Element && win.Element.prototype && _isF(win.Element.prototype.attachShadow) && !_eAS)
      ) return fail(win, null, null, cwGet);
      if (!_eAS) {
        const _qr = _ra(createElFn, document, ["div"]);
        if (_qr && _isF(_qr.attachShadow)) return fail(win, null, null, cwGet);
      }
      if (!isNativeNamed(fToStr, "toString") || !isNativeNamed(fExec, "exec")) return fail(win, fToStr, fExec, cwGet);
      return { ok: true, tampered: false, frame, host, win, fToStr, fExec, createElFn, appendFn, cwGet, cleanup };
    } catch {
      createElFn = appendFn = null;
      return fail();
    }
  }`;
  return compactGeneratedJs(`(() => {
  "use strict";
  if (typeof window === "undefined" || typeof document === "undefined") return;
  const _isEmbeddedUnified = typeof __VB_PRIVATE_REGISTER__ === "function";

  // Capture native intrinsics, constructors, prototypes & well-known Symbols at load time before any page/console code can tamper with them
  const _G = typeof globalThis !== "undefined" ? globalThis : window, _wn = window, _B = Boolean, _nv = navigator, _dc = document;
  let _U;
  const _Ob = Object, _oP = _Ob.prototype, _Array = Array, _qn = _Array.prototype,
    _ql = RegExp, _rxP = _ql.prototype, _qc = Function, _fP = _qc.prototype,
    _qm = Reflect, _Date = Date, _Math = Math, _JSON = JSON,
    _St = String, _U8 = Uint8Array, _I32 = Int32Array, _F64 = Float64Array, _DV = DataView,
    _mA = _Math.abs, _mF = _Math.floor, _mR = _Math.round, _mMn = _Math.min, _mMx = _Math.max, _mC = _Math.ceil, _mZ = _Math.clz32, _mSq = _Math.sqrt,
    _nIF = Number.isFinite, _nII = Number.isInteger,
    _reflectApply = _qm.apply, _ra = _reflectApply,
    _isF = (v) => typeof v === "function", _isS = (v) => typeof v === "string", _isN = (v) => typeof v === "number",
    _gC = (k) => { const v = _G[k]; return _isF(v) ? v : null; },
    _Sy = _gC("Symbol"), _sSp = _Sy ? _Sy.species : null, _sR = _Sy ? _Sy.replace : null, _qd = _Sy ? _Sy.split : null, _qe = _Sy ? _Sy.match : null,
    _Ev = _gC("Event"),
    _fnCall = _fP.call, _fnApply = _fP.apply, _qt = _fP.bind,
    _hO = _oP.hasOwnProperty, _dp = _Ob.defineProperty, _oc = _Ob.create,
    _gopn = _Ob.getOwnPropertyNames, _gopd = _Ob.getOwnPropertyDescriptor, _gP = _Ob.getPrototypeOf, _of = _Ob.freeze, _q6 = _Ob.isFrozen;
  const _dD = (obj, k, val, writable, configurable, enumerable) => {
    const d = _oc(null);
    d.value = val;
    if (writable !== undefined) d.writable = writable;
    if (configurable !== undefined) d.configurable = configurable;
    if (enumerable !== undefined) d.enumerable = enumerable;
    return _dp(obj, k, d);
  };
  const _qu = (obj, k, getter, configurable) => {
    const d = _oc(null);
    d.get = getter;
    if (configurable !== undefined) d.configurable = configurable;
    return _dp(obj, k, d);
  };
  const _hZL = Boolean(window.Zone && (_isF(window.Zone) || typeof window.Zone === "object") && window.Zone.current && typeof window.Zone.current === "object");
  const _v4 = () => (typeof window !== "undefined" && _isS(window.__Zone_symbol_prefix) && window.__Zone_symbol_prefix ? window.__Zone_symbol_prefix : "__zone_symbol__");
  const zSm = (name) => _v4() + name;
  const _rZO = (obj, prop) => {
    if (!_hZL || !obj) return null;
    const d = _gopd(obj, zSm(prop));
    return d && !d.get && !d.set && _isF(d.value) ? d.value : null;
  };
  const _Error = _rZO(window, "Error") || Error;
  const _NP = _rZO(window, "Promise") || Promise;
  const _npP = _NP && _NP.prototype ? _NP.prototype : null;
  const _q1 = _rZO(_npP, "then") || (_npP ? _npP.then : null);
  const _sZT = _hZL && _npP && _npP.then !== _q1 && _isF(_npP.then) ? _npP.then : null;
  const _sZP = _hZL && typeof Promise === "function" && Promise !== _NP ? Promise : null;
  const _sZAT = _sZP && _sZP.prototype ? _gopd(_sZP.prototype, "then")?.value : null;
  const _vZT = typeof _sZAT === "function" ? _sZAT : null;
  const _nPR = _rZO(_NP, "resolve") || _NP.resolve;
  const _fTS = _rZO(_fP.toString, "OriginalDelegate") || _fP.toString;
  const _sZTS = _hZL && _fP.toString !== _fTS && _isF(_fP.toString) ? _fP.toString : null;
  const _pSG = _sSp ? (_gopd(_NP, _sSp)?.get || null) : null;
  const _sT = _hZL && typeof setTimeout === "function" ? setTimeout : null;
  const _v5 = _hZL && typeof clearTimeout === "function" ? clearTimeout : null;
  const _sTo = _rZO(_wn, "setTimeout") || (typeof setTimeout === "function" ? setTimeout : null);
  const _cT = _rZO(_wn, "clearTimeout") || (typeof clearTimeout === "function" ? clearTimeout : null);
  const _Et = _gC("EventTarget"), _eP = _Et?.prototype || null, _wET = _B(_Et && _wn instanceof _Et);
  const _aEL = _rZO(_eP, "addEventListener") || (_wET && _eP && _isF(_eP.addEventListener) ? _eP.addEventListener : (_isF(_wn.addEventListener) ? _wn.addEventListener : null));
  const _q3 = (t, ev, fn, opts) => {
    if (!t) return;
    if (_aEL && (_wET || t === _wn)) { try { _ra(_aEL, t, [ev, fn, opts]); return; } catch {} }
    if (_isF(t.addEventListener)) t.addEventListener(ev, fn, opts);
  };
  const _qs=_rxP.test,_rE=_rxP.exec,_rSR=_sR?_rxP[_sR]:null,_rSS=_qd?_rxP[_qd]:null,_sP=_gP(""),_sLo=_sP.toLowerCase,_sUp=_sP.toUpperCase,_sSW=_sP.startsWith,_sEW=_sP.endsWith,_sTr=_sP.trim,_sSp2=_sP.split,_sRp=_sP.replace,_sSl=_sP.slice,_sIn=_sP.includes,_sIx=_sP.indexOf,_sCC=_sP.charCodeAt,_sCA=_sP.charAt;
  const rxTest = (re, s) => _ra(_rE, re, [s]) !== null;
  const _lo = (s) => _ra(_sLo, s, []), _tr = (s) => _ra(_sTr, s, []), _sw = (s, p) => _ra(_sSW, s, [p]), _ew = (s, p) => _ra(_sEW, s, [p]), _sl = (s, a, b) => _ra(_sSl, s, b !== _U ? [a, b] : [a]);
  const _pLg = (raw) => {
    const s = _St(raw || ""), d1 = _ra(_sIx, s, ["-"]), d2 = _ra(_sIx, s, ["_"]), c = d1 >= 0 && d2 >= 0 ? _mMn(d1, d2) : (d1 >= 0 ? d1 : d2);
    return _lo(c >= 0 ? _sl(s, 0, c) : s);
  };
  const _sEn = (raw) => {
    if (!raw) return -1;
    const sl = _sl(raw, 0, 4096);
    if (rxTest(/\\n[ \\t]+at /, sl)) return 1;
    return _ra(_sIx, sl, ["@"]) >= 0 ? 0 : -1;
  };
  const stripPipes = (raw) => {
    const s = _St(raw || "");
    if (_ra(_sIx, s, ["|"]) < 0) return s;
    let out = "";
    for (let i = 0; i < s.length; i++) if (_ra(_sCC, s, [i]) !== 124) out += _ra(_sCA, s, [i]);
    return out;
  };
  const sQH = (raw) => {
    const s = _St(raw || ""), h = _ra(_sIx, s, ["#"]), a = h >= 0 ? _sl(s, 0, h) : s, q = _ra(_sIx, a, ["?"]);
    return q >= 0 ? _sl(a, 0, q) : a;
  };
  const _mp = (p, k) => (p && _isF(p[k]) ? p[k] : null), _gp = (p, k) => (p ? (_gopd(p, k)?.get || null) : null), _P = (c) => c?.prototype || null,
    _SF = _Sy && _isF(_Sy.for) ? _Sy.for : null,
    _TE = _gC("TextEncoder"), _tEP = _P(_TE), _tE = _TE ? new _TE() : null, _qf = _mp(_tEP, "encode"),
    _qg = (s) => (_qf && _tE ? _ra(_qf, _tE, [_St(s)]) : _tE.encode(_St(s))),
    _jS = _JSON.stringify, _jP = _JSON.parse,
    _Hd = _gC("Headers"), _hP = _P(_Hd), _hS = _mp(_hP, "set"), _hG = _mp(_hP, "get"), _hD = _mp(_hP, "delete"),${unified ? "" : ' _vd = _mp(_hP, "append"), _hE = _mp(_hP, "forEach"),'}
    _Wm = _gC("WeakMap"), _wM = _P(_Wm), _wmGet = _mp(_wM, "get"), _wmSet = _mp(_wM, "set"), _wD = _mp(_wM, "delete"),
    _Wk = _gC("Worker"), _wPr = _P(_Wk), _wPM = _mp(_wPr, "postMessage"), _wTm = _mp(_wPr, "terminate"),
    _Blob = _gC("Blob"), _URL = _gC("URL"), _uCO = _mp(_URL, "createObjectURL"), _uRV = _mp(_URL, "revokeObjectURL"),
    _wMM = _mp(_wn, "matchMedia"), _MQL = _gC("MediaQueryList"), _mqlM = _gp(_P(_MQL), "matches"),
    _DTF = _G.Intl && _isF(_G.Intl.DateTimeFormat) ? _G.Intl.DateTimeFormat : null, _dtfRO = _mp(_P(_DTF), "resolvedOptions"),
    _gTO = _mp(_Date.prototype, "getTimezoneOffset"),
    _qq = _G.crypto?.subtle || null, _sD = _mp(_qq, "digest"),
    _oN = _gC("OfflineAudioContext") ? "OfflineAudioContext" : (_gC("webkitOfflineAudioContext") ? "webkitOfflineAudioContext" : ""),
    _Oa = _gC("OfflineAudioContext") || _gC("webkitOfflineAudioContext"), _oA = _P(_Oa), _oSR = _mp(_oA, "startRendering"),
    _BAC = _gC("BaseAudioContext"), _bP = _P(_BAC),
    _oCB = _mp(_oA, "createBuffer") || _mp(_bP, "createBuffer"), _oBS = _mp(_oA, "createBufferSource") || _mp(_bP, "createBufferSource"),
    _ABf = _gC("AudioBuffer"), _aCD = _mp(_P(_ABf), "getChannelData"),
    _q7 = _gC("Document"), _qh = _P(_q7), _Node = _gC("Node"), _qk = _P(_Node),
    _HIE = _gC("HTMLIFrameElement"), _iP = _P(_HIE), _El = _gC("Element"), _qb = _P(_El),
    _He = _gC("HTMLElement"), _oWG = _gp(_P(_He), "offsetWidth"), _Nav = _gC("Navigator"),
    _HCE = _gC("HTMLCanvasElement"), _cGC = _mp(_P(_HCE), "getContext"),
    _C2 = _gC("CanvasRenderingContext2D"), _c2 = _P(_C2), _cFR = _mp(_c2, "fillRect"), _cGI = _mp(_c2, "getImageData"),
    _W1 = _gC("WebGLRenderingContext"), _g1 = _P(_W1), _g1P = _mp(_g1, "getParameter"), _g1R = _mp(_g1, "readPixels"), _g1E = _mp(_g1, "getExtension"), _g1S = _mp(_g1, "getSupportedExtensions"),
    _W2 = _gC("WebGL2RenderingContext"), _g2 = _P(_W2), _g2P = _mp(_g2, "getParameter"), _gl2ReadPixels = _mp(_g2, "readPixels"), _g2E = _mp(_g2, "getExtension"), _gl2GetSuppExts = _mp(_g2, "getSupportedExtensions"),
    _dCE = _qh?.createElement || null, _dCENS = _mp(_qh, "createElementNS"), _SPE = _gC("SVGPathElement"), _svgGTL = _mp(_P(_gC("SVGGeometryElement")), "getTotalLength") || _mp(_P(_SPE), "getTotalLength"), _qa = _qk?.appendChild || null, _q8 = _gp(_qh, "documentElement"), _qo = _gp(_iP, "contentWindow"),
    _eG = _qb?.getAttribute || null, _eSA = _mp(_qb, "setAttribute"), _eAS = _mp(_qb, "attachShadow"), _qp = _mp(_qb, "remove"),
    _isTrustedGet = _gp(_P(_Ev), "isTrusted"), _qi = _Date.now,
    _rPN = _mp(_P(_gC("Performance")), "now") || _mp(_G.performance, "now"),
    _pN = () => (_rPN ? _ra(_rPN, performance, []) : _ra(_qi, _Date, []));
  // Unified native-code regex pair (replaces ~58 per-method RegExp literals; immune to .bind(null) & RegExp hooks!)
  const _NATIVE_FN_RE = /^function\\s+(\\[Symbol\\.[A-Za-z]+\\]|[A-Za-z0-9_$]+)\\s*\\(\\s*\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/;
  const _q2 = /^function\\s+(?:get\\s+)?(\\[Symbol\\.[A-Za-z]+\\]|[A-Za-z0-9_$]+)\\s*\\(\\s*\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/;
  const _qj = /^(?:0|[1-9]\\d*)$/;
  const isNativeNamed = (fn, name, toStrFn = _fTS, execFn = _rE, applyFn = _reflectApply, isGetter = false) => {
    if (!_isF(fn)) return false;
    const m = applyFn(execFn, isGetter ? _q2 : _NATIVE_FN_RE, [applyFn(toStrFn, fn, [])]);
    return m !== null && m[1] === name;
  };
  const _iN = isNativeNamed;
  const _cEl = (t) => (_dCE ? _ra(_dCE, _dc, [t]) : _dc.createElement(t));
  const _mmFn = (q) => { const m = _wMM ? _ra(_wMM, window, [q]) : window.matchMedia(q); return m ? (_mqlM ? _B(_ra(_mqlM, m, [])) : _B(m.matches)) : false; };
  const _isZm = (rt) => { const dpr = window.devicePixelRatio || 1, v = window.visualViewport && _isN(window.visualViewport.scale) ? window.visualViewport.scale : 1, st = rt && _isF(window.getComputedStyle) ? window.getComputedStyle(rt) : null; return !(_mA(dpr - _mR(dpr)) < 1e-6 && rt && !(_mA(v - 1) > 1e-3 || (st && st.transform && st.transform !== "none") || (st && st.zoom && _mA(parseFloat(st.zoom) - 1) > 1e-3))); };
  const hasPI = (getNamesFn = _gopn, execFn = _rE, applyFn = _reflectApply) => {
    const ap = getNamesFn(_qn);
    for (let i = 0; i < ap.length; i++) {
      if (applyFn(execFn, _qj, [ap[i]]) !== null) return true;
    }
    const op = getNamesFn(_oP);
    for (let i = 0; i < op.length; i++) {
      if (applyFn(execFn, _qj, [op[i]]) !== null) return true;
    }
    return false;
  };
  const _SUS_AUTOMATION_RE = /^(\\$?cdc_|__playwright|__pw_manual|__pwInitScripts|__puppeteer|__webdriver|_selenium|_Selenium|__fxdriver|__driver_|domAutomation|callPhantom|_phantom|__nightmare|__lastWatir)/i;
  const _FAST_AUTOMATION_KEYS = [
    "__playwright", "__pw_manual", "__pwInitScripts", "__puppeteer_evaluation_script__",
    "__webdriver_evaluate", "__selenium_evaluate", "__webdriver_script_function",
    "__fxdriver_evaluate", "__driver_evaluate", "domAutomation", "domAutomationController",
    "callPhantom", "_phantom", "__nightmare", "__lastWatirAlert", "_Selenium_IDE_Recorder",
  ];
  const _STEALTH_RUNTIME_RE = /^(__rebrowser_|__camoufox|__juggler|__rod_|__chromedp|__drission|__botasaurus|__pydoll|__uc_|\\$wdc_|__lightpanda|__cypress|Cypress$|__taiko|__cdp_binding__|__pw_utility|\\$?[a-z]{3}_[A-Za-z0-9]{18,}_(?:Array|Promise|Symbol|Object|Proxy|JSON)$)/i;
  const _FAST_STEALTH_KEYS = ["__rebrowser_init", "__camoufox", "__juggler", "__drission", "__botasaurus", "__pydoll", "__lightpanda", "Cypress"];
  const _EVAL_STACK_LEAK_RE = /__puppeteer_evaluation_script__|__playwright_evaluation_script__|__cdp_evaluate__|__rebrowser_|__drission|pptr:evaluate|playwright:evaluate|(?:^|[\\s(@])evaluateOnNewDocument(?![/.\\w-])/i;
  const _reD3D = /Direct3D11|D3D11|Direct3D9/i, _reApG = /Apple GPU|Apple M\\d|Intel Iris OpenGL Engine/i, _reSwG = /SwiftShader|Subzero|llvmpipe|Mesa OffScreen|Software Rasterizer|Microsoft Basic Render Driver/i;
  const _rCD = typeof console !== "undefined" && _isF(console.debug) ? console.debug : null;
  const _cDb = _rCD && _rCD.name === "debug" && (() => {
    try { return isNativeNamed(_rCD, "debug"); } catch { return false; }
  })() ? _ra(_qt, _rCD, [console]) : null;
  const _sFT = !_SF || _SF.name !== "for" || (() => {
    try { return !isNativeNamed(_SF, "for"); } catch { return true; }
  })();
  let _bridgeTampered = _sFT;

  const BASE = ${escapeInlineJson(normBase)};
  const VERSION = ${escapeInlineJson(pkgVersion)};
  const POLICY_LOCKED = ${escapeInlineJson(isPolicyLocked)};
  const _BSW = ${escapeInlineJson(effectiveBlockSoftwareWebgl)};
  const _PGP = ${escapeInlineJson(normPlayPath)};
  const SUSPICIOUS_CLICK_TTL_MS = ${susClickTtl};

  const _q9 = (el, name) => {
    if (!el) return null;
    try {
      if (_eG) return _ra(_eG, el, [name]);
      return _isF(el.getAttribute) ? el.getAttribute(name) : null;
    } catch { return null; }
  };
  const scriptEl = document.currentScript;
  const B_T = _q9(scriptEl, "data-vb-bridge") || "";
  const _vg = _q9(scriptEl, "data-unified");
  const UNIFIED_MODE = ${escapeInlineJson(Boolean(unified))} || (_vg !== null && /^(true|1)$/i.test(String(_vg).trim()));
  const STEALTH_MODE = ${escapeInlineJson(isStealthMode)};
  const _AK_A = ${_attestKeyParts ? escapeInlineJson(_attestKeyParts.a) : "null"};
  const _AK_B = ${_attestKeyParts ? escapeInlineJson(_attestKeyParts.b) : "null"};
  let _pG = false;

  // Fail-closed pre-existing global & customElement check (runs in BOTH standalone AND embedded unified bundles!)
  ${stealthMode && unified ? "" : `try {
    const exVbD = _gopd(_wn, "VeilBreak"), exCe = _G.customElements ? customElements.get("veil-break") : null, exID = _SF ? _gopd(_wn, _SF("__VEILBREAK_INTERNAL__")) : null;
    const isLk = (d) => d && d.configurable === false && d.writable === false && d.value && _q6(d.value) && d.value.unified === true;
    if (!_isEmbeddedUnified && UNIFIED_MODE && isLk(exVbD) && _gopd(_wn, "ProxySnare")) return;
    if (exVbD || exCe || exID) {
      let okCo = false;
      if (_isEmbeddedUnified && isLk(exVbD) && exID && exID.configurable === false && exID.writable === false && exID.value === exVbD.value) {
        try {
          const _vh = _mp(_P(_gC("Performance")), "getEntriesByType") || _mp(_G.performance, "getEntriesByType");
          const cOr = _wn.location?.origin || "", ents = _vh && _G.performance ? (_ra(_vh, performance, ["resource"]) || []) : [];
          const _v2 = () => {
            try {
              if (!_isF(_dc.querySelectorAll)) return false;
              for (const el of _dc.querySelectorAll("script[src]")) {
                const rs = _q9(el, "src"); if (!rs) continue;
                try { const cu = sQH(new URL(rs, _dc.baseURI || _wn.location?.href || "").href); if (cOr && _sw(cu, cOr + "/") && _ew(cu, "/gate.js")) return true; } catch {}
              }
            } catch {}
            return false;
          };
          for (let i = 0; i < ents.length; i++) {
            const e = ents[i]; if (!e || !_isS(e.name)) continue;
            const it = _isS(e.initiatorType) ? e.initiatorType : "";
            if ((it && it !== "script" && it !== "link" && it !== "other") || (it === "link" && !_v2())) continue;
            const n = sQH(e.name);
            if (cOr && _sw(n, cOr + "/") && _ew(n, "/gate.js")) {
              const rs = e.responseStatus, stOk = _isN(rs) ? ((rs >= 200 && rs < 300) || rs === 304) : true;
              if (stOk && (!_isN(e.decodedBodySize) || e.decodedBodySize > 0 || e.transferSize > 0 || e.encodedBodySize > 0 || rs === 200 || rs === 304 || (!_isN(rs) && _isN(e.responseEnd) && e.responseEnd > 0 && _isN(e.duration) && e.duration >= 0))) { okCo = true; break; }
            }
          }
        } catch {}
      }
      if (okCo) {
        _pG = true;
        try { if (_isF(_G.console?.warn)) console.warn("[VeilBreak] Duplicate /__veilbreak/gate.js detected alongside unified /__proxysnare/guard.js — remove standalone gate.js <script>."); } catch {}
      } else {
        _bridgeTampered = true;
        if (_SF) try { _dD(_wn, _SF("__VB_BRIDGE_TAMPERED__"), true, false, false, false); } catch {}
      }
    }
  } catch { _bridgeTampered = true; }`}

  const V_MD = _oc(null), MODE_RANK = _oc(null);
  V_MD.off = V_MD.monitor = V_MD.balanced = V_MD.strict = V_MD.paranoid = 1;
  MODE_RANK.off = 0; MODE_RANK.monitor = 1; MODE_RANK.balanced = 2; MODE_RANK.strict = 3; MODE_RANK.paranoid = 4;
  function normM(m, fallback = "strict") { const s = _lo(_tr(_St(m || fallback))); return s === "observe" ? "monitor" : (_ra(_hO, V_MD, [s]) && V_MD[s] === 1 ? s : fallback); }
  const nAt = (k) => { const v = _q9(scriptEl, k); return v === null ? "" : _lo(_tr(_St(v))); };
  const _SM = normM(${escapeInlineJson(defaultMode)}, "strict"), _aMr = _q9(scriptEl, "data-mode"), _aM = _aMr ? normM(_aMr, _SM) : _SM;
  const DM = POLICY_LOCKED && MODE_RANK[_aM] < MODE_RANK[_SM] ? _SM : _aM;
  const ENF = DM === "strict" || DM === "balanced" || DM === "paranoid";
  const _v1 = ${escapeInlineJson(Boolean(autoBlockPage))}, _nBk = nAt("data-block-page"), _rCp = _wn.location?.pathname || "/";
  let cPE = _rCp.length; while (cPE > 1 && _rCp.charCodeAt(cPE - 1) === 47) cPE--;
  const _v7 = (cPE === _rCp.length ? _rCp : _rCp.slice(0, cPE)) || "/";
  const _ve = (_nBk === "false" || _nBk === "0") && (!POLICY_LOCKED || (_B(_PGP) && _v7 === _PGP)) ? false : (_nBk === "true" || _nBk === "1" || _v1);
  const _SAC = ${escapeInlineJson(antiCdp !== false)}, _nC = nAt("data-anti-cdp");
  const _DC = (_nC === "false" || _nC === "0") && !(POLICY_LOCKED && _SAC) ? false : (_nC === "true" || _nC === "1" ? true : _SAC);
  const _SAD = ${escapeInlineJson(effectiveAllowDevTools)}, _EXP_AD = ${escapeInlineJson(hasExplicitAllowDevTools)}, _nD = nAt("data-allow-devtools");
  const D_D = (_nD === "true" || _nD === "1") && !(POLICY_LOCKED && !_SAD) ? true : (_nD === "false" || _nD === "0" ? false : ((_EXP_AD || POLICY_LOCKED) ? _SAD : (DM === "balanced" || DM === "monitor" || DM === "off")));
  ${standalonePathHelpers}
  ${unified ? "" : 'function _v8(obj) { return _ra(_jS, JSON, [obj]).replace(/[\\u0080-\\uffff]/g, (c) => "\\\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")); }'}
  ${standaloneRulesAndFetch}
  const _wR = _gC("WeakRef"), _PC = 48;
  const kin = { moves: 0, _zM: 0, _dT: 0, _pts: new _F64(96), _pH: 0, _pN: 0, _pT: 0, pointerType: "mouse", lastClick: null, lTA: 0, consecutiveTeleports: 0, _lT: 0, lastTeleportEl: null };
  const _rPts = () => { kin._pH = kin._pN = kin._pT = 0; };
  const mWM = () => { if (!_Wm) return null; try { return new _Wm(); } catch { return null; } };
  const cEv = mWM(), wmGet = (m, k) => (m && _wmGet ? _ra(_wmGet, m, [k]) : _U), wmSet = (m, k, v) => (m && _wmSet ? _ra(_wmSet, m, [k, v]) : _U);
  const isTN = (e) => { if (!e || (_Ev && !(e instanceof _Ev))) return false; try { return _isTrustedGet ? _ra(_isTrustedGet, e, []) === true : e.isTrusted === true; } catch { return false; } };
  const _cO = { capture: true, passive: true };
  _q3(_wn, "pointermove", (e) => {
    if (!isTN(e)) return;
    const pt = e.pointerType || kin.pointerType; kin.pointerType = pt; kin.moves++;
    if (e.movementX === 0 && e.movementY === 0) kin._zM++;
    if (pt === "touch" || pt === "pen") return;
    const cx = e.clientX, cy = e.clientY;
    if (_isN(cx) && _isN(cy)) {
      const now = _pN();
      if (kin._pT > 0 && (now - kin._pT) > 400) _rPts();
      kin._pT = now;
      const cnt = kin._pN;
      if (cnt > 0) { const li = ((kin._pH + cnt - 1) % _PC) * 2; if (kin._pts[li] === cx && kin._pts[li + 1] === cy) return; }
      const sl = cnt < _PC ? ((kin._pH + cnt) % _PC) * 2 : (kin._pH * 2);
      if (cnt < _PC) kin._pN = cnt + 1; else kin._pH = (kin._pH + 1) % _PC;
      kin._pts[sl] = cx; kin._pts[sl + 1] = cy;
    }
  }, _cO);
  const _fPG = _isEmbeddedUnified && typeof __PS_MARK_GESTURE__ === "function" ? __PS_MARK_GESTURE__ : null;
  _q3(_wn, "pointerdown", (e) => { if (_fPG) _fPG(e); if (!isTN(e)) return; const now = _pN(); kin.lTA = kin._dT = now; kin.pointerType = e.pointerType || "mouse"; }, _cO);
  _q3(_wn, "keydown", (e) => { if (_fPG) _fPG(e); if (isTN(e)) { kin.lTA = _pN(); kin.lastClick = null; } kin.consecutiveTeleports = 0; _rPts(); }, _cO);
  _q3(_wn, "blur", _rPts, _cO);
  _q3(_wn, "focusin", () => { kin.consecutiveTeleports = 0; }, _cO);
  for (const gEv of ["change", "input", "submit", "touchstart", "pointerup", "keyup", "compositionend"]) {
    _q3(_wn, gEv, (e) => { if (_fPG) _fPG(e); if (gEv === "touchstart") _rPts(); if (isTN(e)) { const nt = _pN(); if (!((gEv === "submit" || gEv === "change" || gEv === "input") && _B(kin.lastClick && (nt - kin.lastClick.ts) < 250))) { kin.lTA = nt; if (gEv !== "pointerup") kin.lastClick = null; } } }, _cO);
  }
  function isIC(el) { return _B(el && _isF(el.closest) && el.closest('button, a, [role="button"], input[type="submit"], input[type="button"]')); }
  function isVis(el) {
    if (!el || !_isF(el.getClientRects) || !_isF(el.getBoundingClientRect)) return false;
    try {
      const st = _wn.getComputedStyle(el);
      if (st && (st.visibility === "hidden" || st.display === "none" || st.opacity === "0" || parseFloat(st.opacity) === 0 || st.clip === "rect(0px, 0px, 0px, 0px)" || (st.clipPath && st.clipPath.includes("50%")))) return false;
      if (el.getClientRects().length === 0) return false;
      const r = el.getBoundingClientRect();
      return !((r.width <= 1 && r.height <= 1) || r.right <= 0 || r.bottom <= 0 || r.left >= _wn.innerWidth || r.top >= _wn.innerHeight);
    } catch { return el.offsetParent !== null; }
  }
  function hitC(e, el) { try { if (el && _isF(el.getBoundingClientRect) && e && _isN(e.clientX)) { const r = el.getBoundingClientRect(); if (r.width > 4 && r.height > 4) return _mA(e.clientX - (r.left + r.width / 2)) < 0.75 && _mA(e.clientY - (r.top + r.height / 2)) < 0.75; } } catch {} return false; }
  function isLinT(pts, h, n) {
    if (!pts || n < 6) return false;
    const i0 = h * 2, iN = ((h + n - 1) % _PC) * 2, x0 = pts[i0], y0 = pts[i0 + 1], dx = pts[iN] - x0, dy = pts[iN + 1] - y0;
    if (_mA(dx) < 25 || _mA(dy) < 25 || _mA(_mA(dx) - _mA(dy)) <= 2) return false;
    const d = _mSq(dx * dx + dy * dy); if (d < 120) return false;
    let pl = 0, mp = 0, px = x0, py = y0;
    for (let k = 1; k < n; k++) { const j = ((h + k) % _PC) * 2, xi = pts[j], yi = pts[j + 1], sx = xi - px, sy = yi - py; pl += _mSq(sx * sx + sy * sy); const pd = _mA((xi - x0) * dy - (yi - y0) * dx) / d; if (pd > mp) mp = pd; px = xi; py = yi; }
    return (pl / d) < 1.0005 && mp < 0.25;
  }
  function captureInteraction(e, targetEl, explicit = false) {
    const el = targetEl || e?.currentTarget || e?.target, isGenuineEvent = _B(_Ev && e instanceof _Ev);
    let base = e && typeof e === "object" ? wmGet(cEv, e) : null;
    const _v18 = _B(base);
    if (!base) {
      const upTs = _pN(); let tf = false;
      if (isGenuineEvent) try { tf = _isTrustedGet ? _B(_ra(_isTrustedGet, e, [])) : _B(e.isTrusted); } catch {}
      base = { isTrusted: tf, detail: Number(e?.detail ?? 0), pointerType: e?.pointerType || kin.pointerType || "mouse", pointerMoves: kin.moves, zeroMoveCount: kin._zM, dwellMs: kin._dT > 0 ? Number((upTs - kin._dT).toFixed(2)) : -1, linearTrajectory: kin._pT > 0 && (upTs - kin._pT) <= 400 && isLinT(kin._pts, kin._pH, kin._pN), ts: upTs };
      if (isGenuineEvent) wmSet(cEv, e, base);
      if (!explicit || isGenuineEvent) { kin.moves = kin._zM = kin._dT = 0; _rPts(); }
    }
    const hCt = hitC(e, el), pType = _lo(_St(base.pointerType || "mouse"));
    const isTp = base.isTrusted === true && base.detail >= 1 && pType !== "touch" && pType !== "pen" && hCt && ((base.pointerMoves <= 3 && base.dwellMs > 0 && base.dwellMs < 12) || (base.pointerMoves === 0 && base.dwellMs > 0 && base.dwellMs < 8) || (_B(base.linearTrajectory) && base.dwellMs !== 0));
    if (!explicit) {
      if (isTp) {
        const pEl = kin.lastTeleportEl ? (_wR ? kin.lastTeleportEl.deref() : kin.lastTeleportEl) : null;
        if (kin._lT > 0 && base.ts - kin._lT > 4000) kin.consecutiveTeleports = 1;
        else if (el && el !== pEl) kin.consecutiveTeleports++;
        else if (kin.consecutiveTeleports === 0) kin.consecutiveTeleports = 1;
        kin._lT = base.ts; kin.lastTeleportEl = el ? (_wR ? new _wR(el) : el) : null;
      } else if (base.isTrusted) { kin.consecutiveTeleports = kin._lT = 0; kin.lastTeleportEl = null; }
    }
    const info = { ...base, hitExactCenter: hCt, passive: !explicit, consecutiveTeleports: kin.consecutiveTeleports };
    if (!explicit && info.isTrusted) { kin.lTA = info.ts; if (!isTp && !isIC(el)) kin.lastClick = null; }
    const _vv = !info.isTrusted && kin.lTA > 0 && (info.ts - kin.lTA) <= 1500, _v14 = _B(kin.lastClick && (!kin.lastClick.isTrusted || kin.lastClick.consecutiveTeleports > 0));
    if ((explicit && (_v18 || isGenuineEvent) && (!_v14 || !info.isTrusted)) || (!explicit && info.isTrusted && isIC(el)) || (!explicit && !info.isTrusted && !_vv && isIC(el) && isVis(el))) kin.lastClick = info;
    return info;
  }
  function gFLC(consume = false) {
    const lc = kin.lastClick; if (!lc) return null;
    if (kin.lTA > (lc.ts || 0)) { kin.lastClick = null; return null; }
    const isPU = _B(lc.passive && lc.isTrusted === false && (lc.consecutiveTeleports || 0) < 2), isLS = (!lc.passive && lc.isTrusted === false) || (lc.consecutiveTeleports || 0) >= 2;
    if (_pN() - (lc.ts || 0) > (isPU ? 250 : (isLS ? SUSPICIOUS_CLICK_TTL_MS : 1500))) { kin.lastClick = null; if (!_wR && kin.lastTeleportEl && _pN() - kin._lT > 4000) kin.lastTeleportEl = null; return null; }
    const snap = _of({ ...lc }); if (consume) kin.lastClick = null; return snap;
  }
  function tF(mode) { const m = normM(mode, "strict"); return (m === "off" || m === "monitor") ? Infinity : (m === "balanced" ? 4 : 2); }
  function evInt(info, mode, _eTs = null) {
    const m = normM(mode, DM), threshold = tF(m);
    if (m === "off" || !info) return { ok: true, blocked: false, score: 0, threshold, mode: m, reasons: [], details: info || null };
    let score = 0; const reasons = [], pType = _lo(_St(info.pointerType || "mouse")), refTs = _isN(_eTs) && _nIF(_eTs) ? _eTs : _pN();
    if (info.isTrusted === false) { if (!info.passive || !info.ts || (refTs >= info.ts && (refTs - info.ts) <= 250)) { score += 6; reasons.push("UNTRUSTED_SYNTHETIC_CLICK"); } }
    else if (info.isTrusted === true && info.detail >= 1 && pType !== "touch" && pType !== "pen") {
      const act = !info.passive || (m !== "balanced" && (info.consecutiveTeleports || 0) >= 2 && (info.dwellMs > 0 || (_B(info.linearTrajectory) && info.dwellMs !== 0)));
      const tp = act && info.pointerMoves <= 3 && info.dwellMs > 0 && info.dwellMs < 12 && info.hitExactCenter, zt = act && info.pointerMoves === 0 && info.dwellMs > 0 && info.dwellMs < 8, lt = act && _B(info.linearTrajectory) && info.dwellMs !== 0 && info.hitExactCenter;
      if (tp || zt || lt) { score += 4; if (tp) reasons.push("TELEPORT_CLICK_PHYSICS"); if (zt) reasons.push("ZERO_TRAJECTORY_INSTANT_CLICK"); if (lt) reasons.push("LINEAR_ROBOTIC_TRAJECTORY"); }
    }
    const blocked = m !== "monitor" && score >= threshold;
    return { ok: !blocked, blocked, score, threshold, mode: m, reasons, details: info };
  }
  _q3(_wn, "click", (e) => { if (_fPG) _fPG(e); captureInteraction(e, e.target, false); }, _cO);
  const _HEX="0123456789abcdef";
  function toHex(buf){const u=buf instanceof _U8?buf:new _U8(buf);let out="";for(let i=0;i<u.length;i++){const b=u[i];out+=_HEX[b>>>4]+_HEX[b&15];}return out;}
  ` + (omitFallbackSha256 ? `
  function sha256FallbackHex(str){return typeof __PS_SHA256_HEX__==="function"?__PS_SHA256_HEX__(str):"";}` : `
  const SHA256_K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const S256W=new _I32(64),S256O=new _I32(8);
  function p256(buf,byteLen){
    const padLen=((byteLen+9+63)>>6)<<6;buf[byteLen]=0x80;
    for(let z=byteLen+1;z<padLen-8;z++)buf[z]=0;
    const bitLen=byteLen*8,hi=_mF(bitLen/0x100000000)>>>0,lo=bitLen>>>0;
    buf[padLen-8]=(hi>>>24)&255;buf[padLen-7]=(hi>>>16)&255;buf[padLen-6]=(hi>>>8)&255;buf[padLen-5]=hi&255;
    buf[padLen-4]=(lo>>>24)&255;buf[padLen-3]=(lo>>>16)&255;buf[padLen-2]=(lo>>>8)&255;buf[padLen-1]=lo&255;
    return padLen;
  }
  function s256C(buf,padLen){
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    for(let o=0;o<padLen;o+=64){
      for(let i=0;i<16;i++){const p=o+(i<<2);S256W[i]=(buf[p]<<24)|(buf[p+1]<<16)|(buf[p+2]<<8)|buf[p+3];}
      for(let i=16;i<64;i++){const w15=S256W[i-15],w2=S256W[i-2];S256W[i]=(S256W[i-16]+(((w15>>>7)|(w15<<25))^((w15>>>18)|(w15<<14))^(w15>>>3))+S256W[i-7]+(((w2>>>17)|(w2<<15))^((w2>>>19)|(w2<<13))^(w2>>>10)))|0;}
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for(let i=0;i<64;i++){const t1=(h+(((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)))+((e&f)^(~e&g))+SHA256_K[i]+S256W[i])|0,t2=((((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&b)^(a&c)^(b&c)))|0;h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
      h0=(h0+a)|0;h1=(h1+b)|0;h2=(h2+c)|0;h3=(h3+d)|0;h4=(h4+e)|0;h5=(h5+f)|0;h6=(h6+g)|0;h7=(h7+h)|0;
    }
    S256O[0]=h0;S256O[1]=h1;S256O[2]=h2;S256O[3]=h3;S256O[4]=h4;S256O[5]=h5;S256O[6]=h6;S256O[7]=h7;return S256O;
  }
  function _q5(str){const bytes=_qg(str),padLen=((bytes.length+9+63)>>6)<<6,m=new _U8(padLen);for(let i=0;i<bytes.length;i++)m[i]=bytes[i];p256(m,bytes.length);return s256C(m,padLen);}
  function sha256FallbackHex(str){const w=_q5(str);let out="";for(let i=0;i<8;i++){const v=w[i]>>>0;out+=_HEX[(v>>>28)&15]+_HEX[(v>>>24)&15]+_HEX[(v>>>20)&15]+_HEX[(v>>>16)&15]+_HEX[(v>>>12)&15]+_HEX[(v>>>8)&15]+_HEX[(v>>>4)&15]+_HEX[v&15];}return out;}`) + `
  async function sha256Hex(str){
    if(_qq&&_sD){try{const box=await new _NP((res,rej)=>{(async()=>{try{const b=_oc(null);b.v=await _ra(_sD,_qq,["SHA-256",_qg(str)]);res(b);}catch(e){rej(e);}})();});return toHex(box.v);}catch{}}
    return typeof __PS_SHA256_HEX__==="function"?__PS_SHA256_HEX__(str):sha256FallbackHex(str);
  }` + (!_attestKeyParts ? "" : `
  function hexToU8(hx){const o=new _U8(hx.length>>1);for(let i=0;i<o.length;i++){const c1=hx.charCodeAt(i*2),c2=hx.charCodeAt(i*2+1);const n1=c1<=57?c1-48:(c1<=70?c1-55:c1-87),n2=c2<=57?c2-48:(c2<=70?c2-55:c2-87);o[i]=(n1<<4)|n2;}return o;}
  async function sha256Bytes(u8){
    if(_qq&&_sD){try{const box=await new _NP((res,rej)=>{(async()=>{try{const b=_oc(null);b.v=await _ra(_sD,_qq,["SHA-256",u8]);res(b);}catch(e){rej(e);}})();});return new _U8(box.v);}catch{}}
    if(typeof __PS_SHA256_BYTES_HEX__==="function")return hexToU8(__PS_SHA256_BYTES_HEX__(u8));
    ${omitFallbackSha256 ? 'return new _U8(32);' : 'const padLen=((u8.length+9+63)>>6)<<6,m=new _U8(padLen);for(let i=0;i<u8.length;i++)m[i]=u8[i];p256(m,u8.length);const w=s256C(m,padLen),out=new _U8(32);for(let i=0;i<8;i++){const v=w[i]>>>0;out[i*4]=(v>>>24)&255;out[i*4+1]=(v>>>16)&255;out[i*4+2]=(v>>>8)&255;out[i*4+3]=v&255;}return out;'}
  }
  async function hmacSha256Hex(key32,msgStr){
    const msg=_qg(msgStr),inner=new _U8(64+msg.length);
    for(let i=0;i<64;i++)inner[i]=(i<key32.length?key32[i]:0)^0x36;
    for(let i=0;i<msg.length;i++)inner[64+i]=msg[i];
    const ih=await sha256Bytes(inner),outer=new _U8(96);
    for(let i=0;i<64;i++)outer[i]=(i<key32.length?key32[i]:0)^0x5c;
    for(let i=0;i<32;i++)outer[64+i]=ih[i];
    return toHex(await sha256Bytes(outer));
  }
  function concatU8(a,b){const o=new _U8(a.length+b.length);for(let i=0;i<a.length;i++)o[i]=a[i];for(let i=0;i<b.length;i++)o[a.length+i]=b[i];return o;}`) + `` + (!needFullPathAndPow ? `
  function solveTicketPow(){return "0";}` : `
  function hasLZ(words,bits){let rem=bits;for(let i=0;i<words.length&&rem>0;i++){const w=words[i]>>>0;if(rem>=32){if(w!==0)return false;rem-=32;}else return _mZ(w)>=rem;}return true;}
  const _POW_SCRATCH=new _U8(128),_B36_TMP=new _U8(12);
  function solveTicketPow(ticket,challenge,difficulty){
    if(!difficulty||difficulty<=0||!ticket||!challenge)return "0";
    const prefix="VB_POW_V2|"+ticket+"|"+challenge+"|",pLen=prefix.length;
    let aPf=pLen<=104;
    if(aPf)for(let j=0;j<pLen;j++){const ch=_ra(_sCC,prefix,[j]);if(ch>0x7f){aPf=false;break;}_POW_SCRATCH[j]=ch;}
    if(aPf&&difficulty<=32){
      for(let i=0;i<5000000;i++){
        let n=i,nLen=0;
        if(n===0){_POW_SCRATCH[pLen]=48;nLen=1;}
        else{
          while(n>0){const q=(n/36)|0,d=n-q*36;_B36_TMP[nLen++]=d<10?48+d:87+d;n=q;}
          if(pLen+nLen>119){const nonce=i.toString(36);if(hasLZ(_q5(prefix+nonce),difficulty))return nonce;continue;}
          for(let j=0;j<nLen;j++)_POW_SCRATCH[pLen+j]=_B36_TMP[nLen-1-j];
        }
        if(_mZ(s256C(_POW_SCRATCH,p256(_POW_SCRATCH,pLen+nLen))[0]>>>0)>=difficulty)return i.toString(36);
      }
      return "0";
    }
    for(let i=0;i<5000000;i++){const nonce=i.toString(36);if(hasLZ(_q5(prefix+nonce),difficulty))return nonce;}
    return "0";
  }`) + `

  function zAct() { const Z = typeof window !== "undefined" ? window.Zone : undefined; return Boolean(Z && (typeof Z === "function" || typeof Z === "object") && Z.current && typeof Z.current === "object"); }
  function zPG(prop, origFn) { if (!origFn || !zAct()) return false; const d = _gopd(window, zSm(prop)); return Boolean(d && !d.get && !d.set && d.value === origFn); }
  function zPP(proto, prop, origFn) { if (!proto || !origFn || !zAct()) return false; const d = _gopd(proto, zSm(prop)); return Boolean(d && !d.get && !d.set && d.value === origFn); }
  function zPC() {
    if (!_hZL || !_sZP || !_vZT || !zAct()) return false;
    const d = _gopd(window, "Promise"), liveP = d && !d.get && !d.set ? d.value : null;
    if (liveP !== _sZP || typeof liveP !== "function") return false;
    const okN = liveP.name === "ZoneAwarePromise" || (_ra(_hO, liveP, ["toString"]) && _isF(liveP.toString) && liveP.toString() === "function ZoneAwarePromise() { [native code] }");
    if (!okN || !zPG("Promise", _NP)) return false;
    const z = liveP.prototype ? _gopd(liveP.prototype, "then") : null;
    return Boolean(z && _isF(z.value) && z.value === _vZT);
  }
  function zNTP(thenDesc) { return Boolean(_hZL && _sZT && thenDesc && _isF(thenDesc.value) && zPP(_NP.prototype, "then", _q1) && thenDesc.value === _sZT); }
  function zTSP(fn) { if (!_hZL || !_sZTS || !_isF(fn) || fn.name !== "toString" || !zAct()) return false; const d = _gopd(fn, zSm("OriginalDelegate")); return Boolean(d && !d.get && !d.set && d.value === _fTS && fn === _sZTS); }
  function nPT(p, onFulfilled, onRejected) {
    (async () => { try { const val = await (_nPR && _NP ? _ra(_nPR, _NP, [p]) : p); if (onFulfilled) onFulfilled(val); } catch (err) { if (onRejected) onRejected(err); } })();
  }
  function tmOk() {
    try {
      if (_sTo && (typeof setTimeout !== "function" || (setTimeout !== _sTo && !(setTimeout === _sT && zPG("setTimeout", _sTo))))) return false;
      if (_cT && (typeof clearTimeout !== "function" || (clearTimeout !== _cT && !(clearTimeout === _v5 && zPG("clearTimeout", _cT))))) return false;
      return true;
    } catch { return false; }
  }
  function cPo() {
    try {
      if (("then" in _oP) || Object !== _Ob || Array !== _Array || RegExp !== _ql || _rxP.test !== _qs || _rxP.exec !== _rE || (_fP.toString !== _fTS && !zTSP(_fP.toString)) || _Ob.create !== _oc || _Ob.freeze !== _of || _Ob.isFrozen !== _q6 || (_Sy && (typeof Symbol !== "function" || Symbol !== _Sy)) || !tmOk()) return false;
      if (Promise !== _NP && !zPC()) return false;
      const cd = _gopd(_NP.prototype, "constructor"), td = _gopd(_NP.prototype, "then");
      if (!cd || cd.value !== _NP || !td || (td.value !== _q1 && !zNTP(td))) return false;
      if (_sSp) { if (_Sy.species !== _sSp) return false; const sd = _gopd(_NP, _sSp); if (_pSG ? (!sd || sd.get !== _pSG) : (sd || (_sSp in _NP))) return false; }
      return true;
    } catch { return false; }
  }

  function mkSP(executor, fallbackVal = undefined) {
    try { let called = false; const p = new _NP((res, rej) => { called = true; executor(res, rej); }); if (called && p && _isF(p.then)) return p; } catch {}
    return (async () => fallbackVal)();
  }
  function withTimeout(promise, ms, fallback = null) {
    const box = (v) => { const b = _oc(null); b.v = v; return b; };
    return mkSP((resolve) => {
      let done = false, tm = null;
      const _vi = () => { if (tm !== null && _cT) { try { _ra(_cT, window, [tm]); } catch {} tm = null; } };
      (async () => { try { const v = await promise; if (!done) { done = true; _vi(); resolve(box(v)); } } catch { if (!done) { done = true; _vi(); resolve(box(fallback)); } } })();
      if (!_sTo) { if (!done) { done = true; resolve(box(fallback)); } return; }
      try { tm = _ra(_sTo, _wn, [() => { if (!done) { done = true; resolve(box(fallback)); } }, ms]); } catch { if (!done) { done = true; resolve(box(fallback)); } }
    }, box(fallback));
  }

  let _lIT = -1;
  let _lIR = { tripped: false, consoleTampered: false };
  // Lightweight 6-intrinsic fresh iframe helper isolated inside a closed ShadowRoot (defeats synchronous Chromium/WebKit
  // about:blank capture-phase 'load' listeners because load has composed:false, and avoids unverified frame.style access!).
${openBaseRealmCode}

  // Full cold-boot cross-realm verification (reuses openBaseFreshRealm + checks ~75 JS/DOM/Symbol intrinsics using untouched fWin.Reflect.apply!)
  function openVerifiedFreshRealm(mode = DM) {
    const eM = normM(mode, DM), base = openBaseFreshRealm();
    if (!base.ok) return base;
    const { frame, host, win, fToStr: fS, fExec: fE, createElFn, appendFn, cwGet, cleanup } = base;
    const fT = () => ({ ok: false, tampered: true, frame, host, win, fToStr: fS, fExec: fE, cleanup });
    try {
      if (!cPo() || Function !== _qc || Reflect !== _qm || Date !== _Date || Math !== _Math || JSON !== _JSON || String !== _St || Uint8Array !== _U8 || Int32Array !== _I32 || (_fP.toString !== _fTS && !zTSP(_fP.toString)) || _Ob.prototype !== _oP || _Array.prototype !== _qn || _ql.prototype !== _rxP || _qc.prototype !== _fP) return fT();
      for (const [k, cap, extra] of [["Event", _Ev, 1], ["TextEncoder", _TE, _qf], ["Headers", _Hd, _hS && _hG && _hD], ["WeakMap", _Wm, _wmGet && _wmSet], ["Worker", _Wk, 1], ["Blob", _Blob, 1]]) if (win?.[k] && (!cap || _gC(k) !== cap || !extra)) return fT();
      if ((win?.Element?.prototype && _isF(win.Element.prototype.getAttribute) && !_eG) || (win?.URL && _isF(win.URL.createObjectURL) && (!_URL || _gC("URL") !== _URL || !_uCO || URL.createObjectURL !== _uCO)) || ((win?.OfflineAudioContext || win?.webkitOfflineAudioContext) && (!_Oa || !_oSR))) return fT();
      for (const k of ["then", "get", "set", "value", "writable"]) if (k in _oP) return fT();
      for (const [sy, k] of [[_qd, "split"], [_sR, "replace"], [_qe, "match"]]) if (sy && (_Sy[k] !== sy || (sy in _sP))) return fT();
      const fA = win?.Reflect && _isF(win.Reflect.apply) ? win.Reflect.apply : _ra;
      if (win?.Reflect && _isF(win.Reflect.apply) && (fA === _ra || !_iN(fA, "apply", fS, fE, fA))) return fT();
      if (hasPI(_gopn, fE, fA)) return fT();
      const mF = _oc(null), mN = _oc(null), mG = _oc(null); let mL = 0;
      const an = (f, n, g = false) => { mF[mL] = f; mN[mL] = n; mG[mL] = _B(g); mL++; };
      const ap = (a, b, n) => { an(a, n); an(b, n); };
      const SP = _St.prototype, FP = _fP, RP = _rxP;
      for (const [a, b, n] of [
        [_ra, _qm.apply, "apply"], [_St, _St, "String"], [_oc, _Ob.create, "create"], [_of, _Ob.freeze, "freeze"],
        [_q6, _Ob.isFrozen, "isFrozen"], [_U8, _U8, "Uint8Array"], [_qi, _Date.now, "now"], [_mA, _Math.abs, "abs"],
        [_mSq, _Math.sqrt, "sqrt"], [_nIF, Number.isFinite, "isFinite"], [_nII, Number.isInteger, "isInteger"],
        [_fnCall, FP.call, "call"], [_fnApply, FP.apply, "apply"], [_qt, FP.bind, "bind"], [_rE, RP.exec, "exec"],
        [_dp, _Ob.defineProperty, "defineProperty"], [_gopn, _Ob.getOwnPropertyNames, "getOwnPropertyNames"],
        [_gopd, _Ob.getOwnPropertyDescriptor, "getOwnPropertyDescriptor"], [_hO, _oP.hasOwnProperty, "hasOwnProperty"],
        [_gP, _Ob.getPrototypeOf, "getPrototypeOf"], [_jS, _JSON.stringify, "stringify"],
      ]) ap(a, b, n);
      for (const [f, n] of [[_sLo, "toLowerCase"], [_sUp, "toUpperCase"], [_sSW, "startsWith"], [_sEW, "endsWith"], [_sTr, "trim"], [_sSp2, "split"], [_sRp, "replace"], [_sSl, "slice"], [_sIn, "includes"], [_sIx, "indexOf"], [_sCC, "charCodeAt"], [_sCA, "charAt"]]) ap(f, SP[n], n);
      for (const [f, n] of [[_Error, "Error"], [_NP, "Promise"], [_q1, "then"], [_nPR, "resolve"], [_I32, "Int32Array"], [_mF, "floor"], [_mR, "round"], [_mMx, "max"], [_mZ, "clz32"], [_qs, "test"], [_fTS, "toString"]]) an(f, n);
      if (_fP.toString === _fTS || !zTSP(_fP.toString)) an(_fP.toString, "toString");
      for (const [f, n] of [[RegExp.prototype.test, "test"], [createElFn, "createElement"], [appendFn, "appendChild"]]) an(f, n);
      if (!zPC()) an(Promise, "Promise");
      if (_pSG) { an(_pSG, "[Symbol.species]", true); an(_sSp ? _gopd(_NP, _sSp)?.get : null, "[Symbol.species]", true); }
      for (const [nm, cap, zFn] of [["setTimeout", _sTo, _sT], ["clearTimeout", _cT, _v5]]) {
        if (win && _isF(win[nm]) && _iN(win[nm], nm, fS, fE, fA)) { if (!cap) return fT(); an(cap, nm); if (!(_G[nm] === zFn && zPG(nm, cap))) an(_G[nm], nm); }
      }
      if ((eM === "strict" || eM === "paranoid") && win?.EventTarget?.prototype && _isF(win.EventTarget.prototype.addEventListener) && _iN(win.EventTarget.prototype.addEventListener, "addEventListener", fS, fE, fA)) {
        if (!_aEL || (_eP && _eP.addEventListener !== _aEL && !zPP(_eP, "addEventListener", _aEL))) return fT();
        an(_aEL, "addEventListener");
      }
      if (_rPN) { an(_rPN, "now"); if (_isF(_G.performance?.now)) an(_G.performance.now, "now"); if (_isF(_P(_gC("Performance"))?.now)) an(_P(_gC("Performance")).now, "now"); }
      if (!_TE || !_gC("TextEncoder") || !_qf || !_tEP || !_Hd || !_gC("Headers") || !_hS || !_hG || !_hD || !_Wm || !_gC("WeakMap") || !_wmGet || !_wmSet || !_wM || !cwGet) return fT();
      ap(_TE, TextEncoder, "TextEncoder"); ap(_qf, _tEP.encode, "encode");
      ap(_Hd, Headers, "Headers"); an(_hS, "set"); an(_hG, "get"); an(_hD, "delete");
      ap(_Wm, WeakMap, "WeakMap"); ap(_wmGet, _wM.get, "get"); ap(_wmSet, _wM.set, "set");
      if (_Wk) { if (_gC("Worker") !== _Wk) return fT(); ap(_Wk, Worker, "Worker"); }
      if (_Blob) { if (_gC("Blob") !== _Blob) return fT(); ap(_Blob, Blob, "Blob"); }
      if (_uCO) { if (!_URL || _gC("URL") !== _URL || URL.createObjectURL !== _uCO) return fT(); an(_uCO, "createObjectURL"); }
      an(cwGet, "contentWindow", true); if (_q8) an(_q8, "documentElement", true);
      if (_El?.prototype && !_eG) return fT();
      if (_eG) an(_eG, "getAttribute"); if (_Ev) an(_Ev, "Event");
      if (_isTrustedGet) an(_isTrustedGet, "isTrusted", true); if (_eAS) an(_eAS, "attachShadow");
      if (_rSR) { an(_rSR, "[Symbol.replace]"); if (_sR) an(_rxP[_sR], "[Symbol.replace]"); }
      if (_rSS) { an(_rSS, "[Symbol.split]"); if (_qd) an(_rxP[_qd], "[Symbol.split]"); }
      if (win?.Intl?.DateTimeFormat) { if (!_DTF || !_dtfRO) return fT(); an(_DTF, "DateTimeFormat"); an(_dtfRO, "resolvedOptions"); }
      if (_Oa) {
        if ((_gC("OfflineAudioContext") || _gC("webkitOfflineAudioContext")) !== _Oa || !_oSR) return fT();
        if (_oN) an(_Oa, _oN); an(_oSR, "startRendering");
        if (_isF(_P(_Oa)?.startRendering)) an(_P(_Oa).startRendering, "startRendering");
      }
      for (let i = 0; i < mL; i++) if (!_iN(mF[i], mN[i], fS, fE, fA, mG[i])) return fT();
      if (_isEmbeddedUnified && typeof __PS_ON_FRESH_REALM__ === "function") try { __PS_ON_FRESH_REALM__(fS, fE, win); } catch {}
      return { ok: true, tampered: false, frame, host, win, fToStr: fS, fExec: fE, cleanup };
    } catch { return { ok: false, tampered: true, frame, host, win: null, fToStr: null, fExec: null, cleanup }; }
  }

  function probeCdpWithConsole(exR, force = false) {
    const rPb = (fn, ctx) => {
      let tripped = false;
      try {
        const e = new _Error(); _qu(e, "stack", () => { tripped = true; return ""; }); _ra(fn, ctx, [e]);
        if (!tripped) {
          const pd = _gopd(_Error, "prepareStackTrace");
          if (pd && (!pd.writable || pd.get || pd.set)) return { ok: false, tripped: true };
          const pv = pd ? _Error.prepareStackTrace : undefined;
          try { _Error.prepareStackTrace = () => { tripped = true; return ""; }; _ra(fn, ctx, [new _Error("p")]); }
          finally { try { if (pd) _Error.prepareStackTrace = pv; else delete _Error.prepareStackTrace; } catch {} }
        }
        return { ok: true, tripped };
      } catch { return { ok: false, tripped: false }; }
    };
    if (_cDb && !exR) { const rp = rPb(_cDb, console); return rp.ok ? { tripped: rp.tripped, consoleTampered: false } : { tripped: !D_D, consoleTampered: true }; }
    const cRm = (realm) => {
      try {
        const fw = realm?.win, fToStr = realm?.fToStr, fExec = realm?.fExec, fDbg = fw?.console?.debug;
        if (realm?.ok && _isF(fToStr) && _isF(fExec) && _isF(fDbg) && fDbg.name === "debug" && isNativeNamed(fDbg, "debug", fToStr, fExec)) return rPb(fDbg, fw.console);
      } catch {}
      return { ok: false, tripped: false };
    };
    if (exR) {
      if (_cDb && exR.ok && exR.fExec && exR.fToStr) {
        try { if (isNativeNamed(_rCD, "debug", exR.fToStr, exR.fExec)) { const rp = rPb(_cDb, console); return rp.ok ? { tripped: rp.tripped, consoleTampered: false } : { tripped: !D_D, consoleTampered: true }; } } catch {}
      }
      const r = cRm(exR);
      return r.ok ? { tripped: r.tripped, consoleTampered: false } : { tripped: !D_D, consoleTampered: true };
    }
    const now = _pN(), iTM = D_D ? 30_000 : 2_500;
    if (!force && !_lIR.consoleTampered && _lIT >= 0 && (now - _lIT) < iTM) return _lIR;
    const realm = openBaseFreshRealm();
    try { const r = cRm(realm); if (r.ok) { _lIT = now; _lIR = { tripped: r.tripped, consoleTampered: false }; return _lIR; } return { tripped: !D_D, consoleTampered: true }; }
    finally { if (realm && realm.cleanup) realm.cleanup(); }
  }

  let _cdpCache = null, _cCT = 0, _lFT = -1, _fullAutoHit = false, _fullStealthHit = false;
  const _isDom = (v) => _B(v && typeof v === "object" && (v.nodeType > 0 || (v.length >= 0 && v[0]?.nodeType > 0)));
  function sSRDom() {
    try { const rt = _q8 ? _ra(_q8, _dc, []) : _dc.documentElement; if (rt && (_q9(rt, "webdriver") !== null || _q9(rt, "selenium") !== null)) return true; } catch {}
    try { for (let i = 0; i < _FAST_STEALTH_KEYS.length; i++) { const k = _FAST_STEALTH_KEYS[i]; if ((k in _wn && !_isDom(_wn[k])) || (k in _dc && !_isDom(_dc[k]))) return true; } } catch {}
    return false;
  }
  function scanGlobals(fullScan) {
    let a = false, r = sSRDom();
    try {
      for (let i = 0; i < _FAST_AUTOMATION_KEYS.length; i++) { const k = _FAST_AUTOMATION_KEYS[i]; if (k in _wn || k in _dc) { a = true; break; } }
      if (fullScan && (!a || !r)) {
        for (const obj of [_wn, _dc]) {
          const arr = _gopn(obj);
          for (let i = 0; i < arr.length; i++) { const k = arr[i]; if (!a && rxTest(_SUS_AUTOMATION_RE, k)) a = true; if (!r && rxTest(_STEALTH_RUNTIME_RE, k) && !_isDom(obj[k])) r = true; if (a && r) break; }
          if (a && r) break;
        }
      }
    } catch {}
    return { a, r };
  }
  function detectCdpActive(opts = false) {
    const o = opts && typeof opts === "object", f = o ? _B(opts.skipCache) : _B(opts), aF = o ? _B(opts.allowFullScan) : _B(opts), now = _pN();
    if (!f && !aF && _cdpCache && now - _cCT < ((_cdpCache.active || D_D) ? 15_000 : 2_000) && (_lFT < 0 || (now - _lFT) < 30_000)) return _of({ ..._cdpCache });
    const p = probeCdpWithConsole(null, f), rE = p.tripped, nF = aF || _lFT < 0 || (now - _lFT) >= 30_000, g = scanGlobals(nF);
    if (nF) { _lFT = now; _fullAutoHit = g.a; _fullStealthHit = g.r; }
    const aG = g.a || (!nF && _fullAutoHit && (now - _lFT) < 30_000), rI = g.r || (!nF && _fullStealthHit && (now - _lFT) < 30_000), wd = _B(_nv.webdriver);
    _cdpCache = _of({ active: rE || aG || rI || wd || p.consoleTampered, runtimeEnable: rE, automationGlobals: aG, runtimeInjection: rI, webdriver: wd, consoleTampered: p.consoleTampered });
    _cCT = now;
    if (_isEmbeddedUnified && typeof __PS_SYNC_CDP__ === "function") try { __PS_SYNC_CDP__(_cdpCache.active, _cCT); } catch {}
    return _of({ ..._cdpCache });
  }
  function cWF(mode, antiCdp, allowDevTools) {
    const m = normM(mode, DM);
    if (!antiCdp || m === "off") return 0;
    if (allowDevTools && (m === "strict" || m === "paranoid")) return 1;
    if (!allowDevTools && m === "balanced") return 4;
    return m === "paranoid" ? 6 : (m === "strict" ? 4 : 1);
  }
  function pWW(timeoutMs = 900) {
    const mkBox = (v) => { const b = _oc(null); b.v = v; return b; };
    return mkSP((resolve) => {
      const _vj = (v) => resolve(mkBox(v));
      if (!_sTo || !_Wk || !_Blob || !_URL || !_uCO || !_uRV) { _vj(null); return; }
      let url = null, w = null, tm = null, settled = false;
      const done = (val) => {
        if (settled) return; settled = true;
        if (tm !== null && _cT) try { _ra(_cT, _wn, [tm]); } catch {}
        if (w) {
          try { w.onmessage = w.onerror = w.onmessageerror = null; } catch {}
          try { if (_wTm) _ra(_wTm, w, []); else w.terminate(); } catch {}
          w = null;
        }
        if (url && _uRV) { try { _ra(_uRV, _URL, [url]); } catch {} url = null; }
        _vj(val);
      };
      try {
        const src = ${JSON.stringify(workerProbeSrc)};
        url = _ra(_uCO, _URL, [new _Blob([src], { type: "application/javascript" })]);
        w = new _Wk(url);
        tm = _sTo ? _ra(_sTo, _wn, [() => done(null), timeoutMs]) : null;
        if (_ra(_hO, w, ["postMessage"]) || _ra(_hO, w, ["onmessage"])) { done(null); return; }
        const onMsg = (ev) => done(ev?.data || null);
        const onErr = (ev) => { if (ev && _isF(ev.preventDefault)) ev.preventDefault(); done(null); };
        if (_aEL && _Et && w instanceof _Et) {
          _ra(_aEL, w, ["message", onMsg]);
          _ra(_aEL, w, ["error", onErr]);
          _ra(_aEL, w, ["messageerror", onErr]);
        } else {
          w.onmessage = onMsg; w.onerror = onErr; w.onmessageerror = onErr;
        }
        if (_wPM) _ra(_wPM, w, [1]); else w.postMessage(1);
      } catch { done(null); }
    }, mkBox(null));
  }

  async function runHardwareProbes({ antiCdp = _DC, mode = DM, allowDevTools = D_D } = {}) {
    const _rTz = () => { try { return _DTF && _dtfRO ? _St(_ra(_dtfRO, new _DTF(), [])?.timeZone || "") : _St(Intl.DateTimeFormat().resolvedOptions().timeZone || ""); } catch { return ""; } };
    const t0 = _pN(), _mLg0 = _St(_nv.language || ""), _mTz0 = _rTz(), wP = pWW(900), rPl = _St(_nv.platform || ""), cdpW = cWF(mode, antiCdp, allowDevTools);
    const d = { webdriver: _B(_nv.webdriver), freshIframeWebdriver: false, automationGlobalArtifact: false, cdpRuntimeEnable: false, softwareWebglHeadless: false, webdriverGetterSpoofed: false, nativeFunctionTampered: false, workerRealmContradiction: false, workerOk: false, canvas2dUniqueColors: 1, canvas2dRepeatDiff: 0, offscreenCanvasUniqueColors: 1, webglClearUniqueColors: 1, webglHardwareLie: false, webglRenderer: "", silentAudioNonZeroSamples: 0, domRectSubpixelDrift: false, domRectDelta: 0, osFontLie: false, viewportGeometryImpossibility: false, engineCoherenceLie: false, engineIdentityContradiction: false, uaDataLie: false, mediaGeometryContradiction: false, runtimeInjectionLeak: false, hardwareSpecLie: false, platform: _sl(stripPipes(rPl), 0, 48), probeMs: 0 };
    let sc = 0, fl = 0, iGk = /Firefox\\//.test(_nv.userAgent), isBrave = false, fRlm = null, wCdp = false;
    let _hBC = false, _hGC = false, _hRC = false, _hMI = false, _hOC = false, _fUD = null, _fEL = 0, _fES = "";
    const rs = [], hit = (p, b, r) => { sc += p; fl |= b; rs.push(r); }, mkT = () => { d.nativeFunctionTampered = true; }, mkWT = () => { d.webdriverGetterSpoofed = d.nativeFunctionTampered = true; };
    try {
      fRlm = openVerifiedFreshRealm(mode);
      const fW = fRlm.win, fTS = fRlm.fToStr || _fTS, fE = fRlm.fExec || _rE, wP2 = (k) => fW?.[k]?.prototype;
      try {
        const fCS = _isF(fW?.CSS?.supports) ? fW.CSS.supports : null, mCS = _isF(_G.CSS?.supports) ? _G.CSS.supports : null;
        if ((fCS && (!mCS || !_iN(mCS, "supports", fTS, fE, _ra))) || (!fCS && mCS && !_iN(mCS, "supports", fTS, fE, _ra))) mkT();
        const uCS = (fCS && _iN(fCS, "supports", fTS, fE, _ra)) ? fCS : ((mCS && _iN(mCS, "supports", fTS, fE, _ra)) ? mCS : null), uCO = uCS === fCS ? fW.CSS : (uCS === mCS ? CSS : null);
        if (uCS && uCO) { _hRC = _B(_ra(uCS, uCO, ["display", "block"]) && !_ra(uCS, uCO, ["-vb-nonexistent-prop", "1"])); _hGC = _B(_ra(uCS, uCO, ["-moz-appearance", "none"])); _hBC = _B(_hRC && _ra(uCS, uCO, ["-webkit-app-region", "drag"])); if (!iGk && _hGC) iGk = true; }
      } catch { mkT(); }
      const _sn = (u) => {
        if (!u || typeof u !== "object") return null;
        const b = [], r = u.brands, rL = r && _isN(r.length) ? _mMn(r.length, 32) : 0;
        for (let i = 0; i < rL; i++) { const it = r[i]; if (it) b[b.length] = { b: _St(it.brand || ""), v: _St(it.version || "") }; }
        return { b, p: _St(u.platform || ""), m: u.mobile };
      };
      let _iU = null, _mU = null, _mF2 = false;
      try {
        const rW = fW || _wn;
        _hMI = typeof rW.mozInnerScreenX === "number";
        _hOC = typeof rW.navigator?.oscpu === "string";
        if (_isF(rW.eval)) _fEL = _ra(fTS, rW.eval, []).length;
        _fES = _sl(_St(new (rW.Error || _Error)("x").stack || ""), 0, 4096);
        _iU = _sn(fW?.navigator?.userAgentData);
      } catch {}
      try {
        if (_B((_gP(_nv) && _gP(_nv) !== _oP) || _Nav?.prototype) && _gopd(_nv, "userAgentData")) mkT();
        _mU = _sn(_nv.userAgentData);
      } catch { _mF2 = true; }
      if (_mF2 && _iU) mkT();
      if (_mU || _iU) {
        const bs = [], addB = (s) => { if (s) for (let i = 0; i < s.b.length; i++) bs[bs.length] = s.b[i]; };
        addB(_iU); addB(_mU);
        const mP = _mU ? _mU.p : "", iP = _iU ? _iU.p : "", mPl = _lo(mP), iPl = _lo(iP), aD = (_nv.maxTouchPoints || 0) > 0 && mPl === "linux" && iPl === "android";
        _fUD = { b: bs, p: iP || mP || "", m: _iU ? _iU.m : _mU.m, mm: _B((mP && iP && mPl !== iPl && !aD) || (_mU && _iU && iP && typeof _mU.m === "boolean" && typeof _iU.m === "boolean" && _mU.m !== _iU.m && !aD)) };
      }
      try {
        const mBO = _gopd(_nv, "brave"), fBO = fW?.navigator ? _gopd(fW.navigator, "brave") : null, mB = _nv.brave, fB = fW?.navigator?.brave;
        if (fB && _isF(fB.isBrave)) { if (!_iN(fB.isBrave, "isBrave", fTS, fE, _ra) || !(mB && _isF(mB.isBrave) && _iN(mB.isBrave, "isBrave", fTS, fE, _ra)) || _B(mBO) !== _B(fBO)) mkT(); else isBrave = true; }
        else if (mBO || mB !== _U) mkT();
      } catch { mkT(); }
      try {
        if (fW?.navigator) {
          if (_gopd(fW.navigator, "webdriver")) mkWT();
          const fNP = _gP(fW.navigator), fOP = fW.Object?.prototype || null;
          if (wP2("Navigator") && fNP !== wP2("Navigator")) mkWT();
          if (wP2("Navigator") || (fNP && fNP !== fOP)) { const fWD = _gopd(fNP, "webdriver"); if (!fWD || !_isF(fWD.get) || !_iN(fWD.get, "webdriver", fTS, fE, _ra, true)) mkWT(); }
          d.freshIframeWebdriver = _B(fW.navigator.webdriver);
        }
      } catch { mkWT(); }
      if (antiCdp && (d.webdriver || d.freshIframeWebdriver)) hit(4, 64, "WEBDRIVER_FLAG");
      try {
        for (const obj of [_wn, _dc]) { const ks = _gopn(obj); for (let i = 0; i < ks.length; i++) {
          if (!d.automationGlobalArtifact && _ra(fE, _SUS_AUTOMATION_RE, [ks[i]]) !== null) d.automationGlobalArtifact = true;
          if (!d.runtimeInjectionLeak && _ra(fE, _STEALTH_RUNTIME_RE, [ks[i]]) !== null && !_isDom(obj[ks[i]])) d.runtimeInjectionLeak = true;
        } }
        if (!d.runtimeInjectionLeak && (sSRDom() || _ra(fE, _EVAL_STACK_LEAK_RE, [_fES]) !== null || _ra(fE, _EVAL_STACK_LEAK_RE, [_St(new _Error("x").stack || "")]) !== null)) d.runtimeInjectionLeak = true;
        if (antiCdp && d.automationGlobalArtifact) hit(4, 256, "AUTOMATION_GLOBAL_ARTIFACT");
        if (antiCdp && d.runtimeInjectionLeak) hit(4, 524288, "RUNTIME_INJECTION_LEAK");
      } catch {}
      const cPR = antiCdp ? probeCdpWithConsole(fRlm, true) : { tripped: false, consoleTampered: false };
      d.cdpRuntimeEnable = _B(antiCdp && cPR.tripped);
      if (antiCdp) {
        const nowC = _pN(), act = d.cdpRuntimeEnable || d.automationGlobalArtifact || d.runtimeInjectionLeak || d.webdriver || d.freshIframeWebdriver || cPR.consoleTampered;
        _lFT = nowC; _fullAutoHit = _B(d.automationGlobalArtifact); _fullStealthHit = _B(d.runtimeInjectionLeak);
        if (act || !(_cdpCache && _cdpCache.active && _cCT >= 0 && nowC >= _cCT && (nowC - _cCT) < 15_000)) {
          _cdpCache = _of({ active: act, runtimeEnable: d.cdpRuntimeEnable, automationGlobals: d.automationGlobalArtifact, runtimeInjection: d.runtimeInjectionLeak, webdriver: d.webdriver || d.freshIframeWebdriver, consoleTampered: cPR.consoleTampered });
          _cCT = nowC;
          if (_isEmbeddedUnified && typeof __PS_SYNC_CDP__ === "function") try { __PS_SYNC_CDP__(_cdpCache.active, _cCT); } catch {}
        }
      }
      if (!fRlm.ok || fRlm.tampered || cPR.consoleTampered || _bridgeTampered) mkT();
      if (!d.nativeFunctionTampered && fW?.console) {
        try { if (!_isF(fW.console.debug) || fW.console.debug.name !== "debug" || !_iN(fW.console.debug, "debug", fTS, fE)) mkT(); } catch { mkT(); }
      }
      let mNP = null;
      try {
        mNP = _gP(_nv);
        if ((fW?.Navigator && (!_Nav || _gC("Navigator") !== _Nav)) || (_Nav && _gC("Navigator") !== _Nav) || (_P(_Nav) && mNP !== _P(_Nav))) mkWT();
        const nPT = (mNP && mNP !== _oP) ? mNP : _P(_Nav), wdOwn = _gopd(_nv, "webdriver"), wdP = nPT ? _gopd(nPT, "webdriver") : null;
        if (wdOwn || (nPT && (!wdP || !_isF(wdP.get)))) d.webdriverGetterSpoofed = true;
        else if (wdP && _isF(wdP.get)) { try { if (!_iN(wdP.get, "webdriver", fTS, fE, _ra, true)) d.webdriverGetterSpoofed = true; } catch { d.webdriverGetterSpoofed = true; } }
      } catch { mkWT(); }
      if (d.webdriverGetterSpoofed) hit(4, 512, "WEBDRIVER_GETTER_SPOOFED");
      try {
        const nPT2 = (mNP && mNP !== _oP) ? mNP : _P(_Nav), nPD = nPT2 ? _gopd(nPT2, "platform") : null, nUD = nPT2 ? _gopd(nPT2, "userAgent") : null;
        if (nPT2 && (_gopd(_nv, "platform") || _gopd(_nv, "userAgent") || _gopd(_nv, "permissions") || !nPD || !_isF(nPD.get) || !nUD || !_isF(nUD.get))) mkT();
        for (const [gn, cap] of [["HTMLCanvasElement", _HCE], ["CanvasRenderingContext2D", _C2], ["WebGLRenderingContext", _W1], ["WebGL2RenderingContext", _W2], ["AudioBuffer", _ABf], ["BaseAudioContext", _BAC], ["HTMLElement", _He]]) {
          const live = _gC(gn); if ((fW?.[gn] && (!cap || live !== cap)) || (cap && live !== cap)) mkT();
        }
        let cTDU = _P(_HCE)?.toDataURL || null, cGID = _c2?.getImageData || null;
        if (!cTDU && _dc && _isF(_dc.createElement)) { const cP = _gP(_dc.createElement("canvas")); if (cP && cP !== _oP && _isF(cP.toDataURL)) { mkT(); cTDU = cP.toDataURL; } }
        const cfF = _oc(null), cfN = _oc(null), cfG = _oc(null); let cfL = 0;
        const aC = (fn, nm, g = false) => { cfF[cfL] = fn; cfN[cfL] = nm; cfG[cfL] = _B(g); cfL++; };
        const aF = (mF, fF, nm, g = false) => { if (_isF(fF) && !_isF(mF)) { mkT(); return; } if (_isF(mF)) aC(mF, nm, g); };
        const cP = (cap, lo, fc, m) => { const ff = wP2(fc)?.[m]; aF(cap, ff, m); aF(lo?.[m], ff, m); };
        for (const [f, n, g] of [[_fTS, "toString"], [_rE, "exec"], [_rxP.exec, "exec"], [_rxP.test, "test"], [_Ob.defineProperty, "defineProperty"], [_Ob.getOwnPropertyDescriptor, "getOwnPropertyDescriptor"], [_Sy?.for || null, "for"], [nPD?.get, "platform", 1], [nUD?.get, "userAgent", 1]]) aC(f, n, g);
        if (_fP.toString === _fTS || !zTSP(_fP.toString)) aC(_fP.toString, "toString");
        aF(cTDU, wP2("HTMLCanvasElement")?.toDataURL, "toDataURL");
        cP(_cGC, _P(_HCE), "HTMLCanvasElement", "getContext");
        aF(cGID, wP2("CanvasRenderingContext2D")?.getImageData, "getImageData");
        aF(_cGI, wP2("CanvasRenderingContext2D")?.getImageData, "getImageData");
        cP(_cFR, _c2, "CanvasRenderingContext2D", "fillRect");
        cP(_wPM, _wPr, "Worker", "postMessage"); cP(_wTm, _wPr, "Worker", "terminate");
        cP(_aCD, _P(_ABf), "AudioBuffer", "getChannelData");
        for (const [cap, m] of [[_oCB, "createBuffer"], [_oBS, "createBufferSource"]]) { const ff = wP2("OfflineAudioContext")?.[m] || wP2("BaseAudioContext")?.[m]; aF(cap, ff, m); aF(_oA?.[m] || _bP?.[m], ff, m); }
        aF(_nv.permissions?.query, wP2("Permissions")?.query || fW?.navigator?.permissions?.query, "query");
        for (const [cap, m] of [[_g1P, "getParameter"], [_g1R, "readPixels"], [_g1E, "getExtension"], [_g1S, "getSupportedExtensions"]]) cP(cap, _g1, "WebGLRenderingContext", m);
        for (const [cap, m] of [[_g2P, "getParameter"], [_gl2ReadPixels, "readPixels"], [_g2E, "getExtension"], [_gl2GetSuppExts, "getSupportedExtensions"]]) cP(cap, _g2, "WebGL2RenderingContext", m);
        aF(_qb?.getBoundingClientRect, wP2("Element")?.getBoundingClientRect, "getBoundingClientRect");
        const fOW = _gp(wP2("HTMLElement"), "offsetWidth"), lOW = _gp(_P(_He), "offsetWidth");
        aF(_oWG, fOW, "offsetWidth", true); aF(lOW, fOW, "offsetWidth", true);
        if (_isF(fW?.matchMedia)) { aF(_wMM, fW.matchMedia, "matchMedia"); aF(_wn.matchMedia, fW.matchMedia, "matchMedia"); }
        const fMQM = _gp(wP2("MediaQueryList"), "matches");
        if (_isF(fMQM)) { aF(_mqlM, fMQM, "matches", true); aF(_gp(_P(_gC("MediaQueryList")), "matches"), fMQM, "matches", true); }
        const fCENS = wP2("Document")?.createElementNS;
        if (_isF(fCENS)) { aF(_dCENS, fCENS, "createElementNS"); aF(_qh?.createElementNS, fCENS, "createElementNS"); }
        const fGTL = wP2("SVGGeometryElement")?.getTotalLength || wP2("SVGPathElement")?.getTotalLength;
        if (_isF(fGTL)) aF(_svgGTL, fGTL, "getTotalLength");
        const _cN = (o, fo, ns) => { if (!o || !fo) return; for (let j = 0; j < ns.length; j++) { const n = ns[j], f = o[n], ff = fo[n]; if (_isF(ff)) { if (("prototype" in ff) || !_iN(ff, n, fTS, fE, _ra) || !_isF(f) || ("prototype" in f)) { mkT(); break; } aC(f, n); } } };
        if (_P(_gC("SubtleCrypto"))) {
          _cN(SubtleCrypto.prototype, wP2("SubtleCrypto"), "decrypt,encrypt,wrapKey,unwrapKey,generateKey,exportKey,importKey,deriveBits,deriveKey,verify,sign,digest".split(","));
          const sb = _G.crypto?.subtle;
          if (sb && wP2("SubtleCrypto") && (_gP(sb) !== SubtleCrypto.prototype || _ra(_hO, sb, ["decrypt"]) || _ra(_hO, sb, ["importKey"]) || _ra(_hO, sb, ["deriveKey"]))) mkT();
        }
        for (const [o, fo, ns] of [[_P(_gC("Response")), wP2("Response"), ["arrayBuffer", "text", "json", "blob", "clone"]], [_P(_gC("TextDecoder")), wP2("TextDecoder"), ["decode"]], [_G.JSON, fW?.JSON, ["parse", "stringify"]], [_URL, fW?.URL, ["createObjectURL", "revokeObjectURL"]], [_P(_gC("DOMParser")), wP2("DOMParser"), ["parseFromString"]], [_G.WebAssembly, fW?.WebAssembly, ["instantiate", "instantiateStreaming", "compile"]]]) _cN(o, fo, ns);
        for (let i = 0; i < cfL && !d.nativeFunctionTampered; i++) {
          const fn = cfF[i], en = cfN[i], re = cfG[i] ? _q2 : _NATIVE_FN_RE;
          if (!_isF(fn)) continue;
          try { const s1 = _ra(_fTS, fn, []), s2 = _ra(fTS, fn, []), m1 = _ra(fE, re, [s1]), m2 = _ra(fE, re, [s2]); if (m1 === null || m2 === null || m1[1] !== en || m2[1] !== en || s1 !== s2) { mkT(); break; } } catch { mkT(); break; }
        }
      } catch { mkT(); }
      if (d.nativeFunctionTampered) hit(4, 1024, "NATIVE_FUNCTION_TAMPERED");
    } catch { mkT(); hit(4, 1024, "NATIVE_FUNCTION_TAMPERED"); }
    finally { if (fRlm?.cleanup) fRlm.cleanup(); fRlm = null; }

    const _ua = _nv.userAgent || "", _uW = /Windows NT/i.test(_ua), _uM = /Macintosh/i.test(_ua), _uA = /Android/i.test(_ua), _uI = /iPhone|iPad|iPod/i.test(_ua), _uX = /Linux/i.test(_ua) && !_uA, _uSm = /iPhone/i.test(_ua) || (_uA && /Mobile/i.test(_ua)), _mt = _nv.maxTouchPoints || 0;
    const isSaf = (/safari/i.test(_ua) && !/chrome|android/i.test(_ua)) || (/AppleWebKit\\//i.test(_ua) && (_uI || (_uM && _mt > 1)) && !/Chrome|Android/i.test(_ua));
    const root = _dc.documentElement || _dc.body;
    const audP = (() => {
      try {
        if (!_Oa || !_sTo) return null;
        const ac = new _Oa(1, 512, 44100), buf = _oCB ? _ra(_oCB, ac, [1, 512, 44100]) : ac.createBuffer(1, 512, 44100), src = _oBS ? _ra(_oBS, ac, []) : ac.createBufferSource();
        src.buffer = buf; src.connect(ac.destination); src.start(0);
        return withTimeout(_oSR ? _ra(_oSR, ac, []) : ac.startRendering(), isSaf && ac.state === "suspended" ? 60 : 300, null);
      } catch { return null; }
    })();
    const permP = (() => { try { if (_G.Notification && _nv.permissions?.query && _sTo) return withTimeout(_nv.permissions.query({ name: "notifications" }), 900, null); } catch {} return null; })();
    const bM = /(?:Chrome|Chromium)\\/(\\d+)/i.exec(_ua), cIos = _uI || /CriOS|FxiOS|EdgiOS|OPiOS/i.test(_ua), cBlk = _B(bM && Number(bM[1]) >= 90 && !cIos);
    try {
      const cGk = /Firefox\\//i.test(_ua) && !/Seamonkey|FxiOS/i.test(_ua), cDS = /Safari\\//i.test(_ua) && !/Chrome|Chromium|CriOS|FxiOS|Edg|OPR|Android|HeadlessChrome|Firefox/i.test(_ua), hUD = _B(_fUD), hDm = _B(_hRC || _dCENS || _isF(_dc.createElementNS)), _fSE = _sEn(_fES), iV8 = hDm && _fEL === 33 && _fSE === 1, iNV = hDm && _fEL > 0 && (_fEL !== 33 || _fSE === 0);
      let sB = false;
      if ((_dCENS || _isF(_dc.createElementNS)) && (cBlk || cDS || cIos || _SPE)) {
        try {
          const pe = _dCENS ? _ra(_dCENS, _dc, ["http://www.w3.org/2000/svg", "path"]) : _dc.createElementNS("http://www.w3.org/2000/svg", "path");
          const gtl = pe && _isF(pe.getTotalLength) ? (_svgGTL || pe.getTotalLength) : null;
          if (!pe || !gtl) { if (cBlk || cDS || cIos) sB = true; }
          else { if (_eSA) _ra(_eSA, pe, ["d", "M 0 0 C 40 30 120 50 200 60"]); else pe.setAttribute("d", "M 0 0 C 40 30 120 50 200 60"); const sl = Number(_ra(gtl, pe, [])); if (!_nIF(sl) || sl < 207 || sl > 215) sB = true; }
        } catch { if (cBlk || cDS || cIos) sB = true; }
      }
      if ((cGk && (_hBC || hUD || (!_hGC && iV8))) || ((cIos || cDS) && (_hBC || _hGC || _hMI || _hOC || hUD || iV8)) || (cBlk && (_hGC || _hMI || _hOC || iNV || (_hRC && !_hBC && !hUD))) || sB) { d.engineIdentityContradiction = true; hit(4, 65536, "ENGINE_IDENTITY_CONTRADICTION"); }
    } catch {}
    const sc0 = _G.screen;
    try {
      if (_fUD) {
        let uL = _B(_fUD.mm); const br = _fUD.b, uM2 = bM ? Number(bM[1]) : 0;
        for (let i = 0; i < br.length && !uL; i++) {
          const bn = br[i].b, bv = br[i].v;
          if (/HeadlessChrome|Playwright|Puppeteer|PhantomJS|Lightpanda/i.test(bn) || (uM2 >= 115 && bn === " Not A;Brand" && bv === "99")) { uL = true; break; }
          if (uM2 >= 70 && (bn === "Chromium" || bn === "Google Chrome")) { const bm = Number(bv); if (_nIF(bm) && bm >= 70 && _mA(uM2 - bm) >= 2) { uL = true; break; } }
        }
        const pL = _lo(_tr(_St(_fUD.p || ""))), pW = _sw(rPl, "Win"), pL2 = _sw(rPl, "Linux"), pM = rPl === "MacIntel";
        if (!uL && pL && ((pL === "linux" && (_uW || _uM || _uI || _uA || pW || pM)) || (pL === "windows" && (_uX || _uM || _uA || _uI || pL2 || pM)) || (pL === "macos" && (_uW || _uX || _uA || pW || pL2)) || (pL === "android" && (_uW || _uM || _uI || pW || pM)) || (pL === "ios" && (_uW || _uX || _uA || pW || pL2)))) uL = true;
        const sMb = (_uI && /iPhone/i.test(_ua)) || (_uSm && !/;\\s*wv\\b/i.test(_ua) && (!sc0 || (sc0.width > 0 && sc0.width < 550)));
        if (!uL && ((_fUD.m === false && sMb) || (_fUD.m === true && (_uW || _uM) && !(_uI || /Mobile/i.test(_ua))))) uL = true;
        if (uL) { d.uaDataLie = true; hit(4, 131072, "UA_DATA_LIE"); }
      }
    } catch {}
    try {
      let mL = false;
      if (_wMM || _isF(_wn.matchMedia)) {
        const vS = _wn.visualViewport && _isN(_wn.visualViewport.scale) ? _wn.visualViewport.scale : 1, iw = _wn.innerWidth, dpr = _wn.devicePixelRatio || 1;
        if (!_uI && !_uA && _mt <= 1 && !(root && _isN(root.scrollWidth) && root.scrollWidth > iw + 4) && _isN(iw) && iw >= 100 && _mA(vS - 1) < 1e-2 && (_mmFn("(min-width:" + (_mC(iw) + 8) + "px)") || _mmFn("(max-width:" + _mMx(0, _mF(iw) - 8) + "px)"))) mL = true;
        if (!mL && dpr > 0 && _nIF(dpr) && _mmFn("(min-resolution:0.1dppx)") && (_mmFn("(min-resolution:" + (dpr + 0.35).toFixed(2) + "dppx)") || (dpr > 0.5 && _mmFn("(max-resolution:" + _mMx(0.1, dpr - 0.35).toFixed(2) + "dppx)")))) mL = true;
        if (!mL && !iGk && _uSm && (!sc0 || (sc0.width < 1200 && sc0.height < 1200)) && _mt === 0 && _mmFn("(pointer:fine)") && _mmFn("(hover:hover)") && !_mmFn("(any-pointer:coarse)")) mL = true;
      }
      if (mL) { d.mediaGeometryContradiction = true; hit(2, 262144, "MEDIA_GEOMETRY_CONTRADICTION"); }
    } catch {}
    const _tzO = (() => { try { return _gTO ? _ra(_gTO, new _Date(), []) : new _Date().getTimezoneOffset(); } catch { return NaN; } })(), _v15 = _tzO === 0, mTz = _mTz0 || _rTz();
    const cNt = () => !d.webdriver && !d.freshIframeWebdriver && !d.automationGlobalArtifact && (!antiCdp || !d.runtimeInjectionLeak) && !d.engineIdentityContradiction && !d.uaDataLie && !d.webdriverGetterSpoofed && !d.nativeFunctionTampered && cPo();
    const isCGF = () => iGk && cNt() && (!d.cdpRuntimeEnable || allowDevTools);
    try {
      const dSl = () => {
        const c = _cEl("canvas"); c.width = c.height = 32;
        const ctx = _cGC ? _ra(_cGC, c, ["2d"]) : c.getContext("2d"); if (!ctx) return null;
        if ((_c2 && _gP(ctx) !== _c2) || _ra(_hO, ctx, ["getImageData"]) || _ra(_hO, ctx, ["fillRect"])) mkT();
        ctx.fillStyle = "#808080";
        if (_cFR) _ra(_cFR, ctx, [0, 0, 32, 32]); else ctx.fillRect(0, 0, 32, 32);
        return (_cGI ? _ra(_cGI, ctx, [0, 0, 32, 32]) : ctx.getImageData(0, 0, 32, 32))?.data || null;
      };
      const d1 = dSl(), d2 = dSl();
      if (d1 && d2) {
        const uq = _oc(null); let uC = 0, df = 0;
        for (let i = 0; i < d1.length; i += 4) { const rgb = (d1[i] << 16) | (d1[i + 1] << 8) | d1[i + 2]; if (!uq[rgb]) { uq[rgb] = 1; uC++; } if (d1[i] !== d2[i] || d1[i + 1] !== d2[i + 1] || d1[i + 2] !== d2[i + 2]) df++; }
        d.canvas2dUniqueColors = uC; d.canvas2dRepeatDiff = df;
      }
    } catch {}
    let gl = null, glE = null, _glVnd = "", _glMT = 0;
    try {
      const c = _cEl("canvas"); c.width = c.height = 32;
      const gl2 = _cGC ? _ra(_cGC, c, ["webgl2", { powerPreference: "default" }]) : c.getContext("webgl2", { powerPreference: "default" });
      gl = gl2 || (_cGC ? _ra(_cGC, c, ["webgl", { powerPreference: "default" }]) : c.getContext("webgl", { powerPreference: "default" }));
      if (gl) {
        const eGP = gl2 ? _g2 : _g1;
        if ((eGP && _gP(gl) !== eGP) || _ra(_hO, gl, ["readPixels"]) || _ra(_hO, gl, ["getParameter"]) || _ra(_hO, gl, ["getExtension"]) || _ra(_hO, gl, ["getSupportedExtensions"])) mkT();
        const glR = gl2 ? _gl2ReadPixels : _g1R, glP = gl2 ? _g2P : _g1P, glS = gl2 ? _gl2GetSuppExts : _g1S; glE = gl2 ? _g2E : _g1E;
        gl.disable(gl.DITHER); const e128 = 128 / 255; gl.clearColor(e128, e128, e128, 1); gl.clear(gl.COLOR_BUFFER_BIT);
        const px = new _U8(4096);
        if (glR) _ra(glR, gl, [0, 0, 32, 32, gl.RGBA, gl.UNSIGNED_BYTE, px]); else gl.readPixels(0, 0, 32, 32, gl.RGBA, gl.UNSIGNED_BYTE, px);
        const uq = _oc(null); let uC = 0;
        for (let i = 0; i < px.length; i += 4) { const rgb = (px[i] << 16) | (px[i + 1] << 8) | px[i + 2]; if (!uq[rgb]) { uq[rgb] = 1; uC++; } }
        d.webglClearUniqueColors = uC;
        const dbg = glE ? _ra(glE, gl, ["WEBGL_debug_renderer_info"]) : gl.getExtension("WEBGL_debug_renderer_info");
        const gp = (p) => (glP ? _ra(glP, gl, [p]) : gl.getParameter(p));
        const rnd = dbg ? _St(gp(dbg.UNMASKED_RENDERER_WEBGL) || "") : ""; _glVnd = dbg ? _St(gp(dbg.UNMASKED_VENDOR_WEBGL) || "") : ""; d.webglRenderer = rnd;
        const ex = (glS ? _ra(glS, gl, []) : gl.getSupportedExtensions()) || [];
        let hKhr = false; for (let i = 0; i < ex.length; i++) if (ex[i] === "KHR_parallel_shader_compile") { hKhr = true; break; }
        const mT = Number(gp(gl.MAX_TEXTURE_SIZE) || 0); _glMT = mT;
        const pl = d.platform, cW = _sw(pl, "Win") || _uW, cL = _sw(pl, "Linux") && !_uA, cM = (pl === "MacIntel" || _uM) && _mt <= 1;
        if ((/NVIDIA|GeForce|RTX|GTX|Radeon|Direct3D11|D3D11/i.test(rnd) && ex.length > 0 && ex.length <= (gl2 ? 12 : 19)) || (/GTX\\s*(6|7|9)\\d{2}/i.test(rnd) && mT >= 32768) || (!iGk && /(Direct3D11|D3D11)/i.test(rnd) && /(NVIDIA|RTX)/i.test(rnd) && !hKhr && ex.length < 30) || (cW && _reApG.test(rnd)) || ((cL || cM) && _reD3D.test(rnd))) { d.webglHardwareLie = true; hit(2, 32, "WEBGL_HARDWARE_COHERENCE_LIE"); }
      }
    } catch {}
    finally { if (gl) try { (glE ? _ra(glE, gl, ["WEBGL_lose_context"]) : gl.getExtension("WEBGL_lose_context"))?.loseContext(); } catch {} }
    try {
      const dm = _nv.deviceMemory, hc = _nv.hardwareConcurrency, rnd = d.webglRenderer;
      let hL = (_isN(dm) && (!_nIF(dm) || (dm !== 0.25 && dm !== 0.5 && dm !== 1 && dm !== 2 && dm !== 4 && dm !== 8 && dm !== 16 && dm !== 32 && dm !== 64))) || (_isN(hc) && (!_nII(hc) || hc < 1 || hc > 1024));
      if (!hL && mTz && /^(?:utc|etc\\/utc|etc\\/gmt|gmt)$/i.test(mTz) && _nIF(_tzO) && _tzO !== 0) hL = true;
      if (!hL && rnd) {
        const gS = /SwiftShader|llvmpipe/i;
        if (((_uI || _uA) && /NVIDIA\\s+(?:GeForce|RTX|GTX|Quadro|Tesla|TITAN)|Direct3D|D3D11|RTX\\s*\\d|GTX\\s*\\d|Radeon\\s+RX/i.test(rnd)) || (_uI && /Adreno|Mali-|Intel\\(R\\)|Mesa|llvmpipe|SwiftShader/i.test(rnd)) || (_uA && /Apple GPU|Apple M\\d/i.test(rnd)) || (/Apple/i.test(_glVnd) && (_reD3D.test(rnd) || gS.test(rnd) || /Adreno|Mali-/i.test(rnd))) || (/NVIDIA/i.test(_glVnd) && (gS.test(rnd) || /Apple GPU|Apple M\\d|Intel\\(R\\)|Mali-|Adreno/i.test(rnd))) || (/Qualcomm/i.test(_glVnd) && (/NVIDIA|GeForce|Apple M\\d/i.test(rnd) || gS.test(rnd))) || (/(?:RTX\\s*\\d{4}|Radeon\\s+RX\\s*[6789]\\d{3}|Apple\\s+M[1-9])/i.test(rnd) && _glMT > 0 && _glMT < 4096)) hL = true;
      }
      if (hL) { d.hardwareSpecLie = true; hit(2, 1048576, "HARDWARE_SPEC_LIE"); }
    } catch {}
    let _rawAudBytes = null;
    try {
      const rnd = (audP ? await audP : null)?.v;
      if (rnd) {
        if ((_P(_ABf) && _gP(rnd) !== _P(_ABf)) || _ra(_hO, rnd, ["getChannelData"])) mkT();
        const ch = _aCD ? _ra(_aCD, rnd, [0]) : rnd.getChannelData(0);
        let nz = 0; const ab = new _U8(ch.length * 4), dv = new _DV(ab.buffer);
        for (let i = 0; i < ch.length; i++) { const v = ch[i]; if (_mA(v) > 1e-12) nz++; dv.setFloat32(i * 4, v === 0 ? 0 : v, true); }
        _rawAudBytes = ab; d.silentAudioNonZeroSamples = nz;
        if (nz > 0) hit(2, 4, "SILENT_AUDIO_SYNTHETIC_NOISE");
      }
    } catch {}
    try {
      if (!_isZm(root)) {
        const mkB = (tp) => { const el = _cEl("div"), s = el.style; s.all = "initial"; s.position = "fixed"; s.left = "10px"; s.top = tp + "px"; s.width = "100px"; s.height = "50px"; s.margin = s.padding = s.border = "0"; s.visibility = "hidden"; return el; };
        const dv = mkB(20), uSD = isSaf || iGk, dv2 = uSD ? mkB(80) : null;
        try {
          root.appendChild(dv); if (dv2) root.appendChild(dv2);
          const r = dv.getBoundingClientRect();
          if (uSD && dv2) { const r2 = dv2.getBoundingClientRect(), sd = _mMx(_mA(r.width - r2.width), _mA(r.left - r2.left)); d.domRectDelta = Number(sd.toFixed(6)); if (sd > 1e-3 && sd < 1.5) { d.domRectSubpixelDrift = true; hit(2, 8, "DOMRECT_SUBPIXEL_POISONING"); } }
          else if (_mA(r.width - 100) < 2 && _mA(r.height - 50) < 2 && _mA(r.left - 10) < 2 && _mA(r.top - 20) < 2) { const dl = _mMx(_mA(r.left - 10), _mA(r.top - 20), _mA(r.width - 100), _mA(r.height - 50)); d.domRectDelta = Number(dl.toFixed(6)); if (dl > 1e-3 && dl < 1.5) { d.domRectSubpixelDrift = true; hit(2, 8, "DOMRECT_SUBPIXEL_POISONING"); } }
        } finally { try { dv.remove(); } catch {} if (dv2) try { dv2.remove(); } catch {} }
      }
    } catch {}
    const cNAP = cNt(), cGFAP = isCGF();
    const likelyFirefoxRfp = _B(iGk && cNAP && (screen.width === _wn.innerWidth || _nv.hardwareConcurrency === 2 || (_v15 && (_nv.hardwareConcurrency === 4 || !d.webglRenderer))));
    try {
      const up = _St(_fUD?.p || ""), cW = _sw(rPl, "Win") || up === "Windows", cM = (rPl === "MacIntel" || up === "macOS") && _mt <= 1;
      if (root && (cW || cM) && !(likelyFirefoxRfp || (cGFAP && d.canvas2dRepeatDiff > 0))) {
        const sp = _cEl("span"), s = sp.style;
        sp.textContent = "mmmmmmmmmmlliWWWW1234567890"; s.all = "initial"; s.position = "fixed"; s.left = "-9999px"; s.top = "0"; s.fontSize = "72px"; s.whiteSpace = "nowrap"; s.visibility = "hidden";
        try {
          root.appendChild(sp);
          const mw = (f) => { s.fontFamily = f; return _oWG ? _ra(_oWG, sp, []) : sp.offsetWidth; }, base = mw("monospace"), sw = mw("sans-serif");
          if (base > 0 && sw > 0 && sw !== base && !(mw('"Arial",monospace') === base && mw('"Times New Roman",monospace') === base)) {
            const cs = cW ? ['"Segoe UI",monospace', '"Tahoma",monospace', '"Consolas",monospace', '"Calibri",monospace'] : ['"Helvetica Neue",monospace', '"Geneva",monospace', '"Menlo",monospace'];
            let mt2 = 0; for (const f of cs) if (mw(f) !== base) { mt2 = 1; break; }
            if (mt2 === 0) { d.osFontLie = true; hit(2, 16, "OS_CORE_FONT_LIE"); }
          }
        } finally { try { sp.remove(); } catch {} }
      }
    } catch {}
    try {
      const st = permP ? (await permP)?.v : null;
      if (st && st.state === "granted" && (Notification.permission === "default" || Notification.permission === "denied")) { d.engineCoherenceLie = true; hit(2, 8192, "ENGINE_COHERENCE_LIE"); }
    } catch {}
    let wWr = "";
    try {
      const w = (cPo() ? await wP : null)?.v;
      if (w) {
        d.workerOk = true; wWr = _isS(w.wr) ? w.wr : ""; d.offscreenCanvasUniqueColors = w.oc || 1;
        const nB = !(isBrave && cNt());
        const _uO = (s) => /iPhone|iPad|iPod/i.test(s) ? 1 : /Android/i.test(s) ? 2 : /Windows NT/i.test(s) ? 3 : /Mac/i.test(s) ? 4 : /Linux/i.test(s) ? 5 : /CrOS/i.test(s) ? 6 : 0;
        const _uK = (h, u) => {
          if (h === u) return 1;
          if (/HeadlessChrome|Playwright|Puppeteer|Electron\\/|Lightpanda|PhantomJS/i.test(u)) return 0;
          const a = _uO(h), b = _uO(u), t = navigator.maxTouchPoints || 0;
          if (t > 0 && a === 5 && b === 2 && !/Firefox\\//.test(h) && !/Firefox\\//.test(u)) return 1;
          if (t > 0 && a === 4 && b === 1 && /WebKit\\//.test(h) && /WebKit\\//.test(u)) return 1;
          if (!a || a !== b || /Firefox\\//.test(h) !== /Firefox\\//.test(u) || /WebKit\\//.test(h) !== /WebKit\\//.test(u)) return 0;
          const x = /\\bChrome\\/(\\d+)/.exec(h), y = /\\bChrome\\/(\\d+)/.exec(u);
          if (Boolean(x) !== Boolean(y)) return 0;
          if (x) return x[1] === y[1];
          return a === 1 || a === 2 || (a === 4 && t > 1);
        };
        const mUp = _St(_fUD?.p || ""), wUpL = _lo(_St(w.up || "")), mUpL = _lo(mUp), mLg = _St(_nv.language || ""), mTz1 = _rTz(), mEs = _sEn(_fES);
        const lgSt = !_mLg0 || mLg === _mLg0, tzSt = !_mTz0 || !mTz1 || mTz1 === _mTz0;
        const plOk = !w.pl || !rPl || w.pl === rPl || (_mt > 0 && ((_sw(rPl, "Linux") && _sw(w.pl, "Linux")) || (rPl === "MacIntel" && (w.pl === "iPad" || w.pl === "iPhone"))));
        const upOk = !wUpL || !mUpL || wUpL === mUpL || (_mt > 0 && mUpL === "linux" && wUpL === "android");
        if (!plOk || (nB && w.hw && _nv.hardwareConcurrency && w.hw !== _nv.hardwareConcurrency) || (w.ua && _ua && !_uK(_ua, w.ua)) || (nB && wWr && d.webglRenderer && ((_reD3D.test(d.webglRenderer) !== _reD3D.test(wWr)) || (_reApG.test(d.webglRenderer) !== _reApG.test(wWr)))) || (antiCdp && w.wd && !d.webdriver) || (w.sd === 0) || (nB && lgSt && w.lg && mLg && _pLg(w.lg) !== _pLg(mLg)) || (nB && w.dm > 0 && _isN(_nv.deviceMemory) && _nv.deviceMemory > 0 && w.dm !== _nv.deviceMemory) || (tzSt && w.tz && mTz && w.tz !== mTz) || !upOk || (w.es >= 0 && mEs >= 0 && w.es !== mEs)) { d.workerRealmContradiction = true; hit(4, 2048, "WORKER_REALM_CONTRADICTION"); }
        if (antiCdp && w.cdp === 1 && !d.cdpRuntimeEnable && cdpW > 0) { d.cdpRuntimeEnable = wCdp = true; hit(cdpW, 128, "CDP_RUNTIME_ENABLE"); }
      }
    } catch {}
    let swGl = false;
    try { swGl = _reSwG.test(d.webglRenderer || wWr); if (antiCdp && swGl && (_BSW || mode === "paranoid" || d.webdriver || d.automationGlobalArtifact || d.runtimeInjectionLeak || (/Chrome\\//.test(_ua) && typeof _wn.chrome === "undefined"))) { d.softwareWebglHeadless = true; hit(3, 32768, "HEADLESS_SOFTWARE_WEBGL"); } } catch {}
    const cNB = cNt(), cleanGeckoFpp = iGk && cNB, _insChr = _G.isSecureContext === false && cBlk && !iGk && !isSaf && !d.workerRealmContradiction;
    const _gPb = (isBrave && cNB) || cleanGeckoFpp || (isSaf && cNB) || (_insChr && cNB && d.canvas2dRepeatDiff === 0);
    const _v9 = cNB && d.canvas2dRepeatDiff === 0 && (isBrave || ((iGk || isSaf) && !d.workerRealmContradiction) || _insChr);
    const _rF = iGk && cNB && !d.workerRealmContradiction && !d.webglHardwareLie && !d.domRectSubpixelDrift && !d.engineCoherenceLie && !d.hardwareSpecLie && d.silentAudioNonZeroSamples === 0;
    d.cdpRuntimeEnable = false; d.probeMs = _mMx(0, _mMn(60_000, _mR(_pN() - t0)));
    if ((!cPo() || d.nativeFunctionTampered) && (fl & 1024) === 0) { mkT(); hit(4, 1024, "NATIVE_FUNCTION_TAMPERED"); }
    const out = _oc(null);
    out.score = sc; out.flags = fl; out.platform = d.platform; out.reasons = rs; out.details = d; out.swGl = swGl; out._gPb = _gPb; out.detPrivFarb = _v9; out._rF = _rF; out._aud = _rawAudBytes; out._isSaf = isSaf; out._iGk = iGk; out._wCdp = wCdp;
    return out;
  }

  const probeCache = _oc(null);
  function getProbePromise(antiCdp, mode = DM, allowDevTools = D_D) {
    const key = normM(mode, DM) + ":" + (antiCdp ? "1" : "0") + ":" + (allowDevTools ? "1" : "0");
    if (!_ra(_hO, probeCache, [key])) {
      probeCache[key] = (async () => { try { return await runHardwareProbes({ antiCdp, mode, allowDevTools }); } catch (err) { delete probeCache[key]; throw err; } })();
    }
    return probeCache[key];
  }

  function vpGeomState() {
    try {
      const sr = screen, iw = _wn.innerWidth, ih = _wn.innerHeight, ow = _wn.outerWidth, oh = _wn.outerHeight, dpr = _wn.devicePixelRatio || 1;
      const isDS = _B(_dc.fullscreenElement || _dc.webkitFullscreenElement || ((_wMM || _isF(_wn.matchMedia)) && (_mmFn("(display-mode: fullscreen)") || _mmFn("(display-mode: standalone)") || _mmFn("(display-mode: minimal-ui)"))));
      const _vk = !/Android|iPhone|iPad|iPod|Mobile/i.test(_nv.userAgent) && (_nv.maxTouchPoints || 0) <= 1 && sr.width >= 600 && sr.height >= 400;
      if (_vk && !isDS && _mA(dpr - _mR(dpr)) < 1e-6) {
        if (!/Firefox\\//.test(_nv.userAgent) && (ow > sr.width + 16 || oh > sr.height + 16 || (sr.width === iw && sr.height === ih && oh > ih))) return 2;
        const _vf = sr.availWidth && ow >= sr.availWidth - 4 && sr.availHeight && oh >= sr.availHeight - 4;
        const _vl = _wn.screenX === 0 && _wn.screenY === 0 && ((iw === 1280 && ih === 720) || (iw === 800 && ih === 600));
        if (_BSW && ow > 0 && ow === iw && oh === ih && sr.availWidth === sr.width && sr.availHeight === sr.height) return 2;
        if (!_vf && ow > 0 && ow === iw && oh === ih && (ow < sr.width - 80 || oh < sr.height - 120)) return _vl ? 2 : 1;
      }
    } catch {}
    return 0;
  }

  function mergeLiveDynamicSignals(pr, { antiCdp = _DC, mode = DM, allowDevTools = D_D, forceCdp = false } = {}) {
    if (normM(mode, DM) === "off") return pr;
    const oP = !cPo(), vS = vpGeomState(), rs = [...pr.reasons], details = { ...pr.details };
    let sc = pr.score, fl = pr.flags;
    if (antiCdp && pr._wCdp) details.cdpRuntimeEnable = true;
    const add = (pts, bit, r) => { sc += pts; fl |= bit; rs.push(r); };
    if (!antiCdp) {
      if ((_bridgeTampered || oP) && (fl & 1024) === 0) { details.nativeFunctionTampered = true; add(4, 1024, "NATIVE_FUNCTION_TAMPERED"); }
      if ((fl & 4096) === 0 && (vS === 2 || (vS === 1 && (details.webdriver || details.automationGlobalArtifact)))) { details.viewportGeometryImpossibility = true; add(2, 4096, "VIEWPORT_GEOMETRY_IMPOSSIBILITY"); }
    } else {
      const lv = detectCdpActive(forceCdp), cW = cWF(mode, antiCdp, allowDevTools);
      if ((_bridgeTampered || oP || lv.consoleTampered) && (fl & 1024) === 0) { details.nativeFunctionTampered = true; add(4, 1024, "NATIVE_FUNCTION_TAMPERED"); }
      if (lv.webdriver && (fl & 64) === 0) { details.webdriver = true; add(4, 64, "WEBDRIVER_FLAG"); }
      if (lv.automationGlobals && (fl & 256) === 0) { details.automationGlobalArtifact = true; add(4, 256, "AUTOMATION_GLOBAL_ARTIFACT"); }
      if (lv.runtimeInjection && (fl & 524288) === 0) { details.runtimeInjectionLeak = true; add(4, 524288, "RUNTIME_INJECTION_LEAK"); }
      if (lv.runtimeEnable && (fl & 128) === 0 && cW > 0) { details.cdpRuntimeEnable = true; add(cW, 128, "CDP_RUNTIME_ENABLE"); }
      if ((fl & 4096) === 0 && (vS === 2 || (vS === 1 && ((!allowDevTools && lv.runtimeEnable) || details.webdriver || details.automationGlobalArtifact || details.runtimeInjectionLeak)))) { details.viewportGeometryImpossibility = true; add(2, 4096, "VIEWPORT_GEOMETRY_IMPOSSIBILITY"); }
      if (pr.swGl && (fl & 32768) === 0 && ((!allowDevTools && lv.runtimeEnable) || details.webdriver || details.automationGlobalArtifact || details.runtimeInjectionLeak || details.viewportGeometryImpossibility)) { details.softwareWebglHeadless = true; add(3, 32768, "HEADLESS_SOFTWARE_WEBGL"); }
    }
    const lC = !details.webdriver && !details.freshIframeWebdriver && !details.automationGlobalArtifact && (!antiCdp || !details.runtimeInjectionLeak) && !details.engineIdentityContradiction && !details.uaDataLie && !details.webdriverGetterSpoofed && !details.nativeFunctionTampered && !oP && !_bridgeTampered && (!details.cdpRuntimeEnable || allowDevTools);
    if (details.webglClearUniqueColors > 1 && !(_B(pr._gPb) && lC) && (fl & 2) === 0) add(2, 2, "WEBGL_CLEAR_SYNTHETIC_NOISE");
    const cleanRfpPlaceholder = _B(pr._rF) && lC && vS === 0 && !details.softwareWebglHeadless, deterministicPrivacyFarble = _B(pr.detPrivFarb) && lC;
    if (!deterministicPrivacyFarble && !cleanRfpPlaceholder && (details.canvas2dUniqueColors > 1 || details.offscreenCanvasUniqueColors > 1 || details.canvas2dRepeatDiff > 0) && (fl & 1) === 0) {
      const nd = details.canvas2dRepeatDiff > 0; add(nd ? 4 : 2, 1, nd ? "CANVAS2D_NON_DETERMINISTIC" : "CANVAS2D_SYNTHETIC_NOISE");
    }
    const out = _oc(null); out.score = sc; out.flags = fl; out.platform = pr.platform; out.reasons = rs; out.details = details;
    return out;
  }

  async function verify({ mode = DM, ticket = "", nonce = "", challenge = "", difficulty = 0, method = "", path = "", antiCdp = _DC, allowDevTools = _U, includeInteraction = false, interactionSnap = _U, callTs = null } = {}) {
    const _vm = normM(mode, DM), _eM = POLICY_LOCKED && MODE_RANK[_vm] < MODE_RANK[DM] ? DM : _vm, eAc = POLICY_LOCKED && _DC ? true : _B(antiCdp);
    const _dA = _eM === DM ? D_D : (_eM === "balanced" || _eM === "monitor" || _eM === "off"), _rA = allowDevTools === _U ? _dA : _B(allowDevTools), _eA = POLICY_LOCKED && !D_D ? false : _rA, th = tF(_eM);
    if (_eM === "off") return { ok: true, blocked: false, mode: "off", threshold: Infinity, score: 0, flags: 0, reasons: [], details: {}, interaction: null, attest: null };
    const eTs = _isN(callTs) && _nIF(callTs) ? callTs : _pN(), fCk = interactionSnap !== _U ? interactionSnap : (includeInteraction ? gFLC() : null);
    const pr = mergeLiveDynamicSignals(await getProbePromise(eAc, _eM, _eA), { antiCdp: eAc, mode: _eM, allowDevTools: _eA });
    let tSc = pr.score, tFl = pr.flags, iVd = null;
    const aRs = [...pr.reasons];
    if (fCk) { iVd = evInt(fCk, _eM, eTs); if (iVd.score > 0) { tSc += iVd.score; tFl |= 16384; aRs.push(...iVd.reasons); } }
    const blk = _eM !== "monitor" && tSc >= th, sTk = stripPipes(ticket), sNc = stripPipes(nonce), sCh = stripPipes(challenge), sMt = stripPipes(_ra(_sUp, _tr(method), [])), sPt = path ? normalizeClientPath(_St(path)) : "";
    const att = _oc(null); att.v = 2; att.s = tSc; att.f = tFl; att.p = pr.platform;
    if (sCh) { const pw = solveTicketPow(sTk, sCh, difficulty || 0); att.w = pw; att.m = sMt; att.u = sPt; att.d = await sha256Hex("VB_ATTEST_V2|" + sTk + "|" + sNc + "|" + tSc + "|" + tFl + "|" + pr.platform + "|" + sCh + "|" + pw + "|" + sMt + "|" + sPt); }
    else att.d = await sha256Hex("VB_ATTEST_V2|" + sTk + "|" + sNc + "|" + tSc + "|" + tFl + "|" + pr.platform);
    const o = _oc(null); o.ok = !blk; o.blocked = blk; o.mode = _eM; o.threshold = th; o.score = tSc; o.flags = tFl; o.reasons = aRs; o.details = { ...pr.details }; o.interaction = iVd; o.attest = att;
    return o;
  }

  // Drop-in <veil-break mode="strict">...</veil-break> Closed Shadow DOM Web Component (React 18 reconnect-safe)
  ` + (stealthMode ? "" : `if (_G.customElements && !customElements.get("veil-break")) {
    class VeilBreakElement extends HTMLElement {
      async connectedCallback() {
        if (this._vbDone) return;
        const g = (this._vbGen = (this._vbGen || 0) + 1), ga = (k) => this.getAttribute(k), rm = ga("mode"), rM = rm ? normM(rm, DM) : DM;
        const m = POLICY_LOCKED && MODE_RANK[rM] < MODE_RANK[DM] ? DM : rM, ca = ga("anti-cdp"), rC = ca === null ? _DC : !/^(false|0)$/i.test(ca.trim());
        const ac = POLICY_LOCKED && _DC ? true : rC, msg = ga("deny-message") || "Access denied: automated or stealth browser integrity failure (VEILBREAK_DENIED).";
        const rt = this._vbRoot || (this._vbRoot = this.attachShadow({ mode: "closed" }));
        const mk = (t, id, css, txt) => { const e = _cEl(t); if (id) e.id = id; if (css) e.style.cssText = css; if (txt) e.textContent = txt; return e; };
        const st = mk("style", "", "", ":host{display:block;}");
        rt.replaceChildren(st, mk("div", "vb-state", "padding:12px;font-family:system-ui,sans-serif;color:#94a3b8;", "Verifying browser integrity..."));
        let r;
        try { r = await verify({ mode: m, antiCdp: ac }); }
        catch { r = { ok: false, blocked: true, score: 6, threshold: tF(m), mode: normM(m, DM), reasons: ["VERIFY_ERROR"] }; }
        if (!this.isConnected || this._vbGen !== g) return;
        this._vbDone = true; this.dataset.veilbreakScore = _St(r.score); this.dataset.veilbreakStatus = r.blocked ? "blocked" : "allowed";
        if (r.blocked) {
          if (!this.hasAttribute("preserve-dom")) this.replaceChildren();
          const b = mk("div", "vb-denied", "padding:16px;border:1px solid #ef4444;border-radius:8px;background:#1f1215;color:#fecaca;font-family:system-ui,sans-serif;");
          b.append(mk("strong", "", "", "VEILBREAK_DENIED"), _dc.createTextNode(" (score " + r.score + "/" + r.threshold + "): " + msg));
          rt.replaceChildren(st, b);
        } else rt.replaceChildren(st, _cEl("slot"));
        this.dispatchEvent(new CustomEvent(r.blocked ? "veilbreak-denied" : "veilbreak-allowed", { detail: r, bubbles: true, composed: true }));
      }
    }
    customElements.define("veil-break", VeilBreakElement);
  }`) + (unified ? "" : `

  const BSL = BASE + "/";
  const _CCP = /^\\/(?:[A-Za-z0-9_~:@!$&'()*+,=-]+(?:\\.[A-Za-z0-9_~:@!$&'()*+,=-]+)*(?:\\/[A-Za-z0-9_~:@!$&'()*+,=-]+(?:\\.[A-Za-z0-9_~:@!$&'()*+,=-]+)*)*\\/?)?$/;
  function isGC(pathname) {
    const raw = _St(pathname || "/");
    if (raw !== BASE && !_ra(_sSW, raw, [BSL]) && !/[%\\\\;]|\\.\\.|\\/\\/|\\/\\./.test(raw)) return false;
    const norm = normalizeClientPath(raw);
    return norm === BASE || _ra(_sSW, norm, [BSL]);
  }
  function mCR(cand) {
    const lower = _ra(_sLo, cand, []);
    for (let i = 0; i < RULES.length; i++) {
      const r = RULES[i];
      if (r instanceof RegExp) { r.lastIndex = 0; if (_ra(_rE, r, [cand]) !== null) return true; }
      else if (r === "*" || r === "/" || lower === r || _ra(_sSW, lower, [_ra(_sEW, r, ["/"]) ? r : r + "/"])) return true;
    }
    return false;
  }
  const _vz = (p, fn) => {
    let s = _St(p || "/").replace(/\\\\/g, "/");
    const z = s.indexOf("\\0"); if (z >= 0) s = s.slice(0, z);
    if (s[0] !== "/") s = "/" + s;
    s = s.split("/").map(fn).join("/").replace(/\\/+/g, "/");
    return (s.length > 1 && s[s.length - 1] === "/" ? s.slice(0, -1) : s) || "/";
  };
  const cNC = (p) => _vz(p, (g) => { const i = g.indexOf(";"); return i >= 0 ? g.slice(0, i) : g; });
  const tSN = (p) => _vz(p, (g) => g.replace(/[. \\t\\r\\n\\v\\f]+$/, ""));
  function isProtectedPath(pathname) {
    const f = _St(pathname || "/"), qi = f.indexOf("?"), raw = qi >= 0 ? f.slice(0, qi) : f;
    if (rxTest(_CCP, raw)) return mCR(raw.length > 1 && raw[raw.length - 1] === "/" ? raw.slice(0, -1) : (raw || "/"));
    const cs = new Set();
    const addR = (v) => { const n = cNC(v); cs.add(n); cs.add(tSN(n)); };
    const addD = (v) => { const a = nDCP(v), b = cNC(v); cs.add(a); cs.add(b); cs.add(tSN(a)); cs.add(tSN(b)); };
    addR(raw);
    const rh = raw.indexOf("#");
    const d = rh >= 0 ? (() => { const rb = raw.slice(0, rh); addR(rb); const db = d2P(rb); addD(db); return db + "#" + d2P(raw.slice(rh + 1)); })() : d2P(raw);
    addD(d);
    for (const ch of ["\\0", "?", "#"]) { const i = d.indexOf(ch); if (i >= 0) addD(d.slice(0, i)); }
    for (const c of cs) if (mCR(c)) return true;
    return false;
  }
  const bHf = () => (_dc?.baseURI) || _wn.location.href;

  function rNH() {
    const b = new _U8(8);
    if (_G.crypto?.getRandomValues) _G.crypto.getRandomValues(b);
    else for (let i = 0; i < 8; i++) b[i] = _mF(_Math.random() * 256);
    return toHex(b);
  }
  const _rSg = (p, s) => {
    if (!s) return p;
    const mkA = () => (s.reason !== _U ? s.reason : (_gC("DOMException") ? new DOMException("The operation was aborted.", "AbortError") : new _Error("AbortError")));
    if (s.aborted) return _NP.reject(mkA());
    return new _NP((res, rej) => {
      const onA = () => rej(mkA());
      try { if (_isF(s.addEventListener)) s.addEventListener("abort", onA, { once: true }); } catch {}
      const cl = () => { try { if (_isF(s.removeEventListener)) s.removeEventListener("abort", onA); } catch {} };
      p.then((v) => { cl(); res(v); }, (e) => { cl(); rej(e); });
    });
  };
  async function _va(method, reqPath, signal, interactionSnap = _U, callTs = null) {
    const tkU = _wn.location?.origin ? new URL(BASE + "/ticket", _wn.location.origin).href : BASE + "/ticket";
    const tkR = await _q0(tkU, { method: "GET", mode: "same-origin", credentials: "same-origin", cache: "no-store", signal });
    if (!tkR.ok) { const f = _oc(null); f.ok = false; f.response = tkR; return f; }
    let tk;
    try { tk = await _rSg(tkR.json(), signal); } catch (e) { if (signal && signal.aborted) throw (signal.reason !== _U ? signal.reason : e); throw new _Error("VB_TICKET_MALFORMED"); }
    if (!tk || typeof tk !== "object" || _Array.isArray(tk) || !_isS(tk.ticket) || !tk.ticket.trim() || !/^[\\t\\x20-\\x7E\\x80-\\xFF]+$/.test(tk.ticket)) {
      throw new _Error("VB_TICKET_MALFORMED");
    }
    const nonce = rNH(), isMut = method !== "GET" && method !== "HEAD";
    const res = await _rSg(verify({ mode: DM, ticket: tk.ticket, nonce, challenge: tk.challenge || "", difficulty: tk.difficulty || 0, method, path: reqPath, includeInteraction: isMut && _B(interactionSnap !== _U ? interactionSnap : gFLC()), interactionSnap: isMut ? interactionSnap : null, callTs }), signal);
    const h = _oc(null);
    h["X-VB-Ticket"] = tk.ticket; h["X-VB-Nonce"] = nonce;
    if (res.attest) h["X-VB-Attest"] = _v8(res.attest);
    const o = _oc(null); o.ok = true; o.headers = h;
    return o;
  }`) + `
  async function collectHandshakeProof(challenge = "") {
    if (DM === "off") return null;
    const base = await getProbePromise(_DC, DM, D_D), needFreshCdp = !_cdpCache || (_pN() - _cCT) > 250;
    const pr = mergeLiveDynamicSignals(base, { antiCdp: _DC, mode: DM, allowDevTools: D_D, forceCdp: needFreshCdp ? { skipCache: true, allowFullScan: false } : false });
    const d0 = pr.details || _oc(null), pl = pr.platform;
    let sc = pr.score, fl = pr.flags;
    if (!cPo() && (fl & 1024) === 0) { sc += 4; fl |= 1024; }
    const ch = _sl(stripPipes(challenge), 0, 64), wr = _sl(stripPipes(d0.webglRenderer), 0, 64);
    const cdp = _DC && (d0.cdpRuntimeEnable || d0.automationGlobalArtifact || d0.runtimeInjectionLeak || d0.webdriver || d0.freshIframeWebdriver) ? 1 : 0;
    const wk = d0.workerOk ? 1 : 0, ms = _nIF(d0.probeMs) ? _mMx(0, _mMn(60_000, _mR(d0.probeMs))) : 0;` + (_attestKeyParts ? `
    const k32 = new _U8(32); for (let i = 0; i < 32; i++) k32[i] = (_AK_A[i] ^ _AK_B[i]) & 255;
    const _xS = (a) => { let r = ""; for (let i = 0; i < a.length; i++) r += _St.fromCharCode(a[i] ^ 0x5a); return r; };
    const sp = await sha256Bytes(_qg(_xS([12, 24, 5, 13, 110, 5, 9, 10, 31, 25, 38]) + ch));
    let wc = "", wa = "", wg = "", wd = "";
    if (!base.detPrivFarb && !base._rF) {
      try {
        const c = _cEl("canvas"); c.width = c.height = 16;
        const ctx = _cGC ? _ra(_cGC, c, ["2d"]) : c.getContext("2d");
        if (ctx) {
          ctx.fillStyle = "rgb(" + (40 + (sp[0] % 176)) + "," + (40 + (sp[1] % 176)) + "," + (40 + (sp[2] % 176)) + ")";
          if (_cFR) _ra(_cFR, ctx, [0, 0, 16, 16]); else ctx.fillRect(0, 0, 16, 16);
          const im = _cGI ? _ra(_cGI, ctx, [0, 0, 16, 16]) : ctx.getImageData(0, 0, 16, 16);
          if (im?.data?.length === 1024) wc = _sl(toHex(await sha256Bytes(concatU8(_qg(_xS([25, 104, 30, 38]) + ch + "|"), new _U8(im.data.buffer, im.data.byteOffset, 1024)))), 0, 32);
        }
      } catch {}
    }
    if (base._aud?.length === 2048 && d0.silentAudioNonZeroSamples === 0) { try { wa = _sl(toHex(await sha256Bytes(concatU8(_qg(_xS([27, 15, 30, 38]) + ch + "|"), base._aud))), 0, 32); } catch {} }
    if (!base._gPb || (!wc && !wa && d0.webglClearUniqueColors === 1)) {
      let glW = null, glEW = null;
      try {
        const c = _cEl("canvas"); c.width = c.height = 16;
        const g2 = _cGC ? _ra(_cGC, c, ["webgl2", { powerPreference: "default" }]) : c.getContext("webgl2", { powerPreference: "default" });
        glW = g2 || (_cGC ? _ra(_cGC, c, ["webgl", { powerPreference: "default" }]) : c.getContext("webgl", { powerPreference: "default" }));
        if (glW) {
          const glR = g2 ? _gl2ReadPixels : _g1R; glEW = g2 ? _g2E : _g1E;
          glW.disable(glW.DITHER); glW.clearColor((40 + (sp[3] % 176)) / 255, (40 + (sp[4] % 176)) / 255, (40 + (sp[5] % 176)) / 255, 1); glW.clear(glW.COLOR_BUFFER_BIT);
          const px = new _U8(1024);
          if (glR) _ra(glR, glW, [0, 0, 16, 16, glW.RGBA, glW.UNSIGNED_BYTE, px]); else glW.readPixels(0, 0, 16, 16, glW.RGBA, glW.UNSIGNED_BYTE, px);
          wg = _sl(toHex(await sha256Bytes(concatU8(_qg(_xS([29, 22, 38]) + ch + "|"), px))), 0, 32);
        }
      } catch {}
      finally { if (glW) try { (glEW ? _ra(glEW, glW, ["WEBGL_lose_context"]) : glW.getExtension("WEBGL_lose_context"))?.loseContext(); } catch {} }
    }
    if (!base._isSaf && !base._iGk) {
      try {
        const rt = _dc.documentElement || _dc.body;
        if (!_isZm(rt)) {
          const dv = _cEl("div"), s = dv.style;
          s.all = "initial"; s.position = "fixed"; s.left = (12 + (sp[6] % 40)) + "px"; s.top = (16 + (sp[7] % 40)) + "px"; s.width = (64 + (sp[8] % 64)) + "px"; s.height = (32 + (sp[9] % 48)) + "px"; s.margin = s.padding = s.border = "0"; s.boxSizing = "border-box"; s.visibility = "hidden";
          try { rt.appendChild(dv); const rc = dv.getBoundingClientRect(); wd = _sl(await sha256Hex(_xS([30, 21, 23, 38]) + ch + "|" + rc.left.toFixed(4) + "|" + rc.top.toFixed(4) + "|" + rc.width.toFixed(4) + "|" + rc.height.toFixed(4)), 0, 32); }
          finally { try { dv.remove(); } catch {} }
        }
      } catch {}
    }
    const d = await hmacSha256Hex(k32, _xS([12, 24, 5, 18, 9, 5, 12, 110, 38]) + ch + "|" + sc + "|" + fl + "|" + pl + "|" + cdp + "|" + wr + "|" + wk + "|" + ms + "|" + wc + "|" + wa + "|" + wg + "|" + wd);
    const o = _oc(null); o.v = 4; o.ch = ch; o.s = sc; o.f = fl; o.p = pl; o.cdp = cdp; o.wr = wr; o.wk = wk; o.ms = ms; o.wc = wc; o.wa = wa; o.wg = wg; o.wd = wd; o.d = d;
    return o;` : `
    const d = await sha256Hex("VB_HS_V3|" + ch + "|" + sc + "|" + fl + "|" + pl + "|" + cdp + "|" + wr + "|" + wk + "|" + ms);
    const o = _oc(null); o.v = 3; o.ch = ch; o.s = sc; o.f = fl; o.p = pl; o.cdp = cdp; o.wr = wr; o.wk = wk; o.ms = ms; o.d = d;
    return o;`) + `
  }` + (unified ? "" : `

  const BH = ["content-encoding", "content-language", "content-location", "content-type"];
  const HOH = ["accept", "accept-language", "cache-control", "if-modified-since", "if-none-match", "pragma", "range"];
  const mkHoH = (src) => { const h = new _Hd(); for (const k of HOH) { const v = hOp(_hG, "get", src, k); if (v !== null) hOp(_hS, "set", h, k, v); } return h; };
  const RIK=["method","headers","body","referrer","referrerPolicy","mode","credentials","cache","redirect","integrity","keepalive","signal","priority","duplex","window"];
  const MRB=4 * 1024 * 1024;
  const hOp=(fn,m,h,k,v)=>(fn?_ra(fn,h,v!==_U?[k,v]:[k]):h[m](k,v));
  const _vb=(h,a)=>{for(const k of["X-VB-Ticket","X-VB-Nonce","X-VB-Attest"])if(a&&a[k]!==_U)hOp(_hS,"set",h,k,a[k]);};
  const wMd = (m) => { const s = _St(m), u = s.toUpperCase(); return /^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)$/.test(u) ? u : s; };
  const getBG=(C,p)=>{if(_isF(C))for(let o=C.prototype;o;o=_gP(o)){const d=_gopd(o,p);if(d&&d.get)return d.get;}return null;};
  const mkB=(C,p,w)=>{const g=getBG(C,p);return(v)=>{if(!v||typeof v!=="object")return false;if(g){try{return typeof _ra(g,v,[])===w;}catch{return false;}}return _isF(C)&&v instanceof C;};};
  const _AB=_gC("ArrayBuffer"),_TD=_gC("TextDecoder"),_USP=_gC("URLSearchParams"),_RQ=_gC("Request"),_abG=getBG(_AB,"byteLength"),_blG=getBG(_Blob,"size");
  const isAb=mkB(_AB,"byteLength","number"),_v6=mkB(_Blob,"size","number"),isRs=mkB(_gC("ReadableStream"),"locked","boolean"),_rqU=getBG(_RQ,"url"),_rqM=getBG(_RQ,"method");
  const rGU=(v)=>{if(!v||typeof v!=="object")return null;if(_rqU){try{const u=_ra(_rqU,v,[]);return _isS(u)?u:null;}catch{return null;}}return _RQ&&v instanceof _RQ&&_isS(v.url)?v.url:null;};
  const iDo=(b)=>_B(b&&typeof b==="object"&&((_q7&&b instanceof _q7)||b.nodeType===9));
  const mkMB=(C,m,a)=>{const fn=_isF(C)&&C.prototype?C.prototype[m]:null;return(v)=>{if(!v||typeof v!=="object")return false;if(fn){try{_ra(fn,v,a);return true;}catch{return false;}}return _isF(C)&&v instanceof C;};};
  const isFd=mkMB(_gC("FormData"),"has",[""]),isUsp=mkMB(_USP,"has",[""]),_uS=_USP?.prototype?.toString||null;
  const _vo=(d)=>{const X=_gC("XMLSerializer");if(X){try{return new X().serializeToString(d);}catch{}}return d?.documentElement?.outerHTML||"";};
  const u8L=(s,lim=Infinity)=>{
    if(s.length>lim)return lim + 1;
    let n=0;
    for(let i=0;i<s.length;i++){
      const c=s.charCodeAt(i);
      if(c<0x80)n++;else if(c<0x800)n +=2;else if(c>=0xd800&&c<=0xdbff&&i + 1<s.length&&(s.charCodeAt(i + 1)&0xfc00)===0xdc00){n +=4;i++;}else n +=3;
      if(n>lim)return n;
    }
    return n;
  };
  const mVL=(s,lim)=>{
    let n=u8L(s,lim);
    if(n>lim)return n;
    for(let i=0;i<s.length;i++){
      const c=s.charCodeAt(i);
      if(c===13){if(s.charCodeAt(i + 1)===10)i++;else n++;}else if(c===10)n++;
      if(n>lim)return n;
    }
    return n;
  };
  const mHL=(s,lim)=>{
    let n=u8L(s,lim);
    if(n>lim)return n;
    for(let i=0;i<s.length;i++){
      const c=s.charCodeAt(i);
      if(c===10||c===13||c===34)n +=2;
      if(n>lim)return n;
    }
    return n;
  };
  const mNL=(s,lim)=>{
    let n=u8L(s,lim);
    if(n>lim)return n;
    for(let i=0;i<s.length;i++){
      const c=s.charCodeAt(i);
      if(c===13){if(s.charCodeAt(i + 1)===10){n +=4;i++;}else n +=5;}
      else if(c===10)n +=5;
      else if(c===34)n +=2;
      if(n>lim)return n;
    }
    return n;
  };
  const bSz=(b)=>(_blG?_ra(_blG,b,[]):b.size);
  const bLen=(b,lim=Infinity,fb=true)=>{
    if(b==null)return 0;
    if(isRs(b))return fb?Infinity:NaN;
    if(_isS(b))return u8L(b,lim);
    if(_v6(b))return bSz(b);
    if(isAb(b))return _abG?_ra(_abG,b,[]):b.byteLength;
    if(_AB&&_AB.isView(b))return b.byteLength;
    if(isUsp(b))return u8L(_uS?_ra(_uS,b,[]):b.toString(),lim);
    if(iDo(b))return u8L(_vo(b),lim);
    if(!fb)return NaN;
    if(isFd(b)){
      let t=80;
      const a=(v,k)=>{
        if(t>lim)return;
        t +=_v6(v)?200:140;
        if(t>lim)return;
        if(_v6(v)){
          t +=mHL(_St(v.name||"blob"),lim - t);
          if(t>lim)return;
          t +=u8L(_St(v.type||""),lim - t);
          if(t>lim)return;
          t +=bSz(v);
        }else{
          t +=mVL(_St(v),lim - t);
        }
        if(t>lim)return;
        t +=mNL(_St(k),lim - t);
      };
      if(_isF(b.forEach))b.forEach(a);
      else if(_isF(b.entries))for(const[k,v]of b.entries()){a(v,k);if(t>lim)break;}
      return t;
    }
    return u8L(_St(b),lim);
  };
  const bCap=(b,cap=MRB)=>bLen(b,cap)>cap;
  const upLen=(b)=>bLen(b,Infinity,false);
  const _v10=(ch,tot)=>{const b=new _U8(tot);let o=0;for(const x of ch){b.set(x,o);o +=x.byteLength;}return b.buffer;};
  const rCp=async(rd,ch,tot,cap,sig,rAb,isExp)=>{
    const can=()=>{ch.length=0;try{rd.cancel().catch(()=>{});}catch{}};
    let abL=null;
    if(sig&&_isF(sig.addEventListener)){
      abL=()=>{can();};
      if(sig.aborted)abL();
      else try{sig.addEventListener("abort",abL,{once:true});}catch{}
    }
    try{
      for(;;){
        if(sig&&sig.aborted){can();if(rAb)rAb();return null;}
        if(isExp&&isExp()){can();return null;}
        const{done,value}=await rd.read();
        if(sig&&sig.aborted){can();if(rAb)rAb();return null;}
        if(isExp&&isExp()){can();return null;}
        if(done)return _v10(ch,tot);
        const u8=value instanceof _U8?value:new _U8(value);
        tot +=u8.byteLength;
        if(tot>cap){can();return null;}
        ch.push(u8.slice());
      }
    }catch(e){
      if(sig&&sig.aborted){can();if(rAb)rAb(e);return null;}
      throw e;
    }finally{
      if(abL&&sig&&_isF(sig.removeEventListener))try{sig.removeEventListener("abort",abL);}catch{}
    }
  };
  const isVb4=async(resp,getRh,allowBodyOnly=true)=>{
    if(getRh("x-vb-redirect-get")==="1"||getRh("x-vb-denied")==="1")return true;
    if(!allowBodyOnly)return false;
    if(!(getRh("content-type")||"").toLowerCase().includes("json")||!_isF(resp.clone))return false;
    const jCl=Number(getRh("content-length"));
    if(_nIF(jCl)&&jCl>8192)return false;
    if(!_isF(_sTo))return false;
    let tId=null,tOut=false,rT;
    const tP=new _NP((r)=>{rT=r;});
    try{tId=_sTo(()=>{tOut=true;rT(null);},150);}catch{return false;}
    if(tId==null)return false;
    try{
      const rc=resp.clone();
      if(rc.body&&_isF(rc.body.getReader)){
        const rd=rc.body.getReader();
        const ab=await _NP.race([rCp(rd,[],0,8192,null,null,()=>tOut),tP]);
        if(tOut)try{rd.cancel().catch(()=>{});}catch{}
        if(ab)return Boolean(_jP(new _TD().decode(ab))?.error === "VEILBREAK_DENIED");
      }else if(_isF(rc.json)){
        const pj=await _NP.race([rc.json().catch(()=>null),tP]);
        return Boolean(pj&&pj.error === "VEILBREAK_DENIED");
      }
    }catch{}
    finally{if(tId!==null&&_cT)try{_cT(tId);}catch{}}
    return false;
  };
  const sBd=(b)=>{
    if(b==null||_isS(b)||_v6(b)||isRs(b))return b;
    if(iDo(b)&&_isF(b.cloneNode))return b.cloneNode(true);
    if(isAb(b))return new _U8(b).slice().buffer;
    if(_AB&&_AB.isView(b))return new _U8(b.buffer,b.byteOffset,b.byteLength).slice();
    if(isUsp(b))return new _USP(_uS?_ra(_uS,b,[]):b.toString());
    if(isFd(b)){const fd=new FormData();if(_isF(b.forEach))b.forEach((v,k)=>fd.append(k,v));else if(_isF(b.entries))for(const[k,v]of b.entries())fd.append(k,v);return fd;}
    return "" + b;
  };
  const cRB=(r)=>{if(r?.body?.cancel)try{r.body.cancel().catch(()=>{});}catch{}};
  const chkHO=(gH)=>{
    const u=gH("x-vb-handoff-url");
    if(!u)return null;
    try{
      const p=new URL(u,bHf());
      return(p.protocol==="http:"||p.protocol==="https:")&&p.origin!==_wn.location.origin?p.href:null;
    }catch{return null;}
  };
  const ORq=_RQ,oRqC=ORq?.prototype&&_isF(ORq.prototype.clone)?ORq.prototype.clone:null,rSm=mWM();
  const _vx=(b)=>b!=null&&!isRs(b)&&(_isS(b)||_v6(b)||isAb(b)||(_AB&&_AB.isView(b))||isUsp(b)||isFd(b))&&!bCap(b,MRB);
  let rPx=null;

  if(_q0&&DM!=="off"&&!UNIFIED_MODE){
    if(ORq&&_gC("Proxy")){
      try{
        rPx=new Proxy(ORq,{
          construct(t,a,nt){
            const ini=a[1];
            let hasB=false,capB=_U,cA=a;
            if(ini!==null&&(typeof ini==="object"||_isF(ini))){
              capB=ini.body;
              hasB=capB!==_U;
              cA=[a[0],new Proxy(ini,{get(o,p){return p==="body"?capB:_qm.get(o,p,o);}})];
            }
            const inst=_qm.construct(t,cA,nt);
            try{
              const sm=hasB?_vx(capB):_B(a[0]&&rSm&&_wmGet&&_ra(_wmGet,rSm,[a[0]]));
              if(sm&&rSm&&_wmSet)_ra(_wmSet,rSm,[inst,true]);
            }catch{}
            return inst;
          },
        });
        _wn.Request=rPx;
      }catch{}
    }
    if(oRqC){
      try{
        ORq.prototype.clone=function veilBreakReqClone(){
          const cl=_ra(oRqC,this,arguments);
          try{if(rSm&&_wmGet&&_wmSet&&_ra(_wmGet,rSm,[this]))_ra(_wmSet,rSm,[cl,true]);}catch{}
          return cl;
        };
      }catch{}
    }
    window.fetch=async function veilBreakFetch(input,init){
      const sIn=init!==null&&(typeof init==="object"||typeof init==="function")?init:null;
      const rqU=rGU(input),isReq=rqU!==null;
      let rUr,rUS=null;
      try{
        if(isReq)rUr=new URL(rqU,bHf());
        else { rUS = typeof input === "string" ? input : \`\${input}\`; rUr = new URL(rUS, bHf()); }
      }catch{
        return _q0(isReq||rUS===null?input:rUS,init);
      }
      if(rUr.protocol!=="http:"&&rUr.protocol!=="https:"||rUr.origin!==window.location.origin||isGC(rUr.pathname)||!isProtectedPath(rUr.pathname)){
        return _q0(isReq?input:rUS,init);
      }
      if(init!==undefined&&init!==null&&!sIn)throw new TypeError("Failed to execute 'fetch': RequestInit must be an object");
      const iS={};
      if(sIn){
        for(const k of RIK){const v=sIn[k];if(v!==undefined)iS[k]=v;}
      }
      const rqM=isReq?(_rqM?(()=>{try{return _ra(_rqM,input,[]);}catch{return input.method;}})():input.method):"GET";
      const rawM=iS.method!==undefined?_St(iS.method):_St(rqM||"GET");
      const wM=wMd(rawM);
      if(iS.method!==undefined)iS.method=wM;
      if(iS.priority!==undefined)iS.priority=_St(iS.priority);
      if(iS.duplex!==undefined)iS.duplex=_St(iS.duplex);
      const method=rawM.toUpperCase();
      const sig=iS.signal!==undefined?iS.signal:(isReq?input.signal:undefined);
      const isMut=method!=="GET"&&method!=="HEAD";
      const hIB=_ra(_hO,iS,["body"])&&iS.body!=null;
      if(hIB)iS.body=sBd(iS.body);
      if(sig!==undefined)iS.signal=sig;
      const bHd=new _Hd(iS.headers!==undefined?iS.headers:(isReq?input.headers:undefined));
      const rI=isReq?{credentials:input.credentials,cache:input.cache,...(input.mode&&input.mode!=="navigate"?{mode:input.mode}:{}),redirect:input.redirect,referrer:input.referrer,referrerPolicy:input.referrerPolicy,integrity:input.integrity,keepalive:input.keepalive,signal:input.signal}:null;
      let eHd=bHd;
      const mkH=()=>new _Hd(eHd);
      const rtAb=(e)=>{if(sig&&sig.aborted)throw(sig.reason!==undefined?sig.reason:e);};
      // Validate Fetch options once and synchronously reserve Request or ReadableStream body before /ticket.
      const RQ=(typeof Request==="function"&&Request!==rPx)?Request:(ORq||Request);
      const _vy=Boolean(isReq&&!hIB&&rSm&&_wmGet&&_ra(_wmGet,rSm,[input]));
      let eRq=null,vR=null,rCn=null,_rR=null;
      if(isReq&&!hIB){
        const mI={referrer:input.referrer,referrerPolicy:input.referrerPolicy,...iS,headers:bHd};delete mI.body;
        eRq=new RQ(input,mI);vR=eRq;
        if(_vy&&eRq.body&&(oRqC||_isF(eRq.clone))){try{_rR=_ra(oRqC||eRq.clone,eRq,[]);}catch{_rR=null;}}
      }else if(RQ){
        const vO={...(rI||{}),...iS,method:wM,headers:bHd};
        if(hIB&&isRs(iS.body)){if(iS.body.locked)throw new TypeError("ReadableStream is locked");if(vO.keepalive)throw new TypeError("keepalive with ReadableStream");}else if(!hIB)delete vO.body;
        vR=new RQ(rUr.toString(),vO);
        if(hIB&&isRs(iS.body)){
          if(iS.body.locked)eRq=vR;
          else{
            const rd=iS.body.getReader();rCn=()=>{try{rd.cancel().catch(()=>{});}catch{}};
            iS.body=new ReadableStream({async pull(ctrl){const{done,value}=await rd.read();if(done){rCn=null;ctrl.close();return;}ctrl.enqueue(value);},cancel(r){rCn=null;return rd.cancel(r);}});
          }
        }else cRB(vR);
      }
      if(vR&&vR.headers){
        eHd=new _Hd(vR.headers);
        if(!eRq&&hIB&&isFd(iS.body)&&hOp(_hG,"get",eHd,"content-type")!==hOp(_hG,"get",bHd,"content-type"))hOp(_hD,"delete",eHd,"content-type");
      }
      const cOpt=vR?{method:vR.method,credentials:vR.credentials,cache:vR.cache,...(vR.mode&&vR.mode!=="navigate"?{mode:vR.mode}:{}),redirect:vR.redirect,referrer:vR.referrer,referrerPolicy:vR.referrerPolicy,integrity:vR.integrity,keepalive:vR.keepalive,...(sig!==undefined?{signal:sig}:{}),...(iS.priority!==undefined?{priority:iS.priority}:{}),...(iS.duplex!==undefined?{duplex:iS.duplex}:{})}:{...(rI||{}),...iS,method:wM};
      if(!vR){delete cOpt.body;delete cOpt.headers;for(const k of["mode","referrerPolicy","referrer","credentials","cache","redirect","integrity"])if(cOpt[k]!==undefined)cOpt[k]=_St(cOpt[k]);if(cOpt.keepalive!==undefined)cOpt.keepalive=Boolean(cOpt.keepalive);}
      const noRep=(hIB&&bCap(iS.body,MRB))||(isReq&&!hIB&&Boolean(eRq&&eRq.body!==null)&&!_rR);
      const _v0=()=>{if(_rR){cRB(_rR);_rR=null;}},cRsv=()=>{if(rCn){rCn();rCn=null;}_v0();if(eRq&&eRq.body&&!eRq.bodyUsed)cRB(eRq);};
      if(_St(cOpt.mode||"").toLowerCase()==="no-cors"&&method!=="GET"&&method!=="HEAD"&&method!=="POST"){cRsv();throw new TypeError("Invalid method for no-cors mode");}
      const canHO=(m)=>(m==="GET"||m==="HEAD")&&cOpt.redirect!=="manual"&&cOpt.redirect!=="error"&&_St(cOpt.mode||"").toLowerCase()!=="same-origin";
      const setHO=(h,m)=>{if(canHO(m))hOp(_hS,"set",h,"X-VB-Handoff","1");else hOp(_hD,"delete",h,"x-vb-handoff");};
      const hasInt=Boolean(cOpt.integrity&&_ra(_sTr,_St(cOpt.integrity),[]));
      const attOpt=(m)=>hasInt&&canHO(m)?{...cOpt,integrity:""}:cOpt;
      const chkSri=async(r,m=method)=>{
        if(!hasInt||!canHO(m))return r;
        const toks=[],rk={sha256:1,sha384:2,sha512:3},parts=_ra(_sSp2,_ra(_sTr,_St(cOpt.integrity),[]),[/\\s+/]);
        let best=0;
        for(let i=0;i<parts.length;i++){const mt=/^(sha256|sha384|sha512)-([A-Za-z0-9+/=]+)(?:\\?.*)?$/.exec(parts[i]);if(mt){const pr=rk[mt[1]];if(pr>best)best=pr;toks.push([pr,mt[2]]);}}
        if(!best)return r;
        const fI=()=>{cRB(r);throw new TypeError("Failed to verify integrity");};
        let buf,dU=null;
        try{buf=await r.clone().arrayBuffer();}catch{fI();}
        if(_qq&&_sD){try{dU=new _U8(await _ra(_sD,_qq,[best===3?"SHA-512":(best===2?"SHA-384":"SHA-256"),buf]));}catch{}}
        if(!dU)fI();
        const A="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let b64="";
        for(let i=0;i<dU.length;i+=3){const a=dU[i],b=i+1<dU.length?dU[i+1]:0,c=i+2<dU.length?dU[i+2]:0;b64+=A[a>>2]+A[((a&3)<<4)|(b>>4)]+(i+1<dU.length?A[((b&15)<<2)|(c>>6)]:"=")+(i+2<dU.length?A[c&63]:"=");}
        for(let i=0;i<toks.length;i++)if(toks[i][0]===best&&toks[i][1]===b64)return r;
        fI();
      };
      const bR=(u,mW,h,b,isS,isAtt=false)=>{
        const baseO=isAtt?attOpt(method):cOpt;
        const o={...baseO,...(isAtt?{mode:"same-origin"}:{}),method:mW,headers:h};
        if(b!==undefined)o.body=b;
        if(isS)o.duplex="half";
        return new RQ(u,o);
      };
      const sF=(h,isAtt=false)=>{
        const baseO=isAtt?attOpt(method):cOpt;
        if(eRq&&(!isReq||!hIB||iS.body.locked)){
          if(!isAtt)return _q0(eRq);
          return _q0(new RQ(eRq,{...baseO,mode:"same-origin",headers:h}));
        }
        if(!isReq){
          const o={...baseO,...(isAtt?{mode:"same-origin"}:{}),headers:h};
          if(hIB)o.body=iS.body;
          return _q0(rUr.toString(),o);
        }
        return _q0(bR(rUr.toString(),cOpt.method,h,iS.body,isRs(iS.body),isAtt));
      };
      const cS=isMut?gFLC():null,callTs=_pN();
      let att;
      try{att=await _va(method,rUr.pathname,sig,cS,callTs);}
      catch(err){if(sig&&sig.aborted){cRsv();rtAb(err);}if(DM==="monitor"){_v0();return sF(mkH(),false);}cRsv();throw err;}
      if(!att.ok){if(ENF){cRsv();return att.response;}_v0();return sF(mkH(),false);}
      const hdrs=mkH();_vb(hdrs,att.headers);setHO(hdrs,method);
      let resp;
      try{resp=await sF(hdrs,true);}
      catch(err){cRsv();throw err;}
      const getRh=(k)=>hOp(_hG,"get",resp.headers,k);
      const tryHO=(r,gH,m=method)=>{
        if(!r.ok||!canHO(m))return null;
        const ho=chkHO(gH);if(!ho)return null;
        const hH=mkHoH(mkH());_v0();cRB(r);
        return _q0(ho,{...cOpt,method:m,headers:hH,credentials:"omit",referrerPolicy:"no-referrer"});
      };
      const ho1=tryHO(resp,getRh);
      if(ho1)return ho1;
      if(resp.status===403&&getRh("x-vb-retry-ticket")==="1"&&!noRep){
        try{
          const ra=await _va(method,rUr.pathname,sig,cS,callTs);
          if(ra.ok){
            const rh=mkH();_vb(rh,ra.headers);setHO(rh,method);
            let r2;
            const r2O=attOpt(method);
            if(_rR){
              const rr=_rR;_rR=null;
              r2=await _q0(new RQ(rr,{...r2O,mode:"same-origin",headers:rh}));
            }else{
              r2=await(isReq
                ?_q0(bR(rUr.toString(),cOpt.method,rh,iS.body,false,true))
                :_q0(rUr.toString(),{...r2O,...(hIB?{body:iS.body}:{}),mode:"same-origin",headers:rh}));
            }
            cRB(resp);
            const ho2=tryHO(r2,(k)=>hOp(_hG,"get",r2.headers,k));
            return ho2||await chkSri(r2,method);
          }
        }catch(e){_v0();rtAb(e);}
      }
      if(resp.redirected&&resp.status===403&&resp.url){
        const rg=getRh("x-vb-redirect-get")==="1";
        const preserveMutate=isMut&&!rg;
        const isVb=await isVb4(resp,getRh,!preserveMutate);
        if(isVb&&(!isMut||rg||resp.url!==rUr.toString())){
          let fUrl=null;
          try{fUrl=new URL(resp.url,bHf());}catch{}
          if(fUrl&&fUrl.origin===window.location.origin&&!isGC(fUrl.pathname)&&(rg||isProtectedPath(fUrl.pathname))){
            if(preserveMutate&&noRep){_v0();return await chkSri(resp,method);}
            const rM=preserveMutate?method:(method==="HEAD"?"HEAD":"GET");
            const rWireM=preserveMutate?cOpt.method:rM;
            const rH=mkH();
            for(const k of["x-vb-ticket","x-vb-nonce","x-vb-attest","x-vb-handoff"])hOp(_hD,"delete",rH,k);
            const rInit={...cOpt,method:rWireM,headers:rH};
            if(preserveMutate){
              if(_rR){const rr=_rR;_rR=null;rInit.body=await rr.arrayBuffer();}
              else if(hIB)rInit.body=iS.body;
            }else{_v0();for(const k of BH)hOp(_hD,"delete",rH,k);}
            const canon=fUrl.origin + fUrl.pathname + fUrl.search;
            if(isProtectedPath(fUrl.pathname)){
              try{
                const ra=await _va(rM,fUrl.pathname,sig,preserveMutate?cS:undefined,preserveMutate?callTs:null);
                if(ra.ok){
                  _vb(rH,ra.headers);setHO(rH,rM);
                  const r3O=hasInt&&canHO(rM)?{...rInit,integrity:"",mode:"same-origin"}:{...rInit,mode:"same-origin"};
                  const r3=await _q0(canon,r3O);
                  cRB(resp);
                  const ho3=tryHO(r3,(k)=>hOp(_hG,"get",r3.headers,k),rM);
                  return ho3||await chkSri(r3,rM);
                }
              }catch(e){_v0();rtAb(e);}
            }else{
              const r3=await _q0(canon,rInit);
              cRB(resp);
              return r3;
            }
          }
        }
      }
      _v0();
      return await chkSri(resp,method);
    };
  }

  // Transparently instrument async XMLHttpRequest (Axios, jQuery, HTMX, Angular HttpClient)
  if(typeof XMLHttpRequest!=="undefined"&&_q0&&DM!=="off"&&!UNIFIED_MODE){
    const OrigXHR=XMLHttpRequest,xPr=OrigXHR.prototype;
    const oOp=xPr.open,origSend=xPr.send,oAb=xPr.abort,oSH=xPr.setRequestHeader,oOM=xPr.overrideMimeType;
    const xRD=xPr?_gopd(xPr,"readyState"):null;
    const xRG=xRD?.get||null,xRS=xRD?.set||null;
    const xTD=xPr?_gopd(xPr,"responseType"):null;
    const xTS=_isF(xTD?.set)?xTD.set:null;
    const xMD=xPr?_gopd(xPr,"timeout"):null;
    const xMS=_isF(xMD?.set)?xMD.set:null;
    const xWD=xPr?_gopd(xPr,"withCredentials"):null;
    const xWS=_isF(xWD?.set)?xWD.set:null;
    const isPU=(u)=>_B(u&&(u.protocol==="http:"||u.protocol==="https:")&&u.origin===_wn.location.origin&&!isGC(u.pathname)&&isProtectedPath(u.pathname));
    const fEv=(t,n)=>{try{t.dispatchEvent(new(_Ev||Event)(n));}catch{}};
    const fPg=(t,n,o)=>{const PE=_gC("ProgressEvent");if(PE)try{t.dispatchEvent(new PE(n,o));}catch{}};
    const xMt=mWM(),fXh=_oc(null),_fV=_oc(null);
    let fBc=0,_opSeq=0;
    const mkSym=(n)=>(_Sy?_Sy(n):"__" + n);
    const XHR_FAIL_SYM=mkSym("vbXhrOpenFail"),MSM=mkSym("vbXhrMime"),RSM=mkSym("vbXhrRtVal"),TSM=mkSym("vbXhrTmo"),WSM=mkSym("vbXhrWc"),SSM=mkSym("vbXhrShad");
    const dPr=(t,k,v,w=true)=>{try{_dD(t,k,v,w,true);if(k==="readyState")_dD(t,SSM,1,true,true,false);}catch{}};
    const FB_CAP=512;
    const isMut=(u)=>u!=="GET"&&u!=="HEAD";
    function gMt(x){
      for(let i=0;i<fBc;i++)if(fXh[i]===x&&_fV[i]&&!_fV[i]._rl)return _fV[i];
      if(xMt&&_wmGet){
        try{
          const v=_ra(_wmGet,xMt,[x]);
          if(v&&typeof v==="object"&&!v._rl)return v;
        }catch{}
      }
      return undefined;
    }
    const iSO=(x,m,id)=>{const c=gMt(x);return c===m&&c.opId===id;};
    function sRtG(xhr,v,apply){
      const rs=_isN(xhr.readyState)?xhr.readyState:0;
      if(rs===3||rs===4)bXS("Invalid XHR state.");
      return apply(v);
    }
    function syTo(xhr,m){
      if(!m||!m._iPr||m.completed||m.abU||(!m.inFlight&&!m.queued))return;
      const t=_isN(xhr.timeout)&&xhr.timeout>0&&xhr.timeout<Infinity?xhr.timeout:0;
      cTm(m);
      if(t<=0){m.deadlineAt=0;return;}
      const nowT=_pN(),dl=(m.sendStartTs||nowT)+ t;
      m.deadlineAt=dl;
      const opId=m.opId,_tG=(m._tG=(m._tG||0)+ 1);
      const armT=()=>{
        const curN=_pN(),rem=_mC(dl - curN);
        if(rem<=0){m.queued=m.inFlight=false;fRs(xhr,m,"timeout");return true;}
        if(!_sTo)return false;
        const capped=rem>2147483647;
        try{
          m.tId2=_sTo(()=>{
            const c=gMt(xhr);
            if(c!==m||c.opId!==opId||c._tG!==_tG||m.completed)return;
            if(!capped&&_pN()<=curN){m.queued=m.inFlight=false;fRs(xhr,m,"timeout");return;}
            if(!armT()){m.queued=m.inFlight=false;fRs(xhr,m,"error");}
          },capped?2147483647:rem);
          return true;
        }catch{return false;}
      };
      if(!armT()){m.queued=m.inFlight=false;fRs(xhr,m,"error");}
    }
    const wPr=(k,d,onSet)=>{
      if(!d||!d.configurable||!_isF(d.get)||!_isF(d.set))return;
      try{_dp(xPr,k,{get(){return _ra(d.get,this,[]);},set(v){return onSet(this,v,(nv)=>_ra(d.set,this,[nv]));},enumerable:Boolean(d.enumerable),configurable:true});}catch{}
    };
    const sWcG=(x,v,a)=>{
      const rs=_isN(x.readyState)?x.readyState:0,m=gMt(x);
      if((rs!==0&&rs!==1)||(m&&m._iPr&&(m.queued||m.inFlight)))bXS("Invalid XHR state.");
      return a(Boolean(v));
    };
    wPr("responseType",xTD,sRtG);
    wPr("timeout",xMD,(x,v,a)=>{const o=a(v);syTo(x,gMt(x));return o;});
    wPr("withCredentials",xWD,sWcG);
    function _vp(x){for(let i=fBc - 1;i>=0;i--)if(fXh[i]===x)fXh[i]=_fV[i]=null;}
    function delWm(x,exp=null){
      if(!xMt||!_wD)return;
      try{
        if(exp&&_wmGet&&_ra(_wmGet,xMt,[x])!==exp)return;
        _ra(_wD,xMt,[x]);
      }catch{}
    }
    function cTm(m){
      if(!m)return;
      m._tG=(m._tG||0)+ 1;
      if(m.tId2){
        if(_cT)try{_cT(m.tId2);}catch{}
        m.tId2=0;
      }
    }
    function sMF(c,done){
      if(!c||typeof c!=="object")return;
      cTm(c);
      c.inFlight=c.queued=c.uploadPending=false;
      c._rK=0;
      c.abC=c.sCan=c.oAg=null;
      c.headers=[];
      if(done)c.completed=true;
    }
    function fMet(x,exp=null){const c=gMt(x);if(!exp||c===exp)sMF(c,true);}
    function rMet(x,exp=null){
      const c=gMt(x);
      if(exp&&c!==exp)return;
      sMF(c,false);
      if(c&&typeof c==="object")c._rl=true;
      for(let i=fBc - 1;i>=0;i--)if(fXh[i]===x&&(!exp||_fV[i]===exp))fXh[i]=_fV[i]=null;
      delWm(x,exp);
    }
    function _vq(x,val){
      if(val===null){
        _vp(x);delWm(x);
        if(!_wD&&xMt&&_wmSet)try{_ra(_wmSet,xMt,[x,null]);}catch{}
        return true;
      }
      if(xMt&&_wmSet&&_wmGet){
        try{_ra(_wmSet,xMt,[x,val]);_vp(x);return true;}catch{}
      }
      try{
        let f=-1,idle=-1,_iOp=Infinity,done=-1,_dOp=Infinity;
        for(let i=0;i<fBc;i++){
          if(fXh[i]===x){_fV[i]=val;return true;}
          const v=_fV[i];
          if(v&&!v._rl&&!v._iPr&&v.inFlight&&!v.queued&&!v.dispatching&&!v._rK&&fXh[i]){
            try{
              const rs=xRG?_ra(xRG,fXh[i],[]):fXh[i].readyState;
              if(rs===4||rs===0){v.inFlight=false;if(rs===4)v.completed=true;}
            }catch{}
          }
          if(f<0&&(!fXh[i]||!v||v._rl))f=i;
          else if(v&&!v._rl&&!v.inFlight&&!v.queued&&!v.dispatching&&!v._rK){
            if((!v._iPr||v.abU)&&!v.completed&&v.opId<_iOp){_iOp=v.opId;idle=i;}
            else if(v.completed&&v.opId<_dOp){_dOp=v.opId;done=i;}
          }
        }
        if(f<0&&fBc<FB_CAP)f=fBc++;
        if(f<0)f=idle>=0?idle:done;
        if(f<0)return false;
        fXh[f]=x;_fV[f]=val;
        return true;
      }catch{return false;}
    }
    function rstH(m){
      cTm(m);
      const ac=m.abC,sc=m.sCan;
      m._rK=0;
      m.abC=m.sCan=null;
      if(sc)try{sc();}catch{}
      if(ac)try{ac.abort();}catch{}
    }
    const XPR=["readyState","status","statusText","responseText","responseXML","response","responseURL","getResponseHeader","getAllResponseHeaders"];
    function clrS(xhr,keepRs=false){
      for(const p of XPR){if(keepRs&&p==="readyState")continue;try{delete xhr[p];}catch{}}
      try{delete xhr[SSM];}catch{}
      for(const[sym,k]of[[RSM,"responseType"],[TSM,"timeout"],[WSM,"withCredentials"]]){
        if(_ra(_hO,xhr,[sym])){
          const pv=xhr[sym];
          try{delete xhr[sym];delete xhr[k];_dD(xhr,k,pv,true,true,true);}catch{}
        }
      }
    }
    function endDispatch(xhr,m,opId,ev,pInit=undefined){
      if(m)m.dispatching=true;
      const hadUp=Boolean(m&&m.uploadPending&&!m._uD&&ev!=="load"&&xhr.upload);
      try{
        fMet(xhr,m);
        fEv(xhr,"readystatechange");
        if(hadUp&&(!m||iSO(xhr,m,opId))){
          if(m)m._uD=true;
          fPg(xhr.upload,ev);
          if(!m||iSO(xhr,m,opId))fPg(xhr.upload,"loadend");
        }
        if(!m||iSO(xhr,m,opId)){
          fPg(xhr,ev,pInit);
          if(!m||iSO(xhr,m,opId))fPg(xhr,"loadend",pInit);
        }
      }finally{
        if(m){m.dispatching=false;if(m.dRel){m.dRel=false;rMet(xhr,m);}}
      }
    }
    function failXhr(xhr,code=0,ev="error",m=null){
      for(const p of["responseText","responseXML","response","getResponseHeader","getAllResponseHeaders"])try{delete xhr[p];}catch{}
      try{oAb.call(xhr);}catch{}
      dPr(xhr,"responseURL","");dPr(xhr,"statusText","");dPr(xhr,"readyState",4);dPr(xhr,"status",code);
      endDispatch(xhr,m,m?m.opId:null,ev);
    }
    const fRs=(xhr,m,ev="error")=>{const op=m?m.opId:null;rstH(m);if(m&&!iSO(xhr,m,op))return;failXhr(xhr,0,ev,m);};
    const fHd=(h)=>{
      if(!h)return "";
      const a=[];
      try{if(_hE)_ra(_hE,h,[(v,k)=>a.push([_St(k).toLowerCase(),_St(v)])]);else if(_isF(h.forEach))h.forEach((v,k)=>a.push([_St(k).toLowerCase(),_St(v)]));}catch{}
      return a.sort((x,y)=>(x[0]<y[0]?-1:x[0]>y[0]?1:0)).map(([k,v])=>k + ": " + v + "\\r\\n").join("");
    };
    const gCL=(m,fb="")=>{
      for(const s of[m,fb]){
        const x = /charset\\s*=\\s*["']?([^;\\s"']+)/i.exec(_St(s || ""));
        if(x)return x[1];
      }
      return "";
    };
    const bSn=(u8)=>{
      if(!u8||u8.byteLength<2)return "";
      if(u8.byteLength>=3&&u8[0]===0xef&&u8[1]===0xbb&&u8[2]===0xbf)return "utf-8";
      if(u8[0]===0xfe&&u8[1]===0xff)return "utf-16be";
      if(u8[0]===0xff&&u8[1]===0xfe)return "utf-16le";
      return "";
    };
    const mDc=(m,fb="",u8=null)=>{
      if(!_TD)return null;
      const b=bSn(u8);
      if(b)try{return new _TD(b);}catch{}
      const c=gCL(m,fb);
      if(c)try{return new _TD(c);}catch{}
      return new _TD("utf-8");
    };
    const hEC=(m,fb="")=>{
      if(!_TD)return false;
      const c=gCL(m,fb);
      if(!c)return false;
      try{new _TD(c);return true;}catch{return false;}
    };
    const dDE=(u8,isHtml)=>{
      const n=u8?u8.byteLength:0;
      if(!n)return "utf-8";
      if(n>=3&&u8[0]===0xef&&u8[1]===0xbb&&u8[2]===0xbf)return "utf-8";
      if(n>=2&&u8[0]===0xfe&&u8[1]===0xff)return "utf-16be";
      if(n>=2&&u8[0]===0xff&&u8[1]===0xfe)return "utf-16le";
      if(!isHtml){
        if(n>=4&&u8[0]===0x3c&&!u8[1]&&u8[2]===0x3f&&!u8[3])return "utf-16le";
        if(n>=4&&!u8[0]&&u8[1]===0x3c&&!u8[2]&&u8[3]===0x3f)return "utf-16be";
        let s="";for(let i=0,l=_mMn(256,n);i<l;i++)s +=_St.fromCharCode(u8[i]);
        const xm = /^\\s*<\\?xml\\b[^>]*?\\bencoding\\s*=\\s*(?:"([^"]+)"|'([^']+)')/i.exec(s);
        if(xm){const e=(xm[1]||xm[2]||"").trim();if(e)try{new _TD(e);return e;}catch{}}
        return "utf-8";
      }
      const lim=_mMn(1024,n);
      let s="";
      for(let i=0;i<lim;i++)s +=_St.fromCharCode(u8[i]);
      s = s.replace(/<!--[\\s\\S]*?(?:-->|$)/g, "");
      const mRe = /<meta\\b((?:"[^"]*"|'[^']*'|[^>"'])*)>/gi;
      let m;
      while((m=mRe.exec(s))!==null){
        const a = m[1], at = _oc(null), aRe = /([^\\s"'=/>]+)(?:\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\\x60]+)))?/g;
        let am;
        while((am=aRe.exec(a))!==null){
          const k=am[1].toLowerCase();
          if(!(k in at))at[k]=am[2]??am[3]??am[4]??"";
        }
        let enc="";
        if("charset" in at)enc=at.charset.trim();
        else if(_St(at["http-equiv"]||"").trim().toLowerCase()==="content-type"&&"content" in at){
          const cm = /charset\\s*=\\s*(?:"([^"]+)"|'([^']+)'|([^\\s"';]+))/i.exec(at.content);
          if(cm)enc=(cm[1]||cm[2]||cm[3]||"").trim();
        }
        if(enc){
          const lo=enc.toLowerCase();
          if(lo==="utf-16"||lo==="utf-16le"||lo==="utf-16be")return "utf-8";
          try{new _TD(enc);return enc;}catch{}
        }
      }
      return "utf-8";
    };
    const fMm=(raw,single=false)=>{
      let res="";
      for(const p of(single?[_St(raw||"")]:_St(raw||"").split(","))){
        const segs=p.split(";"),ess=segs[0].trim().toLowerCase();
        if (!/^[!#$%&'*+\\-.^_\\x60|~0-9a-z]+\\/[!#$%&'*+\\-.^_\\x60|~0-9a-z]+$/.test(ess)) continue;
        let ser=ess;
        const seen=_oc(null);
        for(let j=1;j<segs.length;j++){
          const kv=segs[j].trim(),eq=kv.indexOf("=");
          if(eq<=0)continue;
          const k=kv.slice(0,eq).trim().toLowerCase(),v=kv.slice(eq + 1).trim();
          if (!v || seen[k] || !/^[!#$%&'*+\\-.^_\\x60|~0-9a-z]+$/.test(k)) continue;
          seen[k]=1;ser +=";" + k + "=" + v;
        }
        res=ser;
      }
      return res||(single?"application/octet-stream":"text/xml");
    };
    let _xEN,_dpTTB=false;
    const _XE=_Ob.assign(_oc(null),{amp:"&",lt:"<",gt:">",quot:'"',apos:"'"}),_TB={};
    const pXD=(raw)=>{
      const imp=typeof document!=="undefined"&&document?.implementation;
      if(!imp||!_isF(imp.createDocument))return null;
      const s = (raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw).replace(/\\r\\n?/g, "\\n"), n = s.length;
      const okXC=(c)=>c===9||c===10||c===13||(c>=32&&c<=0xd7ff)||(c>=0xe000&&c<=0xfffd)||(c>=0x10000&&c<=0x10ffff);
      for(let k=0;k<n;k++){const c=s.codePointAt(k);if(!okXC(c))return null;if(c>0xffff)k++;}
      const doc=imp.createDocument(null,null,null);
      const nsS=[{"":null,xml:"http://www.w3.org/XML/1998/namespace",xmlns:"http://www.w3.org/2000/xmlns/"}],elS=[];
      const cc=(p)=>s.charCodeAt(p),sp=(c)=>c===32||c===9||c===10||c===13,sw=(p,t)=>s.startsWith(t,p);
      const xNS="A-Za-z_:\\\\xC0-\\\\xD6\\\\xD8-\\\\xF6\\\\xF8-\\\\u02FF\\\\u0370-\\\\u037D\\\\u037F-\\\\u1FFF\\\\u200C-\\\\u200D\\\\u2070-\\\\u218F\\\\u2C00-\\\\u2FEF\\\\u3001-\\\\uD7FF\\\\uF900-\\\\uFDCF\\\\uFDF0-\\\\uFFFD\\\\u{10000}-\\\\u{EFFFF}";
      const xNR=new _ql("^[" + xNS + "][" + xNS + "0-9.\\\\-\\\\xB7\\\\u0300-\\\\u036F\\\\u203F-\\\\u2040]*$","u");
      const isN=(v)=>_ra(_qs,xNR,[v])&&(v.indexOf(":")<0||(v.indexOf(":")>0&&v.indexOf(":")===v.lastIndexOf(":")&&v.indexOf(":")<v.length - 1));
      const dE=(v)=>{
        let o="",p=0;
        while(p<v.length){
          const a=v.indexOf("&",p);if(a<0)return o + v.slice(p);
          o +=v.slice(p,a);
          const sc=v.indexOf(";",a + 1);if(sc<0)return null;
          const r=v.slice(a + 1,sc);
          if(_XE[r])o +=_XE[r];
          else if(r.charCodeAt(0)===35){
            const h=r[1]==="x"||r[1]==="X",d=h?r.slice(2):r.slice(1);
            if (!d || !(h ? /^[0-9a-fA-F]+$/ : /^[0-9]+$/).test(d)) return null;
            const c=parseInt(d,h?16:10);
            if(!okXC(c))return null;
            o +=String.fromCodePoint(c);
          }else return null;
          p=sc + 1;
        }
        return o;
      };
      let i=0,hr=false,pr=true,dt=false;
      const pa=()=>(elS.length?elS[elS.length - 1][0]:doc);
      while(i<n){
        if(cc(i)!==60){
          let e=s.indexOf("<",i);if(e<0)e=n;
          const t=s.slice(i,e);i=e;
          if (!elS.length) { if (/[^ \\t\\r\\n]/.test(t)) return null; continue; }
          if(t.includes("]]>"))return null;
          const d=dE(t);if(d===null)return null;
          pa().appendChild(doc.createTextNode(d));continue;
        }
        if(sw(i,"<!--")){
          const e=s.indexOf("-->",i + 4);if(e<0)return null;
          const c=s.slice(i + 4,e);if(c.includes("--")||c.endsWith("-"))return null;
          if(_isF(doc.createComment))pa().appendChild(doc.createComment(c));
          i=e + 3;pr=false;continue;
        }
        if(sw(i,"<![CDATA[")){
          if(!elS.length)return null;
          const e=s.indexOf("]]>",i + 9);if(e<0)return null;
          const c=s.slice(i + 9,e);
          pa().appendChild(_isF(doc.createCDATASection)?doc.createCDATASection(c):doc.createTextNode(c));
          i=e + 3;continue;
        }
        if(sw(i,"<?")){
          const e=s.indexOf("?>",i + 2);if(e<0)return null;
          const m = /^([^\\s]+)([\\s\\S]*)$/.exec(s.slice(i + 2, e)); if (!m || !isN(m[1])) return null;
          if (m[1].toLowerCase() === "xml") { if (!pr || i !== 0 || m[1] !== "xml" || !/^[ \\t\\r\\n]+version[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:"1\\.[0-9]+"|'1\\.[0-9]+')/.test(m[2])) return null; }
          else if (_isF(doc.createProcessingInstruction)) pa().appendChild(doc.createProcessingInstruction(m[1], m[2].replace(/^[ \\t\\r\\n]+/, "")));
          i=e + 2;pr=false;continue;
        }
        if(sw(i,"<!DOCTYPE")){
          if(hr||dt||elS.length||!sp(cc(i + 9)))return null;
          let j=i + 10;while(j<n&&sp(cc(j)))j++;
          const n0=j;while(j<n&&!sp(cc(j))&&cc(j)!==62&&cc(j)!==91)j++;
          const dtN=s.slice(n0,j);if(!isN(dtN))return null;
          while(j<n&&sp(cc(j)))j++;
          if(cc(j)===91)return _TB;
          let pub="",sys="";
          if(cc(j)!==62){
            let q=0;
            if(sw(j,"SYSTEM")&&sp(cc(j + 6))){j +=7;while(j<n&&sp(cc(j)))j++;q=cc(j);if(q!==34&&q!==39)return null;const e=s.indexOf(q===34?'"':"'",++j);if(e<0)return null;sys=s.slice(j,e);j=e + 1;}
            else if(sw(j,"PUBLIC")&&sp(cc(j + 6))){j +=7;for(let k=0;k<2;k++){if(k&&!sp(cc(j)))return null;while(j<n&&sp(cc(j)))j++;q=cc(j);if(q!==34&&q!==39)return null;const e=s.indexOf(q===34?'"':"'",++j);if(e<0)return null;if(k)sys=s.slice(j,e);else pub=s.slice(j,e);j=e + 1;}}
            else return null;
            while(j<n&&sp(cc(j)))j++;
            if(cc(j)===91)return _TB;
            if(cc(j)!==62)return null;
          }
          const dI=doc.implementation||imp;
          if(dI&&_isF(dI.createDocumentType))try{const dN=dI.createDocumentType(dtN,pub,sys);doc.appendChild(dN);if(!doc.doctype)try{doc.doctype=dN;}catch{}}catch{}
          i=j + 1;pr=false;dt=true;continue;
        }
        if(cc(i + 1)===47){
          const e = s.indexOf(">", i + 2); if (e < 0 || !elS.length || s.slice(i + 2, e).replace(/[ \\t\\r\\n]+$/, "") !== elS[elS.length - 1][1]) return null;
          elS.pop();nsS.pop();i=e + 1;continue;
        }
        if(!elS.length&&hr)return null;
        let j=i + 1;while(j<n&&!sp(cc(j))&&cc(j)!==62&&cc(j)!==47)j++;
        const tn=s.slice(i + 1,j);if(!isN(tn))return null;
        const at=[],rs=_oc(null);let sc=false;
        while(j<n){
          let w=0;while(j<n&&sp(cc(j))){j++;w++;}
          if(j>=n)return null;
          if(cc(j)===62){j++;break;}
          if(cc(j)===47&&cc(j + 1)===62){sc=true;j +=2;break;}
          if(!w)return null;
          const a0=j;while(j<n&&!sp(cc(j))&&cc(j)!==61&&cc(j)!==62&&cc(j)!==47)j++;
          const an=s.slice(a0,j);if(!isN(an)||rs[an])return null;rs[an]=1;
          while(j<n&&sp(cc(j)))j++;if(cc(j)!==61)return null;j++;
          while(j<n&&sp(cc(j)))j++;const q=cc(j);if(q!==34&&q!==39)return null;
          const ve=s.indexOf(q===34?'"':"'",++j);if(ve<0)return null;
          const rv=s.slice(j,ve);if(rv.includes("<"))return null;
          const av = dE(rv.replace(/[\\t\\n]/g, " ")); if (av === null) return null;
          at.push([an,av]);j=ve + 1;
        }
        const ns=_Ob.assign(_oc(null),nsS[nsS.length - 1]);
        for(const[an,av]of at){
          if(an==="xmlns")ns[""]=av||null;
          else if(an.startsWith("xmlns:")){const px=an.slice(6);if(!av||px==="xmlns"||(px==="xml"&&av!==ns.xml))return null;ns[px]=av;}
        }
        const ci=tn.indexOf(":"),eN=ci>0?ns[tn.slice(0,ci)]:ns[""];if(ci>0&&!eN)return null;
        const el=doc.createElementNS(eN||null,tn),es=_oc(null);
        for(const[an,av]of at){
          let aN=null,lc=an;
          if(an==="xmlns"||an.startsWith("xmlns:"))aN=ns.xmlns;
          else{const ac=an.indexOf(":");if(ac>0){aN=ns[an.slice(0,ac)];if(!aN)return null;lc=an.slice(ac + 1);}}
          const ek=(aN||"")+ "\\0" + lc;if(es[ek])return null;es[ek]=1;
          el.setAttributeNS(aN,an,av);
        }
        pa().appendChild(el);
        if(!elS.length){hr=true;pr=false;}
        if(!sc){elS.push([el,tn]);nsS.push(ns);}
        i=j;
      }
      return hr&&!elS.length?doc:null;
    };
    const sDB=(doc,url,isHtml=false,mime="")=>{
      if(!doc)return doc;
      if(mime&&doc.contentType!==mime){try{_dp(doc,"contentType",{get:()=>mime,configurable:true,enumerable:true});}catch{}}
      if(!url)return doc;
      const gB=(d)=>{
        try{
          const bs=_isF(d.getElementsByTagName)?d.getElementsByTagName("base"):null;
          if(bs)for(let i=0;i<bs.length;i++){const h=_isF(bs[i]?.getAttribute)?bs[i].getAttribute("href"):null;if(h!==null)return new URL(h,url).href;}
        }catch{}
        return url;
      };
      if(isHtml){
        try{
          const bs=_isF(doc.getElementsByTagName)?doc.getElementsByTagName("base"):null;
          let hb=null;
          if(bs)for(let i=0;i<bs.length;i++){if(_isF(bs[i]?.getAttribute)&&bs[i].getAttribute("href")!==null){hb=bs[i];break;}}
          if(hb){
            const exp=new URL(hb.getAttribute("href"),url).href;
            if(doc.baseURI!==exp&&_isF(hb.setAttribute))hb.setAttribute("href",exp);
          }else if(_isF(doc.createElement)){
            const p=doc.head||doc.documentElement;
            if(p&&_isF(p.insertBefore)){
              const b=doc.createElement("base");
              if(_isF(b.setAttribute))b.setAttribute("href",url);else b.href=url;
              p.insertBefore(b,p.firstChild||null);
            }
          }
        }catch{}
      }
      try{if(doc.baseURI!==gB(doc))_dp(doc,"baseURI",{get(){return gB(this);},configurable:true,enumerable:true});}catch{}
      try{if(doc.URL!==url)_dp(doc,"URL",{get:()=>url,configurable:true,enumerable:true});}catch{}
      try{if(doc.documentURI!==url)_dp(doc,"documentURI",{get:()=>url,configurable:true,enumerable:true});}catch{}
      return doc;
    };
    const mDk=(t,m,allowHtml=true)=>{
      const mt=_St(m||"").split(";")[0].trim().toLowerCase(),k=(allowHtml&&mt==="text/html")?mt:(!mt||mt==="text/xml"||mt==="application/xml"||mt.endsWith("+xml")?"application/xml":""),DP=_gC("DOMParser");
      if(!k)return null;
      const _vr=_B(_wn.trustedTypes&&!_wn.trustedTypes.defaultPolicy);
      if(k==="application/xml"&&(_dpTTB&&_vr||!DP)){
        try{return pXD(_St(t));}catch{return null;}
      }
      if(!DP)return null;
      try{
        const dp=new DP(),doc=dp.parseFromString(t,k);
        if(k==="application/xml"&&doc){
          if(_xEN===_U){
            try{
              const p0=dp.parseFromString("<",k)?.getElementsByTagName?.("parsererror")?.[0];
              _xEN=p0&&_isS(p0.namespaceURI)?p0.namespaceURI:"http://www.mozilla.org/newlayout/xml/parsererror.xml";
            }catch{_xEN="http://www.mozilla.org/newlayout/xml/parsererror.xml";}
          }
          const pe=_isF(doc.getElementsByTagNameNS)
            ?doc.getElementsByTagNameNS(_xEN,"parsererror")
            :Array.from(doc.getElementsByTagName?.("parsererror")||[]).filter((el)=>el&&el.namespaceURI===_xEN);
          if(pe&&pe.length)return null;
        }
        return doc;
      }catch{
        if(k==="application/xml"){
          if(_vr)_dpTTB=true;
          try{return pXD(_St(t));}catch{}
          return null;
        }
        if(k==="text/html")return _TB;
        return null;
      }
    };
    const bAu=(u,p)=>{
      if(!_isF(_G.btoa))return "";
      const raw=_St(u??"")+ ":" + _St(p??"");
      try{
        if(_TE){let s="";for(const b of new _TE().encode(raw))s +=_St.fromCharCode(b);return "Basic " + btoa(s);}
        return "Basic " + btoa(raw);
      }catch{return "";}
    };

    xPr.open=function veilBreakXhrOpen(method,url){
      const argc=arguments.length;
      if(argc<2)return oOp.apply(this,arguments);
      const ms=_St(method),us=_St(url),ab=argc>=3?_B(arguments[2]):true,cArgs=[ms,us];
      if(argc>=3)cArgs.push(ab);
      if(argc>=4)cArgs.push(arguments[3]!=null?_St(arguments[3]):null);
      if(argc>=5)cArgs.push(arguments[4]!=null?_St(arguments[4]):null);
      const prev=gMt(this),nextId=++_opSeq;
      let _vs=null;
      try{_vs=new URL(us,bHf());}catch{}
      const next={opId:nextId,method:ms.toUpperCase(),wMd:wMd(ms),url:_vs,_iPr:isPU(_vs),asyncFlag:ab,oAg:cArgs,headers:[],deadlineAt:0,tId2:0,_rK:0};
      if(!_vq(this,next)){
        if(ENF){dPr(this,XHR_FAIL_SYM,1);throw new _Error("VeilBreak: XHR metadata storage full");}
        _vp(this);delWm(this,prev);
      }else{try{delete this[XHR_FAIL_SYM];}catch{}}
      const hadS=_B(this[SSM]),hasP=_B(prev||hadS),pRs=hasP&&_isN(this.readyState)?this.readyState:0;
      const needR=_B((prev&&prev._iPr&&(prev.completed||prev.abU||pRs>=2))||(!prev&&hadS&&pRs!==1));
      let natRs=false;
      const tRs=()=>{natRs=true;},bRs=(on)=>{const f=on?this.addEventListener:this.removeEventListener;if(needR&&_isF(f))try{_ra(f,this,["readystatechange",tRs]);}catch{}};
      const kRs=!xRG||_B(xRS),sv=hasP?XPR.map((p)=>[p,_gopd(this,p)]):null;
      if(hasP)clrS(this,kRs);
      bRs(true);
      let _vt;
      try{_vt=oOp.apply(this,cArgs);}
      catch(err){
        bRs(false);
        if(sv)for(const[p,d]of sv)if(d)try{_dp(this,p,d);}catch{}
        if(hadS)try{_dD(this,SSM,1,true,true,false);}catch{}
        if(gMt(this)===next){rMet(this,next);_vq(this,prev||null);}
        throw err;
      }
      bRs(false);
      const isU=()=>gMt(this)===next&&next.opId===nextId&&!next.inFlight&&!next.queued&&!next.completed&&!next.abU;
      if(isU())clrS(this,kRs);
      if(prev){prev.opId=++_opSeq;prev.queued=false;prev._rl=true;delWm(this,prev);rstH(prev);}
      if(needR&&!natRs&&isU())fEv(this,"readystatechange");
      return _vt;
    };
    if(_isF(oOM)){
      xPr.overrideMimeType=function veilBreakXhrOverrideMime(mime){
        const ms=_St(mime),rs=_isN(this.readyState)?this.readyState:0;
        if(rs===3||rs===4)bXS("Invalid XHR state.");
        const res=oOM.call(this,ms);
        try{_dD(this,MSM,fMm(ms,true),true,true,false);}catch{}
        return res;
      };
    }
    xPr.setRequestHeader=function veilBreakXhrSetHeader(name,value){
      const hn=_St(name),hv=_St(value),m=gMt(this),rs=_isN(this.readyState)?this.readyState:0;
      if(rs===0||rs>=2||(m&&(m.completed||m.inFlight||m.queued||m.abU)))bXS();
      const res=oSH.call(this,hn,hv);
      if(m&&_Array.isArray(m.headers))m.headers.push([hn,hv]);
      return res;
    };
    xPr.abort=function veilBreakXhrAbort(){
      clrS(this);
      const m=gMt(this),_wAc=_B(m&&(m.queued||m._rK||m.inFlight)),_wOw=_B(m&&m._iPr&&_wAc);
      const _qw=_B(m&&m._iPr&&m.completed&&!_wAc),_rU=_wOw||_qw,_kTm=_B(_qw&&m.dispatching);
      const aId=m&&!_kTm?++_opSeq:(m?m.opId:0);
      const hadUp=_B(_wOw&&m&&m.uploadPending&&this.upload);
      if(m){
        m.opId=aId;m.queued=m.inFlight=m.uploadPending=false;
        if(_rU){m.abU=true;m.headers=[];m.oAg=null;}
        rstH(m);
        if(!iSO(this,m,aId))return _U;
      }
      const res=oAb.call(this);
      try{delete this[XHR_FAIL_SYM];}catch{}
      if(_wOw){
        m.dispatching=true;
        try{
          dPr(this,"readyState",4);fEv(this,"readystatechange");
          if(hadUp&&iSO(this,m,aId)){fPg(this.upload,"abort");if(iSO(this,m,aId))fPg(this.upload,"loadend");}
          if(iSO(this,m,aId)){fPg(this,"abort");if(iSO(this,m,aId))fPg(this,"loadend");if(iSO(this,m,aId))dPr(this,"readyState",0);}
        }finally{
          m.dispatching=false;
          if(m.dRel){m.dRel=false;rMet(this,m);}
        }
      }else if(_rU)dPr(this,"readyState",0);
      else if(m&&_isN(this.readyState)&&this.readyState!==1&&(_wAc||m.completed)){
        if(_kTm)m.dRel=true;
        else rMet(this,m);
      }
      return res;
    };

    function rXt(self,meta,opId,tU,rMd,body,allowRetry,clickSnapAtCall=_U,callTs=null,sBH=false){
      const reqUp=_St(rMd).toUpperCase();
      const wOn=(sym,k,protoSet,init,onSet)=>{
        if((!_ra(_hO,self,[k])&&protoSet)||_ra(_hO,self,[sym]))return;
        try{
          _dD(self,sym,init,true,true,false);
          _dp(self,k,{get(){return self[sym]!==_U?self[sym]:init;},set(v){return onSet(v);},enumerable:true,configurable:true});
        }catch{}
      };
      wOn(RSM,"responseType",xTS,_isS(self.responseType)?self.responseType:"",(v)=>sRtG(self,v,(nv)=>_dD(self,RSM,_St(nv),true,true,false)));
      wOn(TSM,"timeout",xMS,_isN(self.timeout)?self.timeout:0,(v)=>{_dD(self,TSM,Number(v)||0,true,true,false);syTo(self,gMt(self));});
      wOn(WSM,"withCredentials",xWS,_B(meta.wCr),(v)=>sWcG(self,v,(nv)=>_dD(self,WSM,nv,true,true,false)));
      const isCur=()=>{const c=gMt(self);return c===meta&&c.opId===opId&&!c.completed&&!c.abU;};
      const dInn=(atH,canRetry=allowRetry)=>{
        if(meta.deadlineAt>0&&_pN()>=meta.deadlineAt){failXhr(self,0,"timeout",meta);return;}
        const hasAtt=_B(atH&&(atH["X-VB-Ticket"]!==_U||atH["X-VB-Nonce"]!==_U||atH["X-VB-Attest"]!==_U));
        const noHash=tU.origin + tU.pathname + tU.search,hdrs=new _Hd();
        for(const[hk,hv]of meta.headers){
          if (hk.toLowerCase().startsWith("x-vb-")) continue;
          if(sBH&&BH.includes(hk.toLowerCase()))continue;
          try{hOp(_vd,"append",hdrs,hk,hv);}catch{}
        }
        const hAc=_B(meta.oAg&&meta.oAg.length>=4&&(meta.oAg[3]!=null||meta.oAg[4]!=null));
        const hUc=_B(tU.username||tU.password);
        if(tU.protocol==="https:"&&tU.origin===_wn.location.origin&&(hAc||hUc)&&!hOp(_hG,"get",hdrs,"authorization")){
          const decU=(v)=>{try{return decodeURIComponent(v);}catch{return v;}};
          const cu=hAc&&meta.oAg[3]!=null?meta.oAg[3]:(hUc?decU(tU.username):"");
          const cp=hAc&&meta.oAg[4]!=null?meta.oAg[4]:(hUc?decU(tU.password):"");
          const ba=bAu(cu,cp);
          if(ba)try{hOp(_hS,"set",hdrs,"Authorization",ba);}catch{}
        }
        if(hasAtt){
          _vb(hdrs,atH);
          if(reqUp==="GET"||reqUp==="HEAD")try{hOp(_hS,"set",hdrs,"X-VB-Handoff","1");}catch{}
        }
        let sendB=isMut(reqUp)&&body!=null?body:_U;
        const fU8=()=>{
          const curCt=hOp(_hG,"get",hdrs,"content-type");
          if(!curCt)return;
          const norm = curCt.replace(/(;\\s*charset\\s*=\\s*)(?:"(?:\\\\.|[^"])*"|[^;\\s]+)/gi, "$1UTF-8");
          if(norm!==curCt)try{hOp(_hS,"set",hdrs,"Content-Type",norm);}catch{}
        };
        if(sendB!==_U&&iDo(sendB)){
          const HD=_gC("HTMLDocument"),isHtmD=(HD&&sendB instanceof HD)||_St(sendB.contentType||"").toLowerCase()==="text/html";
          const ct=(isHtmD?"text/html":"application/xml")+ ";charset=UTF-8";
          sendB=_vo(sendB);
          if(!hOp(_hG,"get",hdrs,"content-type"))try{hOp(_hS,"set",hdrs,"Content-Type",ct);}catch{}
          else fU8();
        }else if(sendB!==_U&&(_isS(sendB)||isUsp(sendB))){
          fU8();
        }
        const upB=!meta._uD&&isMut(reqUp)&&sendB!==_U?upLen(sendB):NaN,upFin=_nIF(upB);
        if(isMut(reqUp)&&sendB!==_U&&self.upload&&!meta._uD&&!meta._upS){
          meta._upS=true;
          fPg(self.upload,"loadstart",{lengthComputable:upFin,loaded:0,total:upFin?upB:0});
          if(!isCur())return;
        }
        const AC=_gC("AbortController"),reqAc=AC?new AC():null,rTk=++_opSeq;
        meta._rK=rTk;meta.abC=reqAc;
        const iCR=()=>isCur()&&meta._rK===rTk;
        const _v3=()=>{if(!iCR())return;fRs(self,meta);};
        const iPr=(...ks)=>{for(const k of ks)try{_qu(self,k,()=>bXS("Invalid XHR responseType"),true);}catch{}};
        const try403=(gH,rUrl,redir,getVb,onDrop,onDone)=>{
          const rH=gH("x-vb-retry-ticket")||"",redirGetHdr=gH("x-vb-redirect-get")||"",big=isMut(reqUp)&&body!=null&&bCap(body,MRB);
          const reRun=(u,m2,b2,cs,ct,sbh)=>{onDrop();meta._rK=0;meta.abC=null;rXt(self,meta,opId,u,m2,b2,false,cs,ct,sbh);};
          if(rH==="1"&&!big){reRun(tU,rMd,body,clickSnapAtCall,callTs,false);return true;}
          if(redirGetHdr === "1" || redir||(rUrl&&rUrl!==noHash)){
            const go=(isVb)=>{
              if(!iCR()){onDrop();return;}
              let fU=null;try{fU=new URL(rUrl||noHash,bHf());}catch{}
              if(isVb&&fU&&fU.origin===window.location.origin&&!isGC(fU.pathname)&&(redirGetHdr==="1"||isProtectedPath(fU.pathname))){
                const km=isMut(reqUp)&&redirGetHdr!=="1";
                if(!(km&&big)){reRun(fU,km?rMd:(reqUp==="HEAD"?"HEAD":"GET"),km?body:null,km?clickSnapAtCall:undefined,km?callTs:null,!km&&isMut(reqUp));return;}
              }
              onDone();
            };
            if(redirGetHdr==="1"||gH("x-vb-denied")==="1"){go(true);return true;}
            if(isMut(reqUp))return false;
            getVb(go);
            return true;
          }
          return false;
        };
        const mHd=(st,stT,rU,gH,gAH)=>{dPr(self,"status",st||0);dPr(self,"statusText",stT||"");dPr(self,"responseURL",rU);dPr(self,"getResponseHeader",(n)=>gH(_St(n)));dPr(self,"getAllResponseHeaders",gAH);};
        let uEnd=false;
        const finU=()=>{
          if(!meta.uploadPending||meta._uD||!self.upload)return true;
          const uP={lengthComputable:upFin,loaded:upFin?upB:0,total:upFin?upB:0};
          fPg(self.upload,"progress",uP);
          if(!iCR())return false;
          if(meta.deadlineAt>0&&_pN()>=meta.deadlineAt){cTm(meta);fRs(self,meta,"timeout");return false;}
          meta.uploadPending=false;meta._uD=true;
          fPg(self.upload,"load",uP);
          if(!iCR())return false;
          if(!uEnd){uEnd=true;fPg(self.upload,"loadend",uP);}
          return iCR();
        };
        const fOpts={method:rMd,headers:hdrs,mode: hasAtt ? "same-origin" : "cors",credentials:meta.wCr?"include":"same-origin",...(sendB!==undefined?{body:sendB}:{}),...(reqAc?{signal:reqAc.signal}:{})};
        const hRs=(resp,allowHo)=>{
          if(!iCR()){cRB(resp);return;}
          if(meta.deadlineAt>0&&_pN()>=meta.deadlineAt){cRB(resp);cTm(meta);fRs(self,meta,"timeout");return;}
          if(!finU()){cRB(resp);return;}
          const getRh=(k)=>{try{return resp.headers?hOp(_hG,"get",resp.headers,k):null;}catch{return null;}};
          if(allowHo&&resp.ok&&(reqUp==="GET"||reqUp==="HEAD")){
            const ho=chkHO(getRh);
            if(ho){cRB(resp);const hoH=mkHoH(hdrs);let fp2;try{fp2=_q0(ho,{method:rMd,headers:hoH,mode:"cors",credentials:"omit",referrerPolicy:"no-referrer",...(reqAc?{signal:reqAc.signal}:{})});}catch{_v3();return;}nPT(fp2,(r2)=>hRs(r2,false),_v3);return;}
          }
          const rUrl=resp.url?_St(resp.url).split("#")[0]:noHash;
          const deliver=()=>{
            if(!iCR()){cRB(resp);return;}
            mHd(resp.status,resp.statusText,rUrl,getRh,()=>fHd(resp.headers));
            dPr(self,"readyState",2);fEv(self,"readystatechange");
            if(!iCR()){cRB(resp);return;}
            const respCt=getRh("content-type")||"";
            let rt=null,dec=null,_eMm=respCt,bI=false,bP=[];
            const _vc=()=>{if(rt!==null)return;rt=_isS(self.responseType)?self.responseType:"";_eMm=self[MSM]||respCt;if(rt&&rt!=="text"&&rt!=="arraybuffer"&&rt!=="blob"){dec=mDc(self[MSM],respCt);bI=true;}};
            const dChunk=(u8,eof)=>{
              if(!bI){
                let off=0;
                while(bP.length<3&&off<u8.byteLength){
                  bP.push(u8[off++]);
                  const p0=bP[0],p1=bP[1];
                  if(bP.length===1&&p0!==0xef&&p0!==0xfe&&p0!==0xff){bI=true;break;}
                  if(bP.length===2&&!((p0===0xef&&p1===0xbb)||(p0===0xfe&&p1===0xff)||(p0===0xff&&p1===0xfe))){bI=true;break;}
                  if(bP.length===2&&((p0===0xfe&&p1===0xff)||(p0===0xff&&p1===0xfe))){bI=true;break;}
                  if(bP.length===3){bI=true;break;}
                }
                if(!bI&&!eof)return "";
                bI=true;
                const comb=new _U8(bP.length+(u8.byteLength-off));
                comb.set(bP,0);if(off<u8.byteLength)comb.set(u8.subarray(off),bP.length);
                bP=[];dec=mDc(self[MSM],respCt,comb);
                return dec?dec.decode(comb,eof?undefined:{stream:true}):"";
              }
              return dec?dec.decode(u8,eof?undefined:{stream:true}):"";
            };
            const flTxt=()=>{_vc();if(!rt||rt==="text"){const tail=!bI?dChunk(new _U8(0),true):(dec?dec.decode():"");if(tail){_tB+=tail;dPr(self,"responseText",_tB);dPr(self,"response",_tB);}}};
            const clR=getRh("content-length"),cl=clR!==null&&clR!==""?Number(clR):NaN,lc=!getRh("content-encoding")&&Number.isFinite(cl)&&cl>0,total=lc?cl:0;
            const chunks=[];let loaded=0,_tB="";
            const emitC=(u8,str,eof=false)=>{
              _vc();if(rt!=="text")chunks.push(u8);loaded +=u8.byteLength;
              if(!rt||rt==="text"){const s=str!==undefined?str:dChunk(u8,eof);_tB +=s;dPr(self,"responseText",_tB);dPr(self,"response",_tB);}
              dPr(self,"readyState",3);fEv(self,"readystatechange");
              if(!iCR())return false;
              fPg(self,"progress",{lengthComputable:lc,loaded,total});
              return iCR();
            };
            const fBd=()=>{
              if(!iCR())return;
              _vc();
              if(meta.deadlineAt>0&&_pN()>=meta.deadlineAt){cTm(meta);fRs(self,meta,"timeout");return;}
              let fBf=null;
              if(rt!=="text"){try{fBf=chunks.length===1&&!chunks[0].byteOffset&&chunks[0].byteLength===chunks[0].buffer.byteLength?chunks[0].buffer:_v10(chunks,loaded);}catch{if(rt==="arraybuffer")fBf=null;else{fRs(self,meta);return;}}}
              const dTx=()=>{const u=new _U8(fBf),d=mDc(self[MSM],respCt,u);return d?d.decode(u):"";};
              const nBd=loaded===0&&(resp.body===null||reqUp==="HEAD"||resp.status===204||resp.status===205||resp.status===304);
              const doneL=()=>{if(meta.deadlineAt>0&&_pN()>=meta.deadlineAt){cTm(meta);fRs(self,meta,"timeout");return;}meta._rK=0;meta.abC=null;meta.sCan=null;dPr(self,"readyState",4);endDispatch(self, meta, opId, "load",{lengthComputable:lc,loaded,total});};
              const pBX=(buf,isH,mt,onDoc,onFail)=>{
                if(!_URL||!_isF(_URL.createObjectURL)||!_Blob){onFail();return;}
                let bT=fMm(_eMm);const bEss=bT.split(";")[0];
                if(isH&&bEss!=="text/html")bT="text/html";
                else if(!isH&&bEss!=="text/xml"&&bEss!=="application/xml"&&!bEss.endsWith("+xml"))bT="application/xml";
                if(!gCL(bT)){const effCs=gCL(self[MSM],respCt);if(effCs)bT +=";charset=" + effCs;}
                let bU=null,bDn=false;
                try{bU=_URL.createObjectURL(new _Blob([buf||new _AB(0)],{type:bT}));}catch{onFail();return;}
                const rev=()=>{if(bU){const u=bU;bU=null;if(_isF(_URL.revokeObjectURL))try{_URL.revokeObjectURL(u);}catch{}}};
                const bx=new OrigXHR();meta.abC={abort(){bDn=true;try{oAb.call(bx);}catch{}rev();}};
                try{oOp.call(bx,"GET",bU,true);if(xTS)_ra(xTS,bx,["document"]);else bx.responseType="document";}catch{bDn=true;rev();onFail();return;}
                const bFin=(ok)=>{
                  if(bDn)return;bDn=true;rev();
                  if(!iCR())return;
                  if(meta.deadlineAt>0&&_pN()>=meta.deadlineAt){cTm(meta);fRs(self,meta,"timeout");return;}
                  if(!ok){onFail();return;}
                  let d=bx.response||null;
                  if(isH&&!d){onFail();return;}
                  if(!isH&&d){const peNs=_xEN||"http://www.mozilla.org/newlayout/xml/parsererror.xml",pe=_isF(d.getElementsByTagNameNS)?d.getElementsByTagNameNS(peNs,"parsererror"):Array.from(d.getElementsByTagName?.("parsererror")||[]).filter((el)=>el&&el.namespaceURI===peNs);if(pe&&pe.length)d=null;}
                  onDoc(d?sDB(d,rUrl,isH,mt):null);
                };
                bx.onload=()=>bFin(true);bx.onerror=bx.onabort=bx.ontimeout=()=>bFin(false);
                try{origSend.call(bx);}catch{bDn=true;rev();onFail();}
              };
              if(!rt||rt==="text"){
                if(!rt){
                  const u8=new _U8(fBf),mt0=_St(_eMm||"").split(";")[0].trim().toLowerCase();
                  const _v11=!mt0||mt0==="text/xml"||mt0==="application/xml"||mt0.endsWith("+xml");
                  const xT=_v11&&!hEC(self[MSM],respCt)&&_TD?new _TD(dDE(u8,false)).decode(u8):_tB;
                  dPr(self,"responseText",xT);dPr(self,"response",xT);
                  const xD=_v11&&!nBd?mDk(xT,_eMm,false):null;
                  if(xD===_TB){
                    pBX(fBf,false,mt0,(d)=>{dPr(self,"responseXML",d);doneL();},()=>{
                      try{console.warn("[VeilBreak] XML internal DOCTYPE blocked under Trusted Types fallback; allow blob: in connect-src, set defaultPolicy, or exempt route.");}catch{}
                      dPr(self,"responseXML",null);doneL();
                    });
                    return;
                  }
                  dPr(self,"responseXML",sDB(xD,rUrl,false,mt0));
                }else{
                  dPr(self,"responseText",_tB);dPr(self,"response",_tB);
                  iPr("responseXML");
                }
              }
              else if(rt==="arraybuffer"){dPr(self,"response",fBf);iPr("responseText","responseXML");}
              else if(rt==="blob"){dPr(self,"response",_Blob?new _Blob([fBf],{type:fMm(_eMm)}):fBf);iPr("responseText","responseXML");}
              else if(rt==="json"){let jv=null;try{jv=_jP(_TD?new _TD("utf-8").decode(new _U8(fBf)):dTx());}catch{}dPr(self,"response",jv);iPr("responseText","responseXML");}
              else if(rt==="document"){
                if(nBd){
                  dPr(self,"response",null);dPr(self,"responseXML",null);iPr("responseText");
                }else{
                  const u8=new _U8(fBf),mtD=_St(_eMm||"").split(";")[0].trim().toLowerCase(),_iH=mtD==="text/html";
                  const docTxt=!hEC(self[MSM],respCt)&&_TD?new _TD(dDE(u8,_iH)).decode(u8):dTx();
                  const doc=mDk(docTxt,_eMm,true);
                  if(doc===_TB){
                    pBX(fBf,_iH,mtD,(d)=>{dPr(self,"response",d);dPr(self,"responseXML",d);iPr("responseText");doneL();},()=>{
                      try{console.error("[VeilBreak] Document parse blocked under Trusted Types (no defaultPolicy); allow blob: in connect-src, set defaultPolicy, or exempt route.");}catch{}
                      fRs(self,meta,"error");
                    });
                    return;
                  }
                  const fDoc=sDB(doc,rUrl,_iH,mtD);
                  dPr(self,"response",fDoc);dPr(self,"responseXML",fDoc);iPr("responseText");
                }
              }
              else{const ft=dTx();dPr(self,"response",ft);dPr(self,"responseText",ft);}
              doneL();
            };
            if(resp.body&&_isF(resp.body.getReader)){
              const rd=resp.body.getReader();
              const cRd=()=>{try{rd.cancel().catch(()=>{});}catch{}};
              meta.sCan=cRd;
              const pump=()=>{
                nPT(rd.read(),({done,value})=>{
                  if(!iCR()){cRd();return;}
                  if(done){meta.sCan=null;flTxt();fBd();return;}
                  const u8=value instanceof _U8?value:new _U8(value);
                  if(u8.byteLength>0&&!emitC(u8.slice())){cRd();return;}
                  pump();
                },_v3);
              };
              pump();
            }else if(_isF(resp.arrayBuffer)){
              nPT(resp.arrayBuffer(),(ab)=>{if(!iCR())return;const u8=new _U8(ab);if(u8.byteLength>0){_vc();if(!emitC(u8,_U,true))return;}fBd();},_v3);
            }else if(_isF(resp.text)){
              nPT(resp.text(),(tx)=>{if(!iCR())return;const s=_St(tx),u8=_TE?new _TE().encode(s):new _U8(0);if(u8.byteLength>0&&!emitC(u8,s))return;fBd();},_v3);
            }else fBd();
          };
          let dRan=false;
          const runD=()=>{if(!dRan){dRan=true;deliver();}else _v3();};
          if(canRetry&&resp.status===403&&try403(getRh,rUrl,Boolean(resp.redirected),(cb)=>nPT(isVb4(resp,getRh),cb,runD),()=>cRB(resp),runD))return;
          runD();
        };
        let fp;
        try{fp=_q0(noHash,fOpts);}catch{_v3();return;}
        nPT(fp,(resp)=>hRs(resp,true),_v3);
      };
      const mFb=()=>{
        if(meta&&meta.deadlineAt>0&&_mC(meta.deadlineAt - _pN())<=0){cTm(meta);fRs(self,meta,"timeout");return;}
        try{dInn({},false);}catch{fRs(self,meta);}
      };
      const ac=typeof AbortController!=="undefined"?new AbortController():null;
      meta.abC=ac;meta.queued=meta.inFlight=true;
      try{
        const attP=isPU(tU)
          ?_va(reqUp,tU.pathname,ac?ac.signal:undefined,clickSnapAtCall,callTs)
          :_ra(_nPR,_NP,[{ok:true,headers:{}}]);
        nPT(attP,(attRes)=>{
          if(!isCur())return;
          meta.queued=false;meta.abC=null;
          try{
            if(!attRes.ok){
              if(ENF){
                const tSt=attRes.response?attRes.response.status:0;
                meta.ticketStatus=tSt;
                try{console.error("[VeilBreak] Ticket failed (" + tSt + "); blocked XHR.");}catch{}
                failXhr(self,0,"error",meta);
              }else mFb();
              return;
            }
            dInn(attRes.headers);
          }catch{if(isCur())fRs(self,meta);}
        },()=>{
          if(!isCur())return;
          meta.queued=false;meta.abC=null;
          if(DM==="monitor"){mFb();return;}
          meta.inFlight=false;
          failXhr(self,0,"error",meta);
        });
      }catch{if(isCur()){meta.queued=meta.inFlight=false;meta.abC=null;failXhr(self,0,"error",meta);}}
    }
    function bXS(m="XHR state must be OPENED."){
      if(typeof DOMException==="function")throw new DOMException(m,"InvalidStateError");
      const e=new _Error(m);e.name="InvalidStateError";throw e;
    }
    XMLHttpRequest.prototype.send = function veilBreakXhrSend(body) {
      const m = gMt(this);
      if ((m && (m.completed || m.inFlight || m.queued || m.abU)) || (_isN(this.readyState) && (this.readyState === 0 || this.readyState === 4))) bXS();
      if (!m || !m.url) {
        if (this[XHR_FAIL_SYM] && ENF) { failXhr(this, 0, "error"); return; }
        return origSend.call(this, body);
      }
      const rUr = m.url;
      if (!m._iPr) {
        let _v12 = false, onEnd = null;
        if (m.asyncFlag && fBc > 0 && _isF(this.addEventListener)) {
          onEnd = () => { m.inFlight = false; rMet(this, m); };
          try { this.addEventListener("loadend", onEnd, { once: true }); } catch { onEnd = null; }
        }
        try {
          const out = origSend.call(this, body);
          _v12 = true; if (m.asyncFlag) m.inFlight = true;
          return out;
        } finally {
          if (!m.asyncFlag) { m.inFlight = false; rMet(this, m); }
          else if (!_v12) {
            m.inFlight = false;
            if (onEnd && _isF(this.removeEventListener)) try { this.removeEventListener("loadend", onEnd); } catch {}
          }
        }
      }
      if (!m.asyncFlag) {
        rMet(this, m);
        try { console.warn("[VeilBreak] Synchronous XMLHttpRequest to protected route cannot attach async ticket:", rUr.pathname); } catch {}
        return origSend.call(this, body);
      }
      const opId = m.opId, _sBd = isMut(m.method) ? sBd(body) : body, m2 = gMt(this);
      if (m2 !== m || m2.opId !== opId || m2.completed || m2.inFlight || m2.queued || m2.abU || (_isN(this.readyState) && (this.readyState === 0 || this.readyState === 4))) bXS();
      const cS = isMut(m.method) ? gFLC() : null, callTs = _pN();
      m.sendStartTs = callTs; m.queued = m.inFlight = true;
      m.wCr = Boolean(this.withCredentials);
      if ((!_ra(_hO, this, ["withCredentials"]) && xWS) || _ra(_hO, this, [WSM])) {} else {
        try {
          _dD(this, WSM, m.wCr, true, true, false);
          _dp(this, "withCredentials", { get() { return Boolean(this[WSM]); }, set(v) { return sWcG(this, v, (nv) => _dD(this, WSM, nv, true, true, false)); }, enumerable: true, configurable: true });
        } catch {}
      }
      m.uploadPending = Boolean(this.upload && isMut(m.method) && _sBd != null);
      m._upS = m._uD = false;
      syTo(this, m);
      if (m.completed || m.abU || gMt(this) !== m || m.opId !== opId) return;
      fPg(this, "loadstart", { lengthComputable: false, loaded: 0, total: 0 });
      if (m.completed || m.abU || gMt(this) !== m || m.opId !== opId) return;
      if (m.uploadPending && this.upload && !m._upS) {
        m._upS = true;
        const u0 = upLen(iDo(_sBd) ? _vo(_sBd) : _sBd), u0F = Number.isFinite(u0);
        fPg(this.upload, "loadstart", { lengthComputable: u0F, loaded: 0, total: u0F ? u0 : 0 });
        if (m.completed || m.abU || gMt(this) !== m || m.opId !== opId) return;
      }
      rXt(this, m, opId, rUr, m.wMd || m.method, _sBd, true, cS, callTs);
    };
  }`) + `

  if (_ve && DM !== "off" && DM !== "monitor") {
    const runPageBlock = async () => {
      let res;
      try { res = await verify({ mode: DM, antiCdp: _DC }); }
      catch { res = { ok: false, blocked: true, score: 6, threshold: tF(DM), mode: DM, reasons: ["VERIFY_ERROR"], details: {} }; }
      try {
        ${stealthMode ? `if (res.blocked && res.score >= Math.max(4, res.threshold) && document.body) {
          document.body.replaceChildren();
        }` : `window.__VEILBREAK_RESULT__ = res;
        if (res.blocked && res.score >= Math.max(4, res.threshold) && document.body) {
          const mk = (t, css, txt) => { const e = document.createElement(t); if (css) e.style.cssText = css; if (txt) e.textContent = txt; return e; };
          const box = mk("div", "max-width:540px;padding:28px;border:1px solid #ef4444;border-radius:12px;background:#111827;");
          box.id = "veilbreak-blocked";
          box.append(
            mk("h2", "margin-top:0;color:#fca5a5;", "Access Denied: VEILBREAK_DENIED"),
            mk("p", "", "VeilBreak detected automated or anti-detect browser anomalies (score " + res.score + " / threshold " + res.threshold + ")."),
            mk("pre", "background:#090d16;padding:12px;border-radius:8px;overflow:auto;", res.reasons.join("\\n"))
          );
          document.body.style.cssText = "background:#0b0f19;color:#f8fafc;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;";
          document.body.replaceChildren(box);
        }`}
      } catch {}
    };
    if (_dc.readyState === "loading") _q3(_dc, "DOMContentLoaded", runPageBlock, { once: true });
    else if (_isEmbeddedUnified && _sTo) _ra(_sTo, _wn, [runPageBlock, 0]);
    else runPageBlock();
  }

  const vbApi = _of({
    verify: verify,
    ${stealthMode && unified ? "_hp: collectHandshakeProof," : "collectHandshakeProof: collectHandshakeProof,"}
    detectCdpActive: (opts = true) => detectCdpActive(opts),
    evaluateClick: (ev, el, mode) => evInt(captureInteraction(ev, el, true), mode || DM),
    getLastInteraction: () => gFLC(false),
    version: VERSION,
    mode: DM,
    unified: UNIFIED_MODE,
    antiCdp: _DC,
    xhrUploadSemantics: "response-coupled",
  });
  // Private lexical closure registration when embedded inside ProxySnare's unified bundle (unreachable from window / Symbol.for / MutationObserver!)
  try {
    if (typeof __VB_PRIVATE_REGISTER__ === "function") __VB_PRIVATE_REGISTER__(vbApi);
  } catch {}
  if (B_T) {
    try {
      if (!_SF || _sFT) {
        _bridgeTampered = true;
      } else {
        const bSm = _SF("__VB_CH_" + B_T);
        if (_ra(_hO, window, [bSm])) {
          _bridgeTampered = true;
          try { _dD(window, _SF("__VB_BRIDGE_TAMPERED__"), true, false, false, false); } catch {}
        } else {
          _dD(window, bSm, vbApi, false, false, false);
        }
      }
    } catch {
      _bridgeTampered = true;
    }
  }
  ${stealthMode ? "" : `try {
    if (_SF) {
      const _v13 = _SF("__VEILBREAK_INTERNAL__");
      if (_ra(_hO, window, [_v13])) {
        if (!_pG) {
          _bridgeTampered = true;
          try { _dD(window, _SF("__VB_BRIDGE_TAMPERED__"), true, false, false, false); } catch {}
        }
      } else {
        _dD(window, _v13, vbApi, false, false, false);
      }
    }
  } catch {
    if (!_pG) {
      _bridgeTampered = true;
      try { if (_SF) _dD(window, _SF("__VB_BRIDGE_TAMPERED__"), true, false, false, false); } catch {}
    }
  }
  try {
    _dD(window, "VeilBreak", vbApi, false, false, true);
  } catch {
    if (!_pG) {
      _bridgeTampered = true;
    }
  }`}
  // Pre-warm hardware probes off the render-blocking <head> critical path (zero FCP stall while intrinsics & fetch/XHR are already locked!)
  if (UNIFIED_MODE && DM !== "off") {
    const _vu = () => {
      (async () => {
        try { await getProbePromise(_DC, DM, D_D); } catch {}
      })();
    };
    if (_sTo) _ra(_sTo, _wn, [_vu, 0]);
    else _vu();
  }
})();
`);
}

function escapeHtmlAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function buildPlaygroundHtml({ basePath = "/__veilbreak", mode = "strict", antiCdp = true, allowDevTools = undefined } = {}) {
  const normBase = String(basePath || "/__veilbreak").replace(/\/+$/, "") || "/__veilbreak";
  const safeBase = escapeHtmlAttr(normBase);
  const safeMode = escapeHtmlAttr(mode);
  const cdpAttr = antiCdp === false ? ' data-anti-cdp="false"' : "";
  const hasAllowDevTools = allowDevTools !== undefined;
  const devAttr = hasAllowDevTools ? ` data-allow-devtools="${allowDevTools ? "true" : "false"}"` : "";
  const modeJs = escapeInlineJson(mode);
  const cdpJs = escapeInlineJson(antiCdp !== false);
  const verifyOptsJs = hasAllowDevTools
    ? `{ mode: ${modeJs}, antiCdp: ${cdpJs}, allowDevTools: ${escapeInlineJson(Boolean(allowDevTools))} }`
    : `{ mode: ${modeJs}, antiCdp: ${cdpJs} }`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>VeilBreak — Live 20-Invariant Browser Integrity Diagnostics</title>
  <script src="${safeBase}/gate.js" data-mode="${safeMode}" data-block-page="false"${cdpAttr}${devAttr}></script>
  <style>
    body { background:#0b0f19; color:#e2e8f0; font-family:system-ui,sans-serif; padding:28px; max-width:900px; margin:0 auto; }
    .card { background:#111827; border:1px solid #1e293b; border-radius:12px; padding:20px; margin-bottom:18px; }
    table { width:100%; border-collapse:collapse; margin-top:12px; }
    th, td { text-align:left; padding:9px 10px; border-bottom:1px solid #1e293b; font-size:13.5px; }
    .pass { color:#4ade80; font-weight:600; }
    .fail { color:#f87171; font-weight:700; }
    button { background:#0284c7; color:#fff; border:0; border-radius:8px; padding:10px 18px; font-size:14px; font-weight:600; cursor:pointer; }
  </style>
</head>
<body>
  <h1 style="margin-top:0;">VeilBreak — 20-Invariant Multi-Engine Diagnostic Playground</h1>
  <div class="card" id="summary">Running hardware, cross-realm, and engine-coherence probes...</div>
  <div class="card">
    <h3 style="margin-top:0;">Interaction Kinematics Test</h3>
    <button id="vb-action-btn">Verify Protected Action</button>
    <div id="kin-out" style="margin-top:10px;font-family:monospace;font-size:13px;color:#94a3b8;">Click the button above to test mouse/pointer biomechanics + protected /api fetch.</div>
  </div>
  <div class="card">
    <h3 style="margin-top:0;">&lt;veil-break&gt; Shadow DOM Component Test</h3>
    <veil-break id="demo-gate" mode="${safeMode}" anti-cdp="${antiCdp === false ? "false" : "true"}">
      <div style="padding:12px;background:#052e16;border:1px solid #22c55e;border-radius:8px;color:#bbf7d0;">
        Protected Web Component mounted cleanly (genuine browser verified).
      </div>
    </veil-break>
  </div>
  <div class="card">
    <h3 style="margin-top:0;">Invariant Matrix</h3>
    <table>
      <thead><tr><th>Invariant</th><th>Measured</th><th>Status</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
  <script>
  (async () => {
    const sum = document.getElementById("summary");
    if (!window.VeilBreak) {
      sum.textContent = "Error: VeilBreak gate.js failed to load.";
      return;
    }
    try {
      const res = await window.VeilBreak.verify(${verifyOptsJs});
      sum.replaceChildren();
      const sLbl = document.createElement("strong"); sLbl.textContent = "Verdict: ";
      const sVal = document.createElement("span"); sVal.className = res.blocked ? "fail" : "pass";
      sVal.textContent = res.mode === "off" ? "DISABLED (MODE=OFF)" : (res.blocked ? "VEILBREAK_DENIED (BLOCKED)" : "ALLOWED (CLEAN BROWSER)");
      sum.append(sLbl, sVal, document.createTextNode(" | Score: " + res.score + " / threshold " + res.threshold + " | Mode: " + res.mode + " | Platform: " + ((res.details && res.details.platform) || "unknown")));

      const tbody = document.getElementById("rows");
      tbody.replaceChildren();
      if (res.mode === "off") {
        const tr = document.createElement("tr");
        const td = document.createElement("td"); td.colSpan = 3; td.textContent = "SKIPPED (mode=off)";
        tr.appendChild(td); tbody.appendChild(tr);
      } else {
        const d = res.details || {};
        const checks = [
          ["WebDriver Flag (Main + Fresh Iframe)", "main=" + d.webdriver + " iframe=" + d.freshIframeWebdriver, !(d.webdriver || d.freshIframeWebdriver)],
          ["Automation Global Artifacts (cdc_*, __playwright*, etc.)", String(d.automationGlobalArtifact), !d.automationGlobalArtifact],
          ["CDP Runtime.enable Trap", String(d.cdpRuntimeEnable), !d.cdpRuntimeEnable],
          ["WebDriver Getter Integrity", d.webdriverGetterSpoofed ? "spoofed" : "native", !d.webdriverGetterSpoofed],
          ["Cross-Realm Native Function Integrity", d.nativeFunctionTampered ? "tampered" : "native", !d.nativeFunctionTampered],
          ["Web Worker Cross-Realm Consistency", d.workerRealmContradiction ? "mismatch" : "coherent", !d.workerRealmContradiction],
          ["Canvas2D / OffscreenCanvas Determinism", "uniq=" + d.canvas2dUniqueColors + " oc=" + d.offscreenCanvasUniqueColors + " rep=" + d.canvas2dRepeatDiff, d.canvas2dUniqueColors <= 1 && d.offscreenCanvasUniqueColors <= 1 && d.canvas2dRepeatDiff === 0],
          ["WebGL gl.clear(128/255) Readback", d.webglClearUniqueColors + " unique color(s)", d.webglClearUniqueColors <= 1],
          ["WebGL GPU Hardware Coherence", d.webglHardwareLie ? "lie (" + d.webglRenderer + ")" : (d.webglRenderer || "clean"), !d.webglHardwareLie],
          ["Silent OfflineAudioContext Zero-Invariance", d.silentAudioNonZeroSamples + " non-zero sample(s)", d.silentAudioNonZeroSamples === 0],
          ["Integer-DPR DOMRect Sub-Pixel Physics", "delta=" + d.domRectDelta + "px", !d.domRectSubpixelDrift],
          ["OS Platform vs. Core System Fonts", d.osFontLie ? "missing OS core fonts" : "coherent", !d.osFontLie],
          ["Viewport / Screen Euclidean Geometry", d.viewportGeometryImpossibility ? "impossible" : "valid", !d.viewportGeometryImpossibility],
          ["Permissions & Engine Coherence", d.engineCoherenceLie ? "contradiction" : "coherent", !d.engineCoherenceLie],
          ["Headless Software WebGL", d.softwareWebglHeadless ? "headless software (" + (d.webglRenderer || "software") + ")" : "clean", !d.softwareWebglHeadless],
          ["Cross-Engine Identity (Blink / Gecko / WebKit / SVG)", d.engineIdentityContradiction ? "contradiction" : "coherent", !d.engineIdentityContradiction],
          ["Client Hints & userAgentData Coherence", d.uaDataLie ? "contradiction" : "coherent", !d.uaDataLie],
          ["CSS Media / DPR / Pointer Geometry", d.mediaGeometryContradiction ? "contradiction" : "coherent", !d.mediaGeometryContradiction],
          ["Stealth Runtime Injection Artifacts", d.runtimeInjectionLeak ? "detected" : "clean", !d.runtimeInjectionLeak],
          ["Hardware Spec & GPU Vendor Coherence", d.hardwareSpecLie ? "contradiction" : "coherent", !d.hardwareSpecLie],
        ];
        for (const [name, val, ok] of checks) {
          const tr = document.createElement("tr");
          const td1 = document.createElement("td"); td1.textContent = name;
          const td2 = document.createElement("td"); const code = document.createElement("code"); code.textContent = val; td2.appendChild(code);
          const td3 = document.createElement("td"); td3.className = ok ? "pass" : "fail"; td3.textContent = ok ? "CLEAN" : "TRIGGERED";
          tr.append(td1, td2, td3);
          tbody.appendChild(tr);
        }
      }

      document.getElementById("vb-action-btn").addEventListener("click", async (ev) => {
        const k = window.VeilBreak.evaluateClick(ev, ev.currentTarget);
        const kd = k.details || {};
        let apiStatus = "skipped";
        try {
          const r = await fetch("/api/secret");
          apiStatus = "HTTP " + r.status;
        } catch (e) {
          apiStatus = String(e.message || e);
        }
        document.getElementById("kin-out").textContent =
          "Kinematics: " + (k.blocked ? "BLOCKED" : "CLEAN") +
          " (score=" + k.score + ", moves=" + (kd.pointerMoves ?? "n/a") +
          ", dwellMs=" + (kd.dwellMs ?? "n/a") + ", trusted=" + (kd.isTrusted ?? "n/a") +
          ", reasons=" + (k.reasons.join(",") || "none") + ") | API=" + apiStatus;
      });
    } catch (err) {
      sum.textContent = "VeilBreak diagnostic error: " + String(err && err.message ? err.message : err);
    }
  })();
  </script>
</body>
</html>`;
}

module.exports = { buildBrowserGateScript, buildPlaygroundHtml };
