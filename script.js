'use strict';

/* ============================================================
   0. SHELL — nav, clock, breadcrumb, threat badge
   ============================================================ */
(function shell(){
  const railItems = document.querySelectorAll('.rail__item');
  const panels = document.querySelectorAll('.panel');
  const breadcrumb = document.getElementById('breadcrumb');

  function goTo(target){
    railItems.forEach(b => b.classList.toggle('is-active', b.dataset.target === target));
    panels.forEach(p => {
      const active = p.id === 'panel-' + target;
      p.classList.toggle('is-active', active);
      if(active) breadcrumb.textContent = p.dataset.title;
    });
    document.querySelector('.stage').scrollTo({top:0});
  }

  railItems.forEach(btn => btn.addEventListener('click', () => goTo(btn.dataset.target)));
  document.querySelectorAll('.hero-card').forEach(card => {
    card.addEventListener('click', () => goTo(card.dataset.goto));
  });

  function tick(){
    const d = new Date();
    document.getElementById('clock').textContent =
      d.toISOString().slice(11,19) + ' UTC';
  }
  tick();
  setInterval(tick, 1000);

  window.__setThreatLevel = function(level){
    const badge = document.getElementById('threatBadge');
    badge.dataset.level = level;
    badge.textContent = 'THREAT LEVEL: ' + level.toUpperCase();
  };
})();

/* ============================================================
   1. CIPHER-CHECK — password strength + breach lookup
   ============================================================ */
(function cipherCheck(){
  const input = document.getElementById('pwInput');
  const toggle = document.getElementById('pwToggle');
  const fill = document.getElementById('pwFill');
  const label = document.getElementById('pwStrengthLabel');
  const entropyEl = document.getElementById('pwEntropy');
  const checklistEl = document.getElementById('pwChecklist');
  const breachBtn = document.getElementById('pwBreachBtn');
  const breachResult = document.getElementById('pwBreachResult');

  const COMMON = new Set(['password','123456','123456789','qwerty','111111','abc123',
    'password1','12345678','letmein','iloveyou','admin','welcome','monkey','dragon',
    'football','1234567','sunshine','princess','trustno1','000000']);

  toggle.addEventListener('click', () => {
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    toggle.textContent = showing ? 'SHOW' : 'HIDE';
  });

  function checks(pw){
    const lower = /[a-z]/.test(pw);
    const upper = /[A-Z]/.test(pw);
    const digit = /[0-9]/.test(pw);
    const symbol = /[^A-Za-z0-9]/.test(pw);
    const seq = /(abc|bcd|cde|123|234|345|456|567|678|789|890|qwe|wer|asd|zxc)/i.test(pw);
    const repeat = /(.)\1{2,}/.test(pw);
    const common = COMMON.has(pw.toLowerCase());
    return [
      {ok: pw.length >= 8,  text:'8+ characters'},
      {ok: pw.length >= 12, text:'12+ characters (recommended)'},
      {ok: lower,           text:'lowercase letter'},
      {ok: upper,           text:'uppercase letter'},
      {ok: digit,           text:'number'},
      {ok: symbol,          text:'symbol'},
      {ok: !seq,            text:'no obvious sequence'},
      {ok: !repeat,         text:'no repeated run (e.g. aaa)'},
      {ok: !common,         text:'not a top-20 common password'},
    ];
  }

  function entropyBits(pw){
    let pool = 0;
    if(/[a-z]/.test(pw)) pool += 26;
    if(/[A-Z]/.test(pw)) pool += 26;
    if(/[0-9]/.test(pw)) pool += 10;
    if(/[^A-Za-z0-9]/.test(pw)) pool += 32;
    if(!pool || !pw.length) return 0;
    return Math.round(pw.length * Math.log2(pool));
  }

  function render(){
    const pw = input.value;
    const items = checks(pw);
    const passed = items.filter(i => i.ok).length;
    const pct = pw.length ? Math.min(100, Math.round((passed / items.length) * 100)) : 0;

    fill.style.width = pct + '%';
    let color = '#ff5b70', text = 'Very weak';
    if(!pw.length){ text = '—'; color = '#1d2836'; }
    else if(pct >= 95){ color = '#4fd1c9'; text = 'Very strong'; }
    else if(pct >= 75){ color = '#5fe0a0'; text = 'Strong'; }
    else if(pct >= 55){ color = '#f0a83c'; text = 'Moderate'; }
    else if(pct >= 30){ color = '#e8874f'; text = 'Weak'; }
    fill.style.background = color;
    label.textContent = text;
    label.style.color = color;
    entropyEl.textContent = 'entropy: ~' + entropyBits(pw) + ' bits';

    checklistEl.innerHTML = items.map(i =>
      `<div class="check-item ${i.ok ? 'is-pass' : ''}">
         <span class="check-item__mark">${i.ok ? '✓' : '·'}</span>${i.text}
       </div>`).join('');

    breachResult.textContent = '';
    breachResult.className = 'breach-result';
  }

  input.addEventListener('input', render);
  render();

  async function sha1Hex(str){
    const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2,'0')).join('').toUpperCase();
  }

  breachBtn.addEventListener('click', async () => {
    const pw = input.value;
    if(!pw){
      breachResult.textContent = 'Type a password first.';
      breachResult.className = 'breach-result warn';
      return;
    }
    breachResult.textContent = 'Hashing locally and querying range...';
    breachResult.className = 'breach-result';
    try{
      const hash = await sha1Hex(pw);
      const prefix = hash.slice(0,5), suffix = hash.slice(5);
      const res = await fetch('https://api.pwnedpasswords.com/range/' + prefix);
      if(!res.ok) throw new Error('bad response');
      const body = await res.text();
      const hit = body.split('\n').find(line => line.startsWith(suffix));
      if(hit){
        const count = hit.split(':')[1].trim();
        breachResult.textContent = `⚠ Found in ${Number(count).toLocaleString()} breach records. Retire this password.`;
        breachResult.className = 'breach-result bad';
      } else {
        breachResult.textContent = '✓ Not found in the Pwned Passwords range for this hash prefix.';
        breachResult.className = 'breach-result ok';
      }
    } catch(e){
      breachResult.textContent = "Couldn't reach the breach database from this environment — network access may be restricted here.";
      breachResult.className = 'breach-result warn';
    }
  });
})();

/* ============================================================
   2. HOOK-SCAN — phishing URL / email heuristics
   ============================================================ */
(function hookScan(){
  document.querySelectorAll('[data-hooktab]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-hooktab]').forEach(b => b.classList.remove('is-active'));
      btn.classList.add('is-active');
      document.querySelectorAll('.hooktab').forEach(t => t.classList.remove('is-active'));
      document.getElementById('hooktab-' + btn.dataset.hooktab).classList.add('is-active');
    });
  });

  const SHORTENERS = ['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly','cutt.ly','rebrand.ly'];
  const SUS_WORDS = ['login','verify','secure','account','update','confirm','banking','password','signin','wallet','unlock'];
  const URGENCY = ['urgent','immediately','act now','suspended','limited time','verify your account',
    'confirm your identity','unusual activity','click here','within 24 hours','your account will be closed',
    'final notice','locked'];
  const SENSITIVE = ['password','ssn','social security','credit card','cvv','pin number','login credentials','routing number'];

  function analyzeUrl(raw){
    const flags = [];
    let score = 0;
    const hasAt = raw.includes('@');
    let u;
    try{ u = new URL(raw.match(/^https?:\/\//i) ? raw : 'http://' + raw); }
    catch(e){ return {score:0, flags:[{text:'Could not parse this as a URL.', hit:true}]}; }

    const host = u.hostname;
    if(u.protocol !== 'https:'){ flags.push({text:'Not served over HTTPS.', hit:true}); score += 15; }
    else flags.push({text:'Uses HTTPS.', hit:false});

    if(/^\d{1,3}(\.\d{1,3}){3}$/.test(host)){ flags.push({text:'Hostname is a raw IP address, not a domain name.', hit:true}); score += 30; }

    if(hasAt){ flags.push({text:'Contains "@" — everything before it is ignored by browsers and can mask the real destination.', hit:true}); score += 30; }

    const hyphens = (host.match(/-/g) || []).length;
    if(hyphens >= 2){ flags.push({text:`Hostname has ${hyphens} hyphens, a common brand-impersonation trick.`, hit:true}); score += 15; }

    const subdomainCount = host.split('.').length - 2;
    if(subdomainCount >= 3){ flags.push({text:'Unusually many subdomains before the real domain.', hit:true}); score += 15; }

    if(SHORTENERS.some(s => host.includes(s))){ flags.push({text:'Uses a link-shortening service, which hides the true destination.', hit:true}); score += 20; }

    if(host.includes('xn--')){ flags.push({text:'Punycode domain — may visually spoof a trusted brand name.', hit:true}); score += 25; }

    const path = (u.pathname + u.search).toLowerCase();
    const wordHits = SUS_WORDS.filter(w => path.includes(w));
    if(wordHits.length){ flags.push({text:`Path contains credential-related keywords: ${wordHits.join(', ')}.`, hit:true}); score += 10 * Math.min(wordHits.length,3); }

    if(raw.length > 75){ flags.push({text:'Unusually long URL, often used to bury the real domain.', hit:true}); score += 10; }

    if(/\d{4,}/.test(host)){ flags.push({text:'Hostname contains a long digit run, uncommon for legitimate domains.', hit:true}); score += 10; }

    return {score: Math.min(100, score), flags};
  }

  function verdictFor(score){
    if(score >= 45) return {cls:'danger', text:'⚠ High risk — treat as likely phishing.'};
    if(score >= 20) return {cls:'caution', text:'⚑ Some suspicious signals — proceed with caution.'};
    return {cls:'safe', text:'✓ No strong phishing indicators detected.'};
  }

  function renderResult(score, flags){
    const v = verdictFor(score);
    const verdictEl = document.getElementById('hookVerdict');
    verdictEl.textContent = v.text + `  (risk score ${score}/100)`;
    verdictEl.className = 'scan-verdict show ' + v.cls;
    const flagsEl = document.getElementById('hookFlags');
    flagsEl.innerHTML = flags.map(f =>
      `<div class="flag-item ${f.hit ? 'hit' : ''}">${f.hit ? '▲' : '·'} ${f.text}</div>`).join('');
  }

  document.getElementById('urlScanBtn').addEventListener('click', () => {
    const raw = document.getElementById('urlInput').value.trim();
    if(!raw) return;
    const {score, flags} = analyzeUrl(raw);
    renderResult(score, flags);
  });

  document.getElementById('emailScanBtn').addEventListener('click', () => {
    const text = document.getElementById('emailInput').value;
    if(!text.trim()) return;
    let score = 0;
    const flags = [];

    const lower = text.toLowerCase();
    const urgencyHits = URGENCY.filter(p => lower.includes(p));
    if(urgencyHits.length){ flags.push({text:`Urgency / pressure language: "${urgencyHits.slice(0,3).join('", "')}".`, hit:true}); score += 12 * Math.min(urgencyHits.length,3); }

    if(/dear (customer|user|valued|member|sir\/madam)/i.test(text)){ flags.push({text:'Generic greeting instead of a real name.', hit:true}); score += 12; }

    const sensitiveHits = SENSITIVE.filter(p => lower.includes(p));
    if(sensitiveHits.length){ flags.push({text:`Asks for sensitive information: ${sensitiveHits.join(', ')}.`, hit:true}); score += 20; }

    const bangCount = (text.match(/!/g) || []).length;
    if(bangCount >= 3){ flags.push({text:`Excessive punctuation (${bangCount} exclamation marks).`, hit:true}); score += 8; }

    const urls = text.match(/https?:\/\/[^\s)"'<>]+/g) || [];
    let worstUrlScore = 0;
    urls.forEach(u => {
      const r = analyzeUrl(u);
      worstUrlScore = Math.max(worstUrlScore, r.score);
      r.flags.filter(f => f.hit).forEach(f => flags.push({text:`Link "${u.slice(0,40)}${u.length>40?'…':''}": ${f.text}`, hit:true}));
    });
    score += Math.round(worstUrlScore * 0.6);

    if(!urls.length && !sensitiveHits.length && !urgencyHits.length){
      flags.push({text:'No links, urgency language, or requests for sensitive data detected.', hit:false});
    }

    renderResult(Math.min(100, score), flags);
  });
})();

/* ============================================================
   3. SCAN-GRID — simulated vulnerability dashboard
   ============================================================ */
(function scanGrid(){
  const COMPONENTS = ['nginx 1.24','OpenSSL 3.0','Node.js 18 runtime','MySQL 8.0','WordPress: contact-form plugin',
    'Docker Engine','Kubernetes API server','jQuery 3.4 (legacy bundle)','Apache HTTP Server','Redis 6',
    'Jenkins controller','GitLab CE','PHP 7.4 (EOL)','Windows SMB service','VPN gateway appliance','Log aggregator agent'];
  const DESCRIPTIONS = {
    Critical: ['Remote code execution via unauthenticated request','Authentication bypass in admin API','Deserialization flaw allows arbitrary code execution'],
    High: ['Privilege escalation through misconfigured service account','SQL injection in search endpoint','Path traversal exposes internal files'],
    Medium: ['Reflected XSS in feedback form','Verbose error messages leak stack traces','Weak TLS cipher suite still enabled'],
    Low: ['Outdated software banner disclosed in headers','Missing security header (CSP)','Directory listing enabled on static assets'],
  };
  const STATUSES = ['Open','In Progress','Patched'];
  const SEVERITIES = ['Critical','High','Medium','Low'];
  const WEIGHTS = {Critical:0.12, High:0.28, Medium:0.35, Low:0.25};

  let data = [];
  let activeFilter = 'all';

  function pick(arr){ return arr[Math.floor(Math.random()*arr.length)]; }
  function weightedSeverity(){
    const r = Math.random(); let acc = 0;
    for(const s of SEVERITIES){ acc += WEIGHTS[s]; if(r <= acc) return s; }
    return 'Low';
  }
  function randId(){ return 'CVE-2026-' + (1000 + Math.floor(Math.random()*8999)); }

  function generate(){
    const n = 14 + Math.floor(Math.random()*10);
    data = Array.from({length:n}, () => {
      const sev = weightedSeverity();
      return {
        id: randId(),
        component: pick(COMPONENTS),
        severity: sev,
        description: pick(DESCRIPTIONS[sev]),
        status: pick(STATUSES),
      };
    }).sort((a,b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
    activeFilter = 'all';
    document.querySelectorAll('.sev-chip').forEach(c => c.classList.toggle('is-active', c.dataset.sev === 'all'));
    renderSummary();
    renderChart();
    renderTable();
  }

  function renderSummary(){
    const counts = {Critical:0, High:0, Medium:0, Low:0};
    data.forEach(d => counts[d.severity]++);
    const el = document.getElementById('scanSummary');
    el.innerHTML = `
      <div class="summary-card"><div class="summary-card__num">${data.length}</div><div class="summary-card__label">TOTAL</div></div>
      ${SEVERITIES.map(s => `
        <div class="summary-card sev-${s}"><div class="summary-card__num">${counts[s]}</div><div class="summary-card__label">${s.toUpperCase()}</div></div>
      `).join('')}
    `;
  }

  function renderChart(){
    const counts = {Critical:0, High:0, Medium:0, Low:0};
    data.forEach(d => counts[d.severity]++);
    const max = Math.max(1, ...Object.values(counts));
    const colors = {Critical:'#ff5b70', High:'#f0a83c', Medium:'#e8d24f', Low:'#4fd1c9'};
    document.getElementById('scanChart').innerHTML = SEVERITIES.map(s => `
      <div class="bar-row">
        <span class="bar-row__label">${s}</span>
        <div class="bar-row__track"><div class="bar-row__fill" style="width:${(counts[s]/max*100)}%; background:${colors[s]}"></div></div>
        <span class="bar-row__count">${counts[s]}</span>
      </div>
    `).join('');
  }

  function renderTable(){
    const rows = data.filter(d => activeFilter === 'all' || d.severity === activeFilter);
    document.getElementById('scanTableBody').innerHTML = rows.map(d => `
      <tr>
        <td>${d.id}</td>
        <td>${d.component}</td>
        <td><span class="sev-pill ${d.severity}">${d.severity}</span></td>
        <td>${d.description}</td>
        <td class="status-pill">${d.status}</td>
      </tr>
    `).join('') || `<tr><td colspan="5" class="status-pill">No findings at this severity.</td></tr>`;
  }

  document.getElementById('runScanBtn').addEventListener('click', generate);
  document.getElementById('sevFilters').addEventListener('click', (e) => {
    const chip = e.target.closest('.sev-chip');
    if(!chip) return;
    activeFilter = chip.dataset.sev;
    document.querySelectorAll('.sev-chip').forEach(c => c.classList.toggle('is-active', c === chip));
    renderTable();
  });

  generate();
})();

/* ============================================================
   4. RED-FLAG — phishing simulation trainer
   ============================================================ */
(function redFlag(){
  const EXAMPLES = [
    {
      from: 'accounts-update@secure-billing-notice.com',
      subject: 'Action Required: Payment Method Declined',
      body: `<span class="flag-token" data-flag="true" data-note="Generic greeting, not your name.">Dear Valued Customer,</span><br><br>
        We were <span class="flag-token" data-flag="true" data-note="Manufactured urgency pressures quick, unconsidered action.">unable to process your payment and your account will be suspended within 24 hours</span> unless you take action.
        Please <span class="flag-token" data-flag="true" data-note="Sender domain doesn't match any real billing department.">click here to verify your billing details</span> at
        <span class="flag-token" data-flag="true" data-note="Lookalike domain: extra words and hyphens, not the real company site.">secure-billing-notice.com/verify-account</span>.<br><br>
        Thank you for your prompt <span class="flag-token" data-flag="false" data-note="Ordinary word — not itself a red flag.">attention</span> to this matter.<br>
        <span class="flag-token" data-flag="false" data-note="A signature block alone is normal.">Billing Department</span>`,
    },
    {
      from: 'it-support@corp-helpdesk-team.net',
      subject: 'Your mailbox is almost full',
      body: `Hi <span class="flag-token" data-flag="false" data-note="Using a first name isn't suspicious by itself.">there</span>,<br><br>
        Your mailbox has <span class="flag-token" data-flag="true" data-note="Vague, unverifiable claim designed to trigger a click.">exceeded its storage limit</span> and new mail is being rejected.
        <span class="flag-token" data-flag="true" data-note="Pressure to act immediately, before thinking it through.">You must resolve this within 2 hours</span> to avoid losing email.
        Log in to <span class="flag-token" data-flag="true" data-note="External domain pretending to be internal IT.">corp-helpdesk-team.net/mailbox-login</span> using your
        <span class="flag-token" data-flag="true" data-note="Legitimate IT will never ask you to re-enter your password via an emailed link.">network username and password</span>.<br><br>
        Regards,<br><span class="flag-token" data-flag="false" data-note="A job title alone is normal.">IT Support Team</span>`,
    },
    {
      from: 'hr-notice@payroll-alerts-service.info',
      subject: 'Updated Direct Deposit Form Needs Your Signature',
      body: `Hello,<br><br>
        Our records show your <span class="flag-token" data-flag="true" data-note="Specific personal/financial detail used to sound credible and urgent.">direct deposit information failed verification</span>.
        <span class="flag-token" data-flag="true" data-note="Threat of a real-world consequence to force quick compliance.">Your next paycheck may be delayed</span> unless you confirm your
        <span class="flag-token" data-flag="true" data-note="No legitimate payroll process asks for this by email link.">bank account and routing number</span> here:
        <span class="flag-token" data-flag="true" data-note="'.info' domain unrelated to any real employer or payroll provider.">payroll-alerts-service.info/confirm</span>.<br><br>
        <span class="flag-token" data-flag="false" data-note="A closing line by itself is normal.">Thank you,</span><br>Human Resources`,
    },
  ];

  let idx = 0;
  const selected = new Set();
  let revealed = false;

  function render(){
    selected.clear();
    revealed = false;
    const ex = EXAMPLES[idx];
    document.getElementById('redflagStage').innerHTML = `
      <div class="mock-email">
        <div class="mock-email__header">
          <div><strong>From:</strong> ${ex.from}</div>
          <div><strong>Subject:</strong> ${ex.subject}</div>
        </div>
        <div class="mock-email__body">${ex.body}</div>
      </div>
      <div class="redflag-actions">
        <button class="btn btn--primary" id="rfReveal">REVEAL ANSWER KEY</button>
        <button class="btn btn--ghost" id="rfReset">CLEAR SELECTIONS</button>
      </div>
      <ul class="redflag-key" id="rfKey"></ul>
    `;
    document.getElementById('rfCounter').textContent = `${idx+1} / ${EXAMPLES.length}`;

    document.querySelectorAll('.flag-token').forEach(tok => {
      tok.addEventListener('click', () => {
        if(revealed) return;
        tok.classList.toggle('selected');
      });
    });
    document.getElementById('rfReveal').addEventListener('click', reveal);
    document.getElementById('rfReset').addEventListener('click', () => {
      if(revealed) return;
      document.querySelectorAll('.flag-token.selected').forEach(t => t.classList.remove('selected'));
    });
  }

  function reveal(){
    revealed = true;
    const ex = EXAMPLES[idx];
    let correctCount = 0, totalFlags = 0;
    document.querySelectorAll('.flag-token').forEach(tok => {
      const isFlag = tok.dataset.flag === 'true';
      const wasSelected = tok.classList.contains('selected');
      if(isFlag){
        totalFlags++;
        if(wasSelected) correctCount++;
        tok.classList.remove('selected');
        tok.classList.add(wasSelected ? 'correct' : 'missed');
      }
    });
    const keyEl = document.getElementById('rfKey');
    keyEl.innerHTML = `<li><strong>${correctCount} / ${totalFlags}</strong> genuine red flags caught.</li>` +
      Array.from(document.querySelectorAll('.flag-token[data-flag="true"]'))
        .map(t => `<li>${t.dataset.note}</li>`).join('');
    keyEl.classList.add('show');
  }

  document.getElementById('rfPrev').addEventListener('click', () => {
    idx = (idx - 1 + EXAMPLES.length) % EXAMPLES.length;
    render();
  });
  document.getElementById('rfNext').addEventListener('click', () => {
    idx = (idx + 1) % EXAMPLES.length;
    render();
  });

  render();
})();

/* ============================================================
   5. VAULT — client-side AES-GCM file encryption
   ============================================================ */
(function vault(){
  const MAGIC = new TextEncoder().encode('VAULT1');

  async function deriveKey(passphrase, salt){
    const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {name:'PBKDF2', salt, iterations:250000, hash:'SHA-256'},
      baseKey,
      {name:'AES-GCM', length:256},
      false,
      ['encrypt','decrypt']
    );
  }

  function concatBuffers(...parts){
    const total = parts.reduce((n,p) => n + p.byteLength, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for(const p of parts){ out.set(new Uint8Array(p), offset); offset += p.byteLength; }
    return out;
  }

  function download(bytes, filename){
    const blob = new Blob([bytes]);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
  }

  const encStatus = document.getElementById('encStatus');
  const decStatus = document.getElementById('decStatus');

  document.getElementById('encBtn').addEventListener('click', async () => {
    const fileInput = document.getElementById('encFileInput');
    const pass = document.getElementById('encPass').value;
    const file = fileInput.files[0];
    if(!file || !pass){ encStatus.textContent = 'Choose a file and enter a passphrase.'; encStatus.className='vault-status bad'; return; }
    encStatus.textContent = 'Deriving key and encrypting...'; encStatus.className = 'vault-status';
    try{
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveKey(pass, salt);
      const fileBuf = await file.arrayBuffer();
      const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM', iv}, key, fileBuf);

      const nameBytes = new TextEncoder().encode(file.name);
      const nameLen = new Uint8Array(2);
      new DataView(nameLen.buffer).setUint16(0, nameBytes.byteLength, false);

      const out = concatBuffers(MAGIC, salt, iv, nameLen, nameBytes, ciphertext);
      download(out, file.name + '.vault');
      encStatus.textContent = `✓ Encrypted (${(out.byteLength/1024).toFixed(1)} KB). Share the .vault file and passphrase separately.`;
      encStatus.className = 'vault-status ok';
    } catch(e){
      encStatus.textContent = 'Encryption failed: ' + e.message;
      encStatus.className = 'vault-status bad';
    }
  });

  document.getElementById('decBtn').addEventListener('click', async () => {
    const fileInput = document.getElementById('decFileInput');
    const pass = document.getElementById('decPass').value;
    const file = fileInput.files[0];
    if(!file || !pass){ decStatus.textContent = 'Choose a .vault file and enter the passphrase.'; decStatus.className='vault-status bad'; return; }
    decStatus.textContent = 'Reading and decrypting...'; decStatus.className = 'vault-status';
    try{
      const buf = new Uint8Array(await file.arrayBuffer());
      const magic = buf.slice(0,6);
      if(!magic.every((b,i) => b === MAGIC[i])) throw new Error('Not a recognized .vault file.');
      const salt = buf.slice(6,22);
      const iv = buf.slice(22,34);
      const nameLen = new DataView(buf.buffer, buf.byteOffset+34, 2).getUint16(0, false);
      const nameBytes = buf.slice(36, 36+nameLen);
      const filename = new TextDecoder().decode(nameBytes);
      const ciphertext = buf.slice(36+nameLen);

      const key = await deriveKey(pass, salt);
      const plain = await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, ciphertext);
      download(new Uint8Array(plain), filename);
      decStatus.textContent = `✓ Decrypted and downloaded as "${filename}".`;
      decStatus.className = 'vault-status ok';
    } catch(e){
      decStatus.textContent = 'Decryption failed — wrong passphrase, or the file is corrupted.';
      decStatus.className = 'vault-status bad';
    }
  });
})();

/* ============================================================
   6. SENTINEL — simulated intrusion-detection feed
   ============================================================ */
(function sentinel(){
  const btn = document.getElementById('sentinelToggle');
  const body = document.getElementById('sentinelBody');
  const eventsEl = document.getElementById('sentEvents');
  const alertsEl = document.getElementById('sentAlerts');

  const BAD_PORTS = [3389, 23, 4444, 6667, 31337];
  const COMMON_PORTS = [80, 443, 22, 53, 8080, 25, 110, 3306];
  let timer = null, running = false, events = 0, alerts = 0;
  let recentIps = [];

  function randIp(){
    const externalish = Math.random() < 0.4;
    if(externalish) return `${20+rand(200)}.${rand(255)}.${rand(255)}.${rand(255)}`;
    return `10.${rand(4)}.${rand(255)}.${rand(255)}`;
  }
  function rand(n){ return Math.floor(Math.random()*n); }
  function pick(arr){ return arr[rand(arr.length)]; }

  function makeEvent(){
    const ip = Math.random() < 0.25 && recentIps.length ? pick(recentIps) : randIp();
    recentIps.push(ip);
    if(recentIps.length > 8) recentIps.shift();

    const port = Math.random() < 0.12 ? pick(BAD_PORTS) : pick(COMMON_PORTS);
    const proto = Math.random() < 0.8 ? 'TCP' : 'UDP';
    const bytes = 200 + rand(48000);

    const burstCount = recentIps.filter(x => x === ip).length;
    let flag = '-';
    if(burstCount >= 4) flag = 'BURST';
    else if(BAD_PORTS.includes(port)) flag = 'SUSPICIOUS PORT';

    return {time:new Date().toISOString().slice(11,19), ip, port, proto, bytes, flag};
  }

  function renderEvent(ev){
    const tr = document.createElement('tr');
    if(ev.flag !== '-') tr.classList.add('flagged');
    tr.innerHTML = `<td>${ev.time}</td><td>${ev.ip}</td><td>${ev.port}</td><td>${ev.proto}</td><td>${ev.bytes.toLocaleString()}</td><td>${ev.flag}</td>`;
    body.prepend(tr);
    while(body.children.length > 40) body.removeChild(body.lastChild);
  }

  function tick(){
    const ev = makeEvent();
    events++;
    if(ev.flag !== '-') alerts++;
    eventsEl.textContent = events;
    alertsEl.textContent = alerts;
    renderEvent(ev);

    if(alerts >= 12) window.__setThreatLevel('critical');
    else if(alerts >= 5) window.__setThreatLevel('elevated');
  }

  btn.addEventListener('click', () => {
    running = !running;
    btn.textContent = running ? 'STOP FEED' : 'START FEED';
    if(running){ timer = setInterval(tick, 650); }
    else{ clearInterval(timer); }
  });
})();

/* ============================================================
   7. DRILL — cybersecurity & phishing quiz
   ============================================================ */
(function drill(){
  const QUESTIONS = [
    {q:'A coworker emails asking you to urgently wire funds and skip the usual approval steps. What should you do first?', o:['Comply quickly since they outrank you','Verify the request through a separate, known channel (phone call, in person)','Reply to the email asking for confirmation','Forward it to a personal account for safekeeping'], a:1, e:'Business email compromise relies on urgency and a single channel. Verify out-of-band before acting.'},
    {q:'Which URL is most likely to be a phishing attempt?', o:['https://www.bankname.com/login','https://bankname.com.secure-verify.ru/login','https://secure.bankname.com/login','https://bankname.com/login?ref=email'], a:1, e:'The real domain here is "secure-verify.ru" — "bankname.com" is just a misleading subdomain of it.'},
    {q:'What does multi-factor authentication (MFA) primarily protect against?', o:['Slow internet connections','An attacker who has only your password','Hardware failure','Phishing emails reaching your inbox'], a:1, e:'MFA adds a second proof of identity, so a stolen password alone usually isn\'t enough to log in.'},
    {q:'You receive an unexpected email with a ZIP attachment titled "Invoice_Overdue.zip". Best first move?', o:['Open it to see what it says','Forward it to IT/security or report it, without opening', 'Reply asking who sent it','Extract and run any executable inside'], a:1, e:'Unexpected attachments, especially compressed executables, are a classic malware delivery method.'},
    {q:'What is "credential stuffing"?', o:['Writing very long passwords','Using leaked username/password pairs from one breach to log into other sites','Storing passwords in a manager','Guessing PINs by brute force on an ATM'], a:1, e:'Because people reuse passwords, attackers replay breached credentials across many sites.'},
    {q:'Which practice most reduces damage from a single leaked password?', o:['Using a unique password per site', 'Choosing a longer username', 'Changing your password every day', 'Disabling autofill only'], a:0, e:'Unique passwords per site contain the blast radius of any one breach.'},
    {q:'A pop-up says "Your computer is infected — call this number now." This is most likely:', o:['A legitimate antivirus alert','A tech-support scam','A Windows Update notice','A firewall warning'], a:1, e:'Real security software doesn\'t ask you to call a phone number from a browser pop-up.'},
    {q:'What is the safest way to check if a link in an email is legitimate?', o:['Click it and see where it goes','Hover to preview the URL, or navigate to the site directly instead of clicking','Reply to the sender asking','Check if the email looks well designed'], a:1, e:'Hovering (or typing the known address yourself) avoids visiting a potentially malicious page.'},
    {q:'Why do attackers favor HTTPS on phishing sites now?', o:['HTTPS makes phishing illegal','A padlock icon can create false trust, even though HTTPS only encrypts the connection, not the intent','HTTPS sites load faster','Browsers block HTTP phishing automatically'], a:1, e:'HTTPS proves encryption in transit, not that the site itself is trustworthy.'},
    {q:'What is "vishing"?', o:['Video-based phishing','Voice-call phishing, e.g. a fake bank fraud-department call','A phishing attack via VPN','Phishing that targets vision-impaired users'], a:1, e:'Vishing uses phone calls, often spoofing caller ID, to extract information or push urgent action.'},
    {q:'Which of these is the strongest password, all else equal?', o:['Summer2024!','correct-horse-battery-staple-42','P@ssw0rd','Qwerty123'], a:1, e:'Length and unpredictability (a long, unusual passphrase) generally beat short complex-looking substitutions.'},
    {q:'What should a company do with a discovered "Critical" severity vulnerability in a customer-facing service?', o:['Log it and revisit next quarter','Prioritize patching or mitigation immediately, given exposure and impact','Wait for a customer complaint','Ignore it if no exploit is public yet'], a:1, e:'Critical, externally-exposed vulnerabilities carry the highest risk and should be triaged first.'},
    {q:'You get a text message claiming to be from a delivery company with a tracking link you didn\'t expect. This is an example of:', o:['Smishing (SMS phishing)','Spear phishing only','A CAPTCHA challenge','A firmware update'], a:0, e:'Smishing is phishing delivered via SMS text message, often abusing package-delivery anxiety.'},
    {q:'What is the main purpose of a password manager?', o:['To make passwords visible to your employer','To generate and store unique, complex passwords so you don\'t reuse or forget them','To speed up your internet connection','To replace the need for MFA entirely'], a:1, e:'Password managers remove the incentive to reuse weak passwords across sites.'},
    {q:'An intrusion detection system flags a burst of connections from one IP within seconds. What does this pattern typically suggest?', o:['A normal software update','Possible scanning, brute-force, or denial-of-service activity','A DNS misconfiguration','A scheduled backup job'], a:1, e:'Rapid repeated connections from a single source are a classic signature of automated attack tools.'},
  ];

  let idx = 0, score = 0, answered = false;
  const stage = document.getElementById('drillStage');
  const intro = document.getElementById('drillIntro');

  function renderQuestion(){
    answered = false;
    const item = QUESTIONS[idx];
    intro.textContent = `Question ${idx+1} of ${QUESTIONS.length} · score so far: ${score}`;
    stage.innerHTML = `
      <div class="q-card">
        <div class="q-card__num">Q${idx+1}</div>
        <p class="q-card__prompt">${item.q}</p>
        <div class="q-options">
          ${item.o.map((opt,i) => `<button class="q-option" data-i="${i}">${opt}</button>`).join('')}
        </div>
        <p class="q-explain" id="qExplain">${item.e}</p>
      </div>
    `;
    stage.querySelectorAll('.q-option').forEach(btn => {
      btn.addEventListener('click', () => {
        if(answered) return;
        answered = true;
        const chosen = Number(btn.dataset.i);
        stage.querySelectorAll('.q-option').forEach(b => {
          const i = Number(b.dataset.i);
          b.disabled = true;
          if(i === item.a) b.classList.add('correct');
          else if(i === chosen) b.classList.add('wrong');
        });
        if(chosen === item.a) score++;
        document.getElementById('qExplain').classList.add('show');
        setTimeout(() => {
          const nextBtn = document.createElement('button');
          nextBtn.className = 'btn btn--primary';
          nextBtn.style.marginTop = '16px';
          nextBtn.textContent = idx < QUESTIONS.length - 1 ? 'NEXT QUESTION →' : 'SEE RESULTS';
          nextBtn.addEventListener('click', () => {
            idx++;
            if(idx < QUESTIONS.length) renderQuestion();
            else renderResult();
          });
          stage.querySelector('.q-card').appendChild(nextBtn);
        }, 150);
      });
    });
  }

  function renderResult(){
    const pct = Math.round((score / QUESTIONS.length) * 100);
    let msg = 'Solid instincts — keep sharpening them.';
    if(pct === 100) msg = 'Perfect run. Analyst-grade instincts.';
    else if(pct >= 80) msg = 'Strong performance — you catch most of the red flags.';
    else if(pct < 50) msg = 'Worth another pass through modules 01–06 before you retry.';
    intro.textContent = 'Drill complete.';
    stage.innerHTML = `
      <div class="drill-result">
        <div class="drill-result__score">${score}/${QUESTIONS.length}</div>
        <div class="drill-result__msg">${msg}</div>
        <button class="btn btn--primary" style="margin-top:20px" id="drillRetry">RETRY DRILL</button>
      </div>
    `;
    document.getElementById('drillRetry').addEventListener('click', () => {
      idx = 0; score = 0; renderQuestion();
    });
  }

  renderQuestion();
})();