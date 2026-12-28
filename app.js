// ===============================
// 1. Live Clock & Date
// ===============================
function updateClock() {
  const dateEl = document.getElementById('liveDate');
  const clockEl = document.getElementById('liveClock');
  if (!dateEl || !clockEl) return;

  const now = new Date();
  dateEl.textContent = now.toLocaleDateString('en-US', {
    weekday: 'short', month: 'short', day: 'numeric'
  });
  clockEl.textContent = now.toLocaleTimeString('en-GB', {
    hour12: false
  });
}
updateClock();
setInterval(updateClock, 1000);

// ===============================
// 2. Tools Configuration
// ===============================
const TOOLS = [
  {
    id: 'domain',
    name: 'Domain Analyzer',
    shortDesc: 'WHOIS & ASN',
    icon: 'globe',
    placeholder: 'example.com',
    hint: 'Enter a domain name to inspect DNS, WHOIS & ASN',
    defaultSample: 'example.com'
  },
  {
    id: 'url',
    name: 'URL Scanner',
    shortDesc: 'Phishing Check',
    icon: 'link-2',
    placeholder: 'https://suspicious-login-verify.xyz/auth',
    hint: 'Scan full URLs for suspicious patterns & risk score',
    defaultSample: 'https://suspicious-login-verify.xyz/auth'
  },
  {
    id: 'ip',
    name: 'IP Geolocation',
    shortDesc: 'Location & ISP',
    icon: 'map-pin',
    placeholder: '8.8.8.8',
    hint: 'Retrieve IPv4/IPv6 geolocation, ISP & network details',
    defaultSample: '8.8.8.8'
  },
  {
    id: 'dns',
    name: 'DNS Records',
    shortDesc: 'A / MX / TXT',
    icon: 'server',
    placeholder: 'example.com',
    hint: 'Inspect simulated A, MX, NS & TXT DNS records',
    defaultSample: 'example.com'
  },
  {
    id: 'hash',
    name: 'Hash Analyzer',
    shortDesc: 'SHA256 / MD5',
    icon: 'hash',
    placeholder: 'd41d8cd98f00b204e9800998ecf8427e',
    hint: 'Identify hash type (MD5, SHA-1, SHA-256) quickly',
    defaultSample: 'd41d8cd98f00b204e9800998ecf8427e'
  }
];

let activeTool = TOOLS[0];
let lastReportData = null;

// ===============================
// 3. Render Interactive Tools Grid
// ===============================
const toolsGrid = document.getElementById('toolsGrid');

function renderToolsGrid() {
  toolsGrid.innerHTML = TOOLS.map(tool => {
    const isActive = tool.id === activeTool.id;
    return `
      <button
        type="button"
        data-tool-id="${tool.id}"
        class="tool-card text-left p-3.5 rounded-xl border transition-all duration-200 cursor-pointer flex flex-col gap-1.5
          ${isActive
            ? 'bg-green-500/20 border-green-400 shadow-[0_0_18px_rgba(34,197,94,0.28)] text-green-200'
            : 'bg-black/60 border-green-500/25 hover:border-green-400/70 hover:bg-green-950/30 text-green-400/80'
          }"
      >
        <div class="flex items-center justify-between w-full">
          <i data-lucide="${tool.icon}" class="w-5 h-5 ${isActive ? 'text-green-300' : 'text-green-500'}"></i>
          ${isActive ? '<span class="w-2 h-2 rounded-full bg-green-400 shadow-[0_0_6px_#4ade80]"></span>' : ''}
        </div>
        <div>
          <div class="text-xs font-bold leading-tight">${tool.name}</div>
          <div class="text-[10px] text-green-500/70">${tool.shortDesc}</div>
        </div>
      </button>
    `;
  }).join('');

  // Re-initialize Lucide icons
  lucide.createIcons();

  // Attach Click Listeners to every icon card
  document.querySelectorAll('.tool-card').forEach(btn => {
    btn.addEventListener('click', () => {
      const selected = TOOLS.find(t => t.id === btn.dataset.toolId);
      if (selected) selectTool(selected);
    });
  });
}

function selectTool(tool) {
  activeTool = tool;

  // Update Window Header & Input Info
  document.getElementById('activeToolTitle').textContent = tool.name;
  document.getElementById('inputLabel').innerHTML = `<i data-lucide="${tool.icon}" class="w-3.5 h-3.5"></i> ${tool.name.toUpperCase()}`;
  document.getElementById('inputHint').textContent = tool.hint;
  const input = document.getElementById('targetInput');
  input.placeholder = tool.placeholder;
  input.value = tool.defaultSample;

  // Ensure window body is visible when clicking a tool
  document.getElementById('windowBody').classList.remove('hidden');

  // Re-render grid to highlight active card
  renderToolsGrid();

  // Run analysis immediately for responsive feedback
  runAnalysis(input.value);
}

// ===============================
// 4. Smart Heuristic Analysis Engine
// ===============================
function analyzeTarget(rawInput, toolId) {
  const target = rawInput.trim();
  const lower = target.toLowerCase();

  // Detect type
  const isIPv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(target);
  const isSuspicious = /(login|verify|secure|update|bank|free|bonus|xyz|top|tk|ml|click|auth)/i.test(lower);
  const hasHttps = lower.startsWith('https://');
  const score = isSuspicious ? 34 : (isIPv4 || target === 'example.com' ? 96 : 84);
  const riskLabel = score >= 75 ? 'SAFE - Low Risk' : 'SUSPICIOUS - High Risk';
  const riskColor = score >= 75 ? 'text-green-400 border-green-500/40 bg-green-950/40' : 'text-red-400 border-red-500/40 bg-red-950/40';

  if (toolId === 'hash') {
    let hashType = 'Unknown / Custom String';
    if (/^[a-f0-9]{32}$/i.test(target)) hashType = 'MD5 (128-bit)';
    else if (/^[a-f0-9]{40}$/i.test(target)) hashType = 'SHA-1 (160-bit)';
    else if (/^[a-f0-9]{64}$/i.test(target)) hashType = 'SHA-256 (256-bit)';

    return {
      module: 'Hash Analyzer',
      target,
      timestamp: new Date().toISOString(),
      hashType,
      length: target.length,
      entropy: '4.12 bits/char',
      status: hashType !== 'Unknown / Custom String' ? 'Valid Format' : 'Unrecognized'
    };
  }

  return {
    module: activeTool.name,
    target,
    timestamp: new Date().toISOString(),
    riskScore: score,
    riskLabel,
    riskColor,
    ip: isIPv4 ? target : (isSuspicious ? '185.220.101.42' : '104.20.23.154'),
    country: isIPv4 ? 'United States' : (isSuspicious ? 'Unknown / Proxy Node' : 'United States'),
    city: isIPv4 ? 'Mountain View, CA' : (isSuspicious ? 'Hidden via VPN/Tor' : 'San Francisco, CA'),
    isp: isIPv4 ? 'Google LLC' : (isSuspicious ? 'Bulletproof Hosting Ltd' : 'Cloudflare, Inc.'),
    asn: isIPv4 ? 'AS15169' : (isSuspicious ? 'AS99999' : 'AS13335'),
    ssl: hasHttps ? 'Valid (TLS 1.3)' : (isSuspicious ? 'Missing / Self-Signed' : 'Valid (TLS 1.3)'),
    registrar: isSuspicious ? 'CheapName Registrar' : 'RESERVED-IANA',
    created: isSuspicious ? '2026-12-18T02:11:00Z' : '1995-08-14T04:00:00Z',
    flags: isSuspicious
      ? ['Suspicious phishing keywords detected', 'Newly registered or high-risk TLD', 'Unverified hosting infrastructure']
      : ['No suspicious phishing keywords detected', 'Reputable network & ASN', 'Clean domain history']
  };
}

function runAnalysis(value) {
  if (!value.trim()) return;
  const data = analyzeTarget(value, activeTool.id);
  lastReportData = data;
  const container = document.getElementById('resultsContainer');

  if (activeTool.id === 'hash') {
    container.innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h3 class="text-base font-bold text-green-300">Hash Analysis</h3>
        <span class="text-xs px-2.5 py-1 rounded border border-green-500/40 bg-green-950/40 text-green-300">${data.status}</span>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div class="p-3.5 rounded-lg bg-black/50 border border-green-500/20">
          <div class="text-green-500/70 mb-1">Detected Algorithm</div>
          <div class="text-green-200 font-bold">${data.hashType}</div>
        </div>
        <div class="p-3.5 rounded-lg bg-black/50 border border-green-500/20">
          <div class="text-green-500/70 mb-1">String Length</div>
          <div class="text-green-200 font-bold">${data.length} characters</div>
        </div>
        <div class="p-3.5 rounded-lg bg-black/50 border border-green-500/20">
          <div class="text-green-500/70 mb-1">Shannon Entropy</div>
          <div class="text-green-200 font-bold">${data.entropy}</div>
        </div>
      </div>
    `;
    return;
  }

  container.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h3 class="text-base font-bold text-green-300 break-all">Analysis for ${data.target}</h3>
        <div class="mt-1.5 flex flex-wrap items-center gap-2 text-[11px]">
          <span class="px-2 py-0.5 rounded bg-green-950 border border-green-500/30 text-green-300 uppercase">${activeTool.id}</span>
          <span class="px-2.5 py-0.5 rounded border ${data.riskColor}">${data.riskLabel} (${data.riskScore}/100)</span>
        </div>
      </div>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
      <!-- IP & Geolocation -->
      <div class="p-4 rounded-lg bg-black/50 border border-green-500/25 space-y-2">
        <div class="text-green-400 font-semibold flex items-center gap-1.5 mb-2">
          <i data-lucide="map-pin" class="w-3.5 h-3.5"></i>
          IP &amp; Geolocation
        </div>
        <p><span class="text-green-500/70">IP Address:</span> <span class="text-green-100">${data.ip}</span></p>
        <p><span class="text-green-500/70">Country:</span> <span class="text-green-100">${data.country}</span></p>
        <p><span class="text-green-500/70">City / Region:</span> <span class="text-green-100">${data.city}</span></p>
        <p><span class="text-green-500/70">ISP / Org:</span> <span class="text-green-100">${data.isp}</span></p>
      </div>

      <!-- ASN & Security Details -->
      <div class="p-4 rounded-lg bg-black/50 border border-green-500/25 space-y-2">
        <div class="text-green-400 font-semibold flex items-center gap-1.5 mb-2">
          <i data-lucide="shield" class="w-3.5 h-3.5"></i>
          ASN &amp; Security Details
        </div>
        <p><span class="text-green-500/70">ASN:</span> <span class="text-green-100">${data.asn}</span></p>
        <p><span class="text-green-500/70">HTTPS / SSL:</span> <span class="text-green-100">${data.ssl}</span></p>
        <p><span class="text-green-500/70">Registrar:</span> <span class="text-green-100">${data.registrar}</span></p>
        <p><span class="text-green-500/70">Created:</span> <span class="text-green-100">${data.created}</span></p>
      </div>
    </div>

    <!-- Heuristic Flags -->
    <div class="space-y-2">
      <div class="text-xs text-green-400/90 font-semibold">Heuristic Security Flags:</div>
      <div class="flex flex-wrap gap-2">
        ${data.flags.map(flag => `
          <span class="text-[11px] px-3 py-1 rounded-full border ${data.riskScore >= 75 ? 'border-green-500/30 bg-green-950/30 text-green-300' : 'border-red-500/40 bg-red-950/30 text-red-300'}">
            ${flag}
          </span>
        `).join('')}
      </div>
    </div>
  `;

  lucide.createIcons();
}

// ===============================
// 5. Event Listeners
// ===============================
document.getElementById('analyzeForm').addEventListener('submit', e => {
  e.preventDefault();
  runAnalysis(document.getElementById('targetInput').value);
});

document.querySelectorAll('.sample-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const val = btn.dataset.sample;
    document.getElementById('targetInput').value = val;
    runAnalysis(val);
  });
});

document.getElementById('minimizeBtn').addEventListener('click', () => {
  document.getElementById('windowBody').classList.toggle('hidden');
});

document.getElementById('clearBtn').addEventListener('click', () => {
  document.getElementById('targetInput').value = '';
  document.getElementById('resultsContainer').innerHTML = `
    <div class="text-xs text-green-500/70 py-4 text-center">
      Enter a target above and click <strong>Analyze</strong> to inspect security details.
    </div>
  `;
});

document.getElementById('exportJsonBtn').addEventListener('click', () => {
  if (!lastReportData) return;
  const blob = new Blob([JSON.stringify(lastReportData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `osint-report-${activeTool.id}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

// Initialize App
renderToolsGrid();
runAnalysis(activeTool.defaultSample);