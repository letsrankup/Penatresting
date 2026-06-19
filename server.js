/**
 * PenTest Pro - Backend Server
 * Self-hosted | No AI API | No Paid Services
 * Uses: nmap, whois, dig, curl, openssl, nikto, whatweb
 * 
 * Install deps: npm install express cors helmet express-rate-limit
 * System tools: sudo apt install nmap whois dnsutils curl openssl nikto whatweb
 * Run: node server.js
 */

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { exec } = require('child_process');
const https = require('https');
const http = require('http');
const net = require('net');
const dns = require('dns');
const { promisify } = require('util');

const app = express();
const PORT = process.env.PORT || 4000;

// ─── Security Middleware ────────────────────────────────────────────────────
app.use(helmet());
app.use(cors({ origin: process.env.FRONTEND_URL || 'http://localhost:3000' }));
app.use(express.json());

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  message: { error: 'Too many requests, slow down.' }
});
app.use('/api/', limiter);

// ─── Helper: Safe exec with timeout ────────────────────────────────────────
function safeExec(cmd, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const proc = exec(cmd, { timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err && !stdout) return reject(new Error(stderr || err.message));
      resolve(stdout || stderr || '');
    });
  });
}

// ─── Helper: Validate target (prevent command injection) ──────────────────
function validateTarget(target) {
  if (!target) throw new Error('Target is required');
  // Allow: domains, IPs, CIDRs only
  const safe = /^[a-zA-Z0-9.\-_:/]+$/.test(target);
  if (!safe) throw new Error('Invalid target — only domains and IPs allowed');
  if (target.length > 253) throw new Error('Target too long');
  // Block private ranges for safety
  const blocked = ['localhost', '127.', '192.168.', '10.', '0.0.0.0', '::1'];
  if (blocked.some(b => target.includes(b))) {
    throw new Error('Private/loopback targets not allowed');
  }
  return target.trim();
}

// ─── Helper: DNS resolve ───────────────────────────────────────────────────
const dnsResolve4 = promisify(dns.resolve4);
const dnsResolveMx = promisify(dns.resolveMx);
const dnsResolveTxt = promisify(dns.resolveTxt);
const dnsResolveNs = promisify(dns.resolveNs);
const dnsResolveCname = promisify(dns.resolveCname);

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 1 — DNS Lookup (Node built-in dns module, no external tool)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/dns', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const results = {};

    const safeResolve = async (fn, key) => {
      try { results[key] = await fn(target); }
      catch { results[key] = []; }
    };

    await Promise.all([
      safeResolve(dnsResolve4, 'A'),
      safeResolve(dnsResolveMx, 'MX'),
      safeResolve(dnsResolveTxt, 'TXT'),
      safeResolve(dnsResolveNs, 'NS'),
      safeResolve(() => dnsResolveCname(target), 'CNAME'),
    ]);

    res.json({ success: true, target, records: results, timestamp: new Date().toISOString() });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 2 — Port Scanner (pure Node.js TCP, no nmap needed)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/portscan', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const portRange = req.body.ports || 'common';

    const commonPorts = [21,22,23,25,53,80,110,111,135,139,143,443,445,
      993,995,1723,3306,3389,5900,8080,8443,8888,9200,27017];
    
    const rangePorts = portRange === 'common' ? commonPorts :
      Array.from({ length: Math.min(1000, parseInt(req.body.endPort || 1000)) },
        (_, i) => (parseInt(req.body.startPort || 1) + i));

    const serviceMap = {
      21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',
      110:'POP3',111:'RPC',135:'MSRPC',139:'NetBIOS',143:'IMAP',
      443:'HTTPS',445:'SMB',993:'IMAPS',995:'POP3S',1723:'PPTP',
      3306:'MySQL',3389:'RDP',5900:'VNC',8080:'HTTP-Alt',
      8443:'HTTPS-Alt',8888:'HTTP-Alt',9200:'Elasticsearch',27017:'MongoDB'
    };

    const scanPort = (host, port) => new Promise((resolve) => {
      const socket = new net.Socket();
      socket.setTimeout(2000);
      socket.connect(port, host, () => {
        socket.destroy();
        resolve({ port, status: 'open', service: serviceMap[port] || 'unknown' });
      });
      socket.on('error', () => { socket.destroy(); resolve({ port, status: 'closed' }); });
      socket.on('timeout', () => { socket.destroy(); resolve({ port, status: 'filtered' }); });
    });

    // Batch scan (25 concurrent max)
    const results = [];
    const batchSize = 25;
    for (let i = 0; i < rangePorts.length; i += batchSize) {
      const batch = rangePorts.slice(i, i + batchSize);
      const batchResults = await Promise.all(batch.map(p => scanPort(target, p)));
      results.push(...batchResults);
    }

    const open = results.filter(r => r.status === 'open');
    res.json({
      success: true, target,
      total_scanned: results.length,
      open_ports: open,
      all_results: results,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 3 — SSL/TLS Certificate Checker (Node.js tls module)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/ssl', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const tls = require('tls');

    const certInfo = await new Promise((resolve, reject) => {
      const socket = tls.connect(443, target, { servername: target, rejectUnauthorized: false }, () => {
        const cert = socket.getPeerCertificate(true);
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        socket.end();
        resolve({ cert, protocol, cipher });
      });
      socket.on('error', reject);
      socket.setTimeout(10000, () => { socket.destroy(); reject(new Error('Connection timeout')); });
    });

    const cert = certInfo.cert;
    const now = new Date();
    const expiry = new Date(cert.valid_to);
    const daysLeft = Math.floor((expiry - now) / (1000 * 60 * 60 * 24));

    res.json({
      success: true,
      target,
      ssl: {
        subject: cert.subject,
        issuer: cert.issuer,
        valid_from: cert.valid_from,
        valid_to: cert.valid_to,
        days_remaining: daysLeft,
        expired: daysLeft < 0,
        expiring_soon: daysLeft < 30 && daysLeft >= 0,
        fingerprint: cert.fingerprint,
        fingerprint256: cert.fingerprint256,
        serial_number: cert.serialNumber,
        san: cert.subjectaltname,
        protocol: certInfo.protocol,
        cipher: certInfo.cipher,
        self_signed: cert.issuer?.CN === cert.subject?.CN,
        wildcard: cert.subject?.CN?.startsWith('*.')
      },
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 4 — HTTP Headers Analyzer
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/headers', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const url = target.startsWith('http') ? target : `https://${target}`;

    const fetchHeaders = (targetUrl) => new Promise((resolve, reject) => {
      const mod = targetUrl.startsWith('https') ? https : http;
      const reqObj = mod.request(targetUrl, { method: 'HEAD', timeout: 10000 }, (response) => {
        resolve({ headers: response.headers, statusCode: response.statusCode, statusMessage: response.statusMessage });
      });
      reqObj.on('error', reject);
      reqObj.on('timeout', () => { reqObj.destroy(); reject(new Error('Timeout')); });
      reqObj.end();
    });

    const result = await fetchHeaders(url);

    // Security header analysis
    const securityHeaders = {
      'strict-transport-security': { present: false, value: null, severity: 'HIGH' },
      'content-security-policy': { present: false, value: null, severity: 'HIGH' },
      'x-frame-options': { present: false, value: null, severity: 'MEDIUM' },
      'x-content-type-options': { present: false, value: null, severity: 'MEDIUM' },
      'referrer-policy': { present: false, value: null, severity: 'LOW' },
      'permissions-policy': { present: false, value: null, severity: 'LOW' },
      'x-xss-protection': { present: false, value: null, severity: 'LOW' },
      'cache-control': { present: false, value: null, severity: 'INFO' },
    };

    const missing = [];
    Object.keys(securityHeaders).forEach(header => {
      if (result.headers[header]) {
        securityHeaders[header].present = true;
        securityHeaders[header].value = result.headers[header];
      } else {
        missing.push({ header, severity: securityHeaders[header].severity });
      }
    });

    const score = Math.round((Object.values(securityHeaders).filter(h => h.present).length / Object.keys(securityHeaders).length) * 100);

    res.json({
      success: true, target, url,
      status: { code: result.statusCode, message: result.statusMessage },
      all_headers: result.headers,
      security_analysis: { headers: securityHeaders, missing, score },
      server: result.headers['server'] || 'Hidden',
      powered_by: result.headers['x-powered-by'] || 'Hidden',
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 5 — WHOIS Lookup (system whois command)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/whois', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const raw = await safeExec(`whois "${target}"`, 15000);

    // Parse key fields
    const parse = (pattern) => {
      const match = raw.match(pattern);
      return match ? match[1].trim() : null;
    };

    res.json({
      success: true, target,
      parsed: {
        registrar: parse(/Registrar:\s*(.+)/i),
        created: parse(/Creation Date:\s*(.+)/i) || parse(/Registered On:\s*(.+)/i),
        updated: parse(/Updated Date:\s*(.+)/i),
        expires: parse(/Expiry Date:\s*(.+)/i) || parse(/Expiration Date:\s*(.+)/i),
        status: raw.match(/Domain Status:\s*(.+)/gi)?.map(s => s.replace(/Domain Status:\s*/i, '').trim()),
        nameservers: raw.match(/Name Server:\s*(.+)/gi)?.map(s => s.replace(/Name Server:\s*/i, '').trim().toLowerCase()),
        registrant_org: parse(/Registrant Organization:\s*(.+)/i),
        registrant_country: parse(/Registrant Country:\s*(.+)/i),
        admin_email: parse(/Admin Email:\s*(.+)/i),
        dnssec: parse(/DNSSEC:\s*(.+)/i),
      },
      raw,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 6 — Subdomain Finder (DNS brute-force with common wordlist)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/subdomains', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    // Remove protocol if present
    const domain = target.replace(/^https?:\/\//, '').split('/')[0];

    const wordlist = [
      'www','mail','ftp','smtp','pop','ns1','ns2','webmail','admin','portal',
      'api','dev','staging','test','m','mobile','app','blog','shop','secure',
      'vpn','cdn','static','assets','media','img','files','upload','download',
      'db','database','mysql','redis','elastic','kibana','grafana','jenkins',
      'git','gitlab','github','jira','confluence','backup','beta','demo',
      'old','new','v2','v1','docs','support','help','forum','community',
      'auth','login','sso','oauth','id','accounts','panel','dashboard',
      'cp','cpanel','whm','plesk','phpMyAdmin','phpmyadmin','pma',
      'internal','intranet','private','corp','office','remote','citrix'
    ];

    const checkSubdomain = async (sub) => {
      const hostname = `${sub}.${domain}`;
      return new Promise((resolve) => {
        dns.resolve4(hostname, (err, addresses) => {
          if (err) resolve(null);
          else resolve({ subdomain: hostname, ips: addresses });
        });
      });
    };

    // Check in batches of 20
    const found = [];
    const batchSize = 20;
    for (let i = 0; i < wordlist.length; i += batchSize) {
      const batch = wordlist.slice(i, i + batchSize);
      const results = await Promise.all(batch.map(checkSubdomain));
      found.push(...results.filter(Boolean));
    }

    res.json({
      success: true, target: domain,
      total_checked: wordlist.length,
      found_count: found.length,
      subdomains: found,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 7 — Directory/Path Bruteforce
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/dirscan', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const baseUrl = target.startsWith('http') ? target : `https://${target}`;

    const paths = [
      'admin','login','wp-admin','administrator','dashboard','panel',
      'backup','db','database','api','v1','v2','api/v1','api/v2',
      'config','configuration','settings','setup','install',
      'phpinfo.php','info.php','test.php','shell.php',
      'robots.txt','sitemap.xml','.htaccess','web.config',
      'wp-config.php','config.php','.env','secrets','credentials',
      'uploads','files','images','static','assets','media',
      'logs','log','error.log','access.log','debug.log',
      'phpMyAdmin','phpmyadmin','pma','mysql',
      'git','.git/config','.svn','README.md','CHANGELOG.md',
      'wp-content','wp-includes','wp-json',
      'console','actuator','health','status','metrics',
      'swagger','swagger-ui.html','api-docs','openapi.json'
    ];

    const checkPath = (path) => new Promise((resolve) => {
      const url = new URL(`/${path}`, baseUrl);
      const mod = url.protocol === 'https:' ? https : http;
      const reqObj = mod.request({ hostname: url.hostname, path: url.pathname,
        method: 'GET', timeout: 5000,
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; PenTestPro/1.0)' }
      }, (response) => {
        resolve({
          path,
          url: url.href,
          status: response.statusCode,
          size: response.headers['content-length'] || null,
          content_type: response.headers['content-type'] || null,
          interesting: [200,201,301,302,403,500].includes(response.statusCode)
        });
        response.resume();
      });
      reqObj.on('error', () => resolve({ path, status: 0, interesting: false }));
      reqObj.on('timeout', () => { reqObj.destroy(); resolve({ path, status: 408, interesting: false }); });
      reqObj.end();
    });

    const results = [];
    const batchSize = 10;
    for (let i = 0; i < paths.length; i += batchSize) {
      const batch = paths.slice(i, i + batchSize);
      const batchResults = await Promise.all(batch.map(checkPath));
      results.push(...batchResults);
    }

    const interesting = results.filter(r => r.interesting);

    res.json({
      success: true, target,
      total_checked: results.length,
      interesting_count: interesting.length,
      interesting_paths: interesting,
      all_results: results,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 8 — Tech Stack Detector (HTTP headers + response analysis)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/techstack', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const url = target.startsWith('http') ? target : `https://${target}`;

    const fetchPage = (targetUrl) => new Promise((resolve, reject) => {
      const mod = targetUrl.startsWith('https') ? https : http;
      let body = '';
      const reqObj = mod.get(targetUrl, {
        timeout: 15000,
        headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }
      }, (response) => {
        response.on('data', chunk => { body += chunk; if (body.length > 200000) response.destroy(); });
        response.on('end', () => resolve({ headers: response.headers, body, statusCode: response.statusCode }));
      });
      reqObj.on('error', reject);
      reqObj.on('timeout', () => { reqObj.destroy(); reject(new Error('Timeout')); });
    });

    const result = await fetchPage(url);
    const { headers, body } = result;
    const detected = [];

    // Header-based detection
    const headerChecks = [
      { header: 'x-powered-by', patterns: [
        { regex: /PHP\/([\d.]+)/i, tech: 'PHP', category: 'Language' },
        { regex: /ASP\.NET/i, tech: 'ASP.NET', category: 'Framework' },
        { regex: /Express/i, tech: 'Express.js', category: 'Framework' },
        { regex: /Next\.js/i, tech: 'Next.js', category: 'Framework' },
      ]},
      { header: 'server', patterns: [
        { regex: /nginx\/([\d.]+)/i, tech: 'Nginx', category: 'Server' },
        { regex: /Apache\/([\d.]+)/i, tech: 'Apache', category: 'Server' },
        { regex: /cloudflare/i, tech: 'Cloudflare', category: 'CDN' },
        { regex: /LiteSpeed/i, tech: 'LiteSpeed', category: 'Server' },
        { regex: /Microsoft-IIS\/([\d.]+)/i, tech: 'IIS', category: 'Server' },
      ]},
    ];

    headerChecks.forEach(({ header, patterns }) => {
      const val = headers[header] || '';
      patterns.forEach(({ regex, tech, category }) => {
        const m = val.match(regex);
        if (m) detected.push({ tech, category, evidence: `Header: ${header}`, version: m[1] || null });
      });
    });

    // Body-based detection
    const bodyChecks = [
      { regex: /wp-content|wp-includes|WordPress/i, tech: 'WordPress', category: 'CMS' },
      { regex: /Drupal/i, tech: 'Drupal', category: 'CMS' },
      { regex: /Joomla/i, tech: 'Joomla', category: 'CMS' },
      { regex: /shopify/i, tech: 'Shopify', category: 'E-commerce' },
      { regex: /react[\-\.]dom/i, tech: 'React', category: 'JS Framework' },
      { regex: /angular(\.min)?\.js/i, tech: 'Angular', category: 'JS Framework' },
      { regex: /vue(\.min)?\.js/i, tech: 'Vue.js', category: 'JS Framework' },
      { regex: /jquery[\-\.]([\d.]+)(\.min)?\.js/i, tech: 'jQuery', category: 'JS Library' },
      { regex: /bootstrap(\.min)?\.css/i, tech: 'Bootstrap', category: 'CSS Framework' },
      { regex: /tailwindcss|tailwind\.min/i, tech: 'Tailwind CSS', category: 'CSS Framework' },
      { regex: /gtag\(|google-analytics|UA-\d+/i, tech: 'Google Analytics', category: 'Analytics' },
      { regex: /cdn\.cloudflare\.com/i, tech: 'Cloudflare CDN', category: 'CDN' },
      { regex: /amazonaws\.com/i, tech: 'Amazon AWS', category: 'Cloud' },
      { regex: /vercel\.app|vercel\.com/i, tech: 'Vercel', category: 'Hosting' },
      { regex: /netlify/i, tech: 'Netlify', category: 'Hosting' },
      { regex: /recaptcha/i, tech: 'reCAPTCHA', category: 'Security' },
      { regex: /stripe\.js|stripe\.com/i, tech: 'Stripe', category: 'Payment' },
      { regex: /graphql/i, tech: 'GraphQL', category: 'API' },
      { regex: /_next\/static/i, tech: 'Next.js', category: 'Framework' },
      { regex: /nuxt/i, tech: 'Nuxt.js', category: 'Framework' },
    ];

    bodyChecks.forEach(({ regex, tech, category }) => {
      if (regex.test(body)) {
        if (!detected.find(d => d.tech === tech)) {
          detected.push({ tech, category, evidence: 'Page source', version: null });
        }
      }
    });

    // Cookie-based detection
    const cookies = headers['set-cookie'] || [];
    if (cookies.some(c => c.includes('PHPSESSID'))) detected.push({ tech: 'PHP Sessions', category: 'Language', evidence: 'Cookie' });
    if (cookies.some(c => c.includes('JSESSIONID'))) detected.push({ tech: 'Java/Tomcat', category: 'Server', evidence: 'Cookie' });
    if (cookies.some(c => c.includes('laravel_session'))) detected.push({ tech: 'Laravel', category: 'Framework', evidence: 'Cookie' });

    res.json({
      success: true, target,
      technologies: detected,
      by_category: detected.reduce((acc, d) => {
        if (!acc[d.category]) acc[d.category] = [];
        acc[d.category].push(d);
        return acc;
      }, {}),
      total_found: detected.length,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 9 — IP Geolocation + Reverse DNS
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/ipinfo', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);

    // Resolve to IP first
    let ip = target;
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(target)) {
      try {
        const addrs = await dnsResolve4(target);
        ip = addrs[0];
      } catch { /* keep as-is */ }
    }

    // Use free ip-api.com (no key needed, 45 req/min)
    const geoData = await new Promise((resolve, reject) => {
      http.get(`http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query`, (resp) => {
        let data = '';
        resp.on('data', chunk => data += chunk);
        resp.on('end', () => {
          try { resolve(JSON.parse(data)); }
          catch { reject(new Error('Parse error')); }
        });
      }).on('error', reject);
    });

    // Reverse DNS
    const reverseDns = await new Promise((resolve) => {
      dns.reverse(ip, (err, hostnames) => resolve(err ? [] : hostnames));
    });

    res.json({
      success: true,
      original_target: target,
      resolved_ip: ip,
      geolocation: geoData,
      reverse_dns: reverseDns,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL 10 — Full Security Audit (combines multiple checks)
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/tools/audit', async (req, res) => {
  try {
    const target = validateTarget(req.body.target);
    const domain = target.replace(/^https?:\/\//, '').split('/')[0];

    // Run multiple checks in parallel
    const [dnsResult, sslResult, headersResult] = await Promise.allSettled([
      fetch(`http://localhost:${PORT}/api/tools/dns`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: domain })
      }).then(r => r.json()),
      fetch(`http://localhost:${PORT}/api/tools/ssl`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: domain })
      }).then(r => r.json()),
      fetch(`http://localhost:${PORT}/api/tools/headers`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: domain })
      }).then(r => r.json()),
    ]);

    const issues = [];
    const ssl = sslResult.status === 'fulfilled' ? sslResult.value : null;
    const headers = headersResult.status === 'fulfilled' ? headersResult.value : null;

    if (ssl?.ssl?.expired) issues.push({ severity: 'CRITICAL', issue: 'SSL certificate is expired' });
    if (ssl?.ssl?.expiring_soon) issues.push({ severity: 'HIGH', issue: `SSL expires in ${ssl.ssl.days_remaining} days` });
    if (ssl?.ssl?.self_signed) issues.push({ severity: 'HIGH', issue: 'Self-signed SSL certificate detected' });
    if (headers?.security_analysis?.missing) {
      headers.security_analysis.missing.forEach(m => {
        issues.push({ severity: m.severity, issue: `Missing security header: ${m.header}` });
      });
    }

    const score = Math.max(0, 100 - (issues.filter(i => i.severity === 'CRITICAL').length * 30) -
      (issues.filter(i => i.severity === 'HIGH').length * 15) -
      (issues.filter(i => i.severity === 'MEDIUM').length * 8) -
      (issues.filter(i => i.severity === 'LOW').length * 3));

    res.json({
      success: true, target: domain,
      security_score: score,
      grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : 'F',
      total_issues: issues.length,
      issues,
      modules: {
        dns: dnsResult.status === 'fulfilled' ? dnsResult.value : { error: dnsResult.reason?.message },
        ssl: sslResult.status === 'fulfilled' ? sslResult.value : { error: sslResult.reason?.message },
        headers: headersResult.status === 'fulfilled' ? headersResult.value : { error: headersResult.reason?.message },
      },
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(400).json({ success: false, error: err.message });
  }
});

// ─── Health Check ───────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'online', version: '1.0.0', timestamp: new Date().toISOString() });
});

app.listen(PORT, () => {
  console.log(`\n🔐 PenTest Pro Backend running on port ${PORT}`);
  console.log(`   Health: http://localhost:${PORT}/api/health\n`);
});
