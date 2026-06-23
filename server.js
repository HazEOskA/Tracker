const express = require('express');
const { exec } = require('child_process');
const dns = require('dns');
const path = require('path');

const app = express();
const PORT = 3000;

// ip -> resolved hostname
const dnsCache = new Map();
let connectionStore = [];

function isPrivateIP(ip) {
  return (
    ip === '127.0.0.1' ||
    ip === '::1' ||
    ip === '0.0.0.0' ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip) ||
    ip.startsWith('169.254.') ||
    ip.startsWith('fe80:')
  );
}

function reverseDns(ip) {
  if (isPrivateIP(ip)) return Promise.resolve(ip);
  if (dnsCache.has(ip)) return Promise.resolve(dnsCache.get(ip));

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      dnsCache.set(ip, ip);
      resolve(ip);
    }, 2000);

    dns.reverse(ip, (err, hostnames) => {
      clearTimeout(timer);
      const result = (!err && hostnames && hostnames[0]) ? hostnames[0] : ip;
      dnsCache.set(ip, result);
      resolve(result);
    });
  });
}

function getProcessMap() {
  return new Promise((resolve) => {
    exec('tasklist /FO CSV /NH', { timeout: 10000 }, (err, stdout) => {
      if (err) return resolve({});
      const map = {};
      for (const line of stdout.split('\n')) {
        const m = line.match(/"([^"]+)","(\d+)"/);
        if (m) map[m[2]] = m[1].replace(/\.exe$/i, '');
      }
      resolve(map);
    });
  });
}

function parseNetstat() {
  return new Promise((resolve, reject) => {
    exec('netstat -ano', { timeout: 15000 }, (err, stdout) => {
      if (err) return reject(err);

      const rows = [];
      const timestamp = new Date().toISOString();

      for (const line of stdout.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('Active') || trimmed.startsWith('Proto')) continue;

        const parts = trimmed.split(/\s+/);
        if (parts.length < 4) continue;

        let proto, localAddr, foreignAddr, state, pid;

        if (parts[0] === 'TCP' && parts.length >= 5) {
          [proto, localAddr, foreignAddr, state, pid] = parts;
        } else if (parts[0] === 'UDP' && parts.length >= 4) {
          [proto, localAddr, foreignAddr, pid] = parts;
          state = 'STATELESS';
        } else {
          continue;
        }

        // Skip unconnected entries
        if (!foreignAddr || foreignAddr === '0.0.0.0:0' || foreignAddr === '*:*' || foreignAddr === '[::]:0') continue;

        let remoteIp, remotePort;
        if (foreignAddr.startsWith('[')) {
          // IPv6: [::1]:443
          const m = foreignAddr.match(/\[(.+)\]:(\d+)/);
          if (!m) continue;
          [, remoteIp, remotePort] = m;
        } else {
          const idx = foreignAddr.lastIndexOf(':');
          remoteIp = foreignAddr.slice(0, idx);
          remotePort = foreignAddr.slice(idx + 1);
        }

        rows.push({ proto, localAddr, remoteIp, remotePort, state, pid: pid ? pid.trim() : '?', timestamp });
      }

      resolve(rows);
    });
  });
}

async function refresh() {
  try {
    const [rows, processMap] = await Promise.all([parseNetstat(), getProcessMap()]);

    // Fire off DNS for all unique external IPs concurrently; cache absorbs repeats
    const uniqueIPs = [...new Set(rows.map(r => r.remoteIp))];
    await Promise.all(uniqueIPs.map(ip => reverseDns(ip)));

    connectionStore = rows.map(r => ({
      ...r,
      processName: processMap[r.pid] || `PID ${r.pid}`,
      domain: dnsCache.get(r.remoteIp) || r.remoteIp,
    }));
  } catch (err) {
    console.error('[NET-MONITOR] refresh error:', err.message);
  }
}

refresh();
setInterval(refresh, 3000);

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/connections', (_req, res) => {
  res.json({
    connections: connectionStore,
    updatedAt: new Date().toISOString(),
    count: connectionStore.length,
  });
});

app.listen(PORT, () => {
  console.log(`\x1b[32m[NET-MONITOR]\x1b[0m Dashboard → http://localhost:${PORT}`);
});
