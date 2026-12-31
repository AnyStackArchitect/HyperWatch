// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {provenHealth} from './health.mjs';

const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
  '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'
}[c]));

const text = value => value == null || value === '' ? 'Unknown' : String(value);

const hasNumericValue = value => value != null && value !== '' && Number.isFinite(Number(value));

const bytes = value => {
  if (!hasNumericValue(value)) return 'Unknown';
  const n = Number(value);
  if (n < 0) return 'Unknown';
  if (n === 0) return '0 B';
  const units = ['B','KB','MB','GB','TB','PB'];
  const index = Math.min(Math.floor(Math.log(Math.abs(n)) / Math.log(1024)), units.length - 1);
  const scaled = n / 1024 ** index;
  return `${scaled.toFixed(index < 3 ? 0 : 1)} ${units[index]}`;
};

const percent = value => {
  if (!hasNumericValue(value)) return 'Unknown';
  const n = Number(value);
  return n >= 0 && n <= 100 ? `${n.toFixed(1)}%` : 'Unknown';
};
const number = (value, suffix = '') => {
  if (!hasNumericValue(value)) return 'Unknown';
  const n = Number(value);
  return n >= 0 ? `${n.toFixed(1)}${suffix}` : 'Unknown';
};
const when = value => {
  if (!value) return 'Unknown';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString('en-US', {dateStyle:'medium', timeStyle:'short', timeZone:'UTC'}) + ' UTC' : 'Unknown';
};
const duration = seconds => {
  if (!hasNumericValue(seconds) || Number(seconds) < 0) return 'Unknown';
  const value = Math.floor(Number(seconds));
  const days = Math.floor(value / 86400);
  const hours = Math.floor((value % 86400) / 3600);
  const mins = Math.floor((value % 3600) / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${mins}m`;
  return `${mins}m`;
};

const alertTargetType = (alert, snapshot = null) => String(
  alert?.targetType ||
  (alert?.resourceKind === 'standalone' ? 'standalone' : '') ||
  snapshot?.targetType ||
  'cluster'
).toLowerCase();

function findContext(snapshot, alert) {
  if (!snapshot) return [];
  const category = String(alert.category || '').toLowerCase();
  const resource = String(alert.resource || '');
  const isStandalone = alertTargetType(alert, snapshot) === 'standalone';

  if (['storage','capacity'].includes(category)) {
    const csv = (snapshot.csvs || []).find(item => item.name === resource);
    if (!csv) return [];
    const vmCount = (snapshot.vms || []).filter(vm => vm.csv === csv.name).length;
    const affectedVms = snapshot.vmInventory?.complete === false
      ? `${vmCount} detailed; clustered VM inventory incomplete`
      : String(vmCount);
    const confidence = String(csv.forecastConfidence || '').toLowerCase();
    const incompleteHistory = csv.forecastSampling?.incompleteHistory === true;
    const growthKnown = !incompleteHistory && hasNumericValue(csv.growthBytesPerDay) && Number(csv.growthBytesPerDay) >= 0;
    const growth = !growthKnown ? 'Trend unavailable' : Number(csv.growthBytesPerDay) > 0 ? `${bytes(csv.growthBytesPerDay)}/day` : 'Stable';
    let projected = 'Trend unavailable';
    if (!incompleteHistory && hasNumericValue(csv.projectedFullDays) && Number(csv.projectedFullDays) >= 0) {
      projected = `${Math.ceil(Number(csv.projectedFullDays))} days`;
    } else if (!incompleteHistory && confidence === 'insufficient') {
      projected = 'Forecast needs more history';
    } else if (!incompleteHistory && confidence === 'low') {
      projected = 'Forecast withheld (low confidence)';
    } else if (!incompleteHistory && growthKnown && Number(csv.growthBytesPerDay) === 0) {
      projected = 'Stable';
    } else if (!incompleteHistory && ['medium','high'].includes(confidence) && growthKnown) {
      projected = 'No sustained positive growth';
    }
    return [
      ['Utilization', percent(csv.usedPercent)],
      ['Free space', bytes(csv.freeBytes)],
      ['Total capacity', bytes(csv.sizeBytes)],
      ['Growth', growth],
      ['Projected full', projected],
      ['Latency', csv.latencyMs == null ? 'Unknown' : number(csv.latencyMs, ' ms')],
      ['Redirected I/O', csv.redirected == null ? 'Unknown' : csv.redirected ? 'Yes' : 'No'],
      ['Affected VMs', affectedVms]
    ];
  }

  if (category === 'compute') {
    const node = (snapshot.nodes || []).find(item => item.name === resource);
    if (!node) return [];
    return [
      ['CPU', percent(node.cpuPercent)],
      ['Free memory', bytes(node.memoryFreeBytes)],
      ['Total memory', bytes(node.memoryTotalBytes)],
      [isStandalone ? 'VMs' : 'Clustered VMs', text(node.vmCount)],
      ['Network', node.networkBytesPerSec == null ? 'Unknown' : `${bytes(node.networkBytesPerSec)}/s`],
      ['Uptime', duration(node.uptimeSeconds)],
      ['Pending reboot', node.pendingReboot == null ? 'Unknown' : node.pendingReboot ? 'Yes' : 'No'],
      ['Windows build', text(node.osVersion)]
    ];
  }

  if (category === 'operations') {
    const vm = (snapshot.vms || []).find(item => item.name === resource);
    if (vm) {
      const rows = [
        ['Host', text(vm.host)],
        ['State', text(vm.state)],
        ['CPU', percent(vm.cpuPercent)],
        ['Assigned RAM', bytes(vm.memoryAssignedBytes)]
      ];
      if (!isStandalone) rows.push(['CSV', text(vm.csv)]);
      rows.push(
        ['Checkpoints', vm.checkpointCount == null ? 'Unknown' : String(vm.checkpointCount)],
        ['Oldest checkpoint', vm.oldestCheckpointAgeDays == null ? 'Unknown' : `${Math.floor(vm.oldestCheckpointAgeDays)} days`],
        ['VHD footprint', bytes(vm.vhdBytes)]
      );
      return rows;
    }
    const node = (snapshot.nodes || []).find(item => item.name === resource);
    if (node) {
      return [
        ['State', text(node.state)],
        ['CPU', percent(node.cpuPercent)],
        ['Free memory', bytes(node.memoryFreeBytes)],
        ['Pending reboot', node.pendingReboot == null ? 'Unknown' : node.pendingReboot ? 'Yes' : 'No']
      ];
    }
  }

  if (category === 'patching') {
    const cau = snapshot.cau;
    if (!cau) return [];
    const historyWindow = hasNumericValue(cau.historyLookbackDays) && Number(cau.historyLookbackDays) > 0
      ? Math.floor(Number(cau.historyLookbackDays))
      : null;
    const lastSuccess = cau.lastSuccessfulRunAt
      ? when(cau.lastSuccessfulRunAt)
      : cau.reportHistoryKnown && historyWindow ? `None in collected ${historyWindow}d window` : 'Unknown';
    const lastPatch = cau.lastPatchedAt
      ? when(cau.lastPatchedAt)
      : cau.reportHistoryKnown && historyWindow ? `None in collected ${historyWindow}d window` : 'Unknown';
    return [
      ['CAU mode', text(cau.mode)],
      ['Last run', text(cau.lastRun?.result)],
      ['Last attempt', when(cau.lastRun?.endedAt)],
      ['Last CAU success', lastSuccess],
      ['Last patch activity', lastPatch],
      ['Nodes succeeded', cau.lastRun?.nodesTotal ? `${cau.lastRun.nodesSucceeded}/${cau.lastRun.nodesTotal}` : 'Unknown'],
      ['Nodes failed', cau.lastRun?.nodesTotal ? String(cau.lastRun.nodesFailed ?? 0) : 'Unknown'],
      ['Build consistency', cau.buildComparable ? (cau.buildMismatch ? 'Mismatch' : 'Aligned') : 'Unknown'],
      ['Current run', cau.currentRun?.inProgress ? text(cau.currentRun.status || 'Running') : 'Idle']
    ];
  }

  if (['cluster','resiliency','collection'].includes(category)) {
    const up = (snapshot.nodes || []).filter(node => String(node.state).toLowerCase() === 'up').length;
    if (isStandalone) {
      return [
        ['Health score', provenHealth(snapshot.health).score == null ? 'Unknown' : `${snapshot.health.score}/100`],
        ['Host telemetry', `${up}/${(snapshot.nodes || []).length} Up`],
        ['Snapshot time', when(snapshot.collectedAt)]
      ];
    }
    return [
      ['Health score', provenHealth(snapshot.health).score == null ? 'Unknown' : `${snapshot.health.score}/100`],
      ['Nodes Up', `${up}/${(snapshot.nodes || []).length}`],
      ['Quorum', snapshot.quorum?.healthy == null ? 'Unknown' : snapshot.quorum.healthy ? 'Healthy' : 'Check'],
      ['N+ survivability', snapshot.capacity?.survivableNodeFailures == null ? 'Unknown' : `N+${snapshot.capacity.survivableNodeFailures}`],
      ['Snapshot time', when(snapshot.collectedAt)]
    ];
  }

  return [];
}

function colors(transition, severity) {
  if (transition === 'test') return {accent:'#3b7dd8', soft:'#e8f0fb', label:'#24599e'};
  if (transition === 'resolved') return {accent:'#34a18f', soft:'#e8f5f2', label:'#1a6a68'};
  if (severity === 'critical') return {accent:'#d9555d', soft:'#fcecee', label:'#a9363e'};
  return {accent:'#d39b3c', soft:'#fff6e5', label:'#8c641e'};
}

function lifecycleLabel(transition, severity, maintenanceRecovery = false) {
  if (transition === 'test') return 'TEST';
  if (maintenanceRecovery) return 'ACTIVE';
  if (transition === 'resolved') return 'RESOLVED';
  if (transition === 'escalated') return 'ESCALATED';
  return String(severity || 'warning').toUpperCase();
}

function buildUrl(settings, alert) {
  if (!settings.includeDashboardLink || !settings.dashboardUrl) return '';
  try {
    const url = new URL(String(settings.dashboardUrl).trim());
    if (!['http:', 'https:'].includes(url.protocol)) return '';
    if (alert.clusterId) {
      // Preserve the established cluster deep-link contract; standalone uses the
      // neutral target query that the mixed-target dashboard also accepts.
      url.searchParams.set(alertTargetType(alert) === 'standalone' ? 'target' : 'cluster', alert.clusterId);
    }
    return url.toString();
  } catch {
    return '';
  }
}

export function sampleAlert(targetType = 'cluster') {
  const now = new Date();
  if (String(targetType || '').toLowerCase() === 'standalone') {
    return {
      transition: {
        type:'new',
        alert:{
          clusterId:'preview-standalone',
          clusterName:'HV-STANDALONE-01',
          targetType:'standalone',
          severity:'warning',
          category:'compute',
          resourceKind:'host',
          resource:'HV-STANDALONE-01',
          title:'Host CPU high',
          message:'HV-STANDALONE-01 CPU is 86% (warning threshold 80%).',
          firstSeenAt:now.toISOString(),
          lastSeenAt:now.toISOString(),
          active:true
        }
      },
      snapshot:{
        targetType:'standalone',
        collectedAt:now.toISOString(),
        csvs:[],
        vms:[
          {name:'APP01',host:'HV-STANDALONE-01',state:'Running'},
          {name:'APP02',host:'HV-STANDALONE-01',state:'Running'}
        ],
        nodes:[{
          name:'HV-STANDALONE-01',
          state:'Up',
          cpuPercent:86,
          memoryFreeBytes:16 * 1024 ** 3,
          memoryTotalBytes:64 * 1024 ** 3,
          vmCount:2,
          networkBytesPerSec:125 * 1024 ** 2,
          uptimeSeconds:86400,
          pendingReboot:false,
          osVersion:'Windows Server 2025'
        }],
        health:{score:85,evidenceComplete:true}
      }
    };
  }
  return {
    transition: {
      type: 'new',
      alert: {
        clusterId: 'preview-cluster',
        clusterName: 'HV-PROD-01',
        severity: 'critical',
        category: 'storage',
        resource: 'CSV03',
        title: 'CSV capacity critical',
        message: 'CSV03 is 94.2% full.',
        firstSeenAt: now.toISOString(),
        lastSeenAt: now.toISOString(),
        active: true
      }
    },
    snapshot: {
      collectedAt: now.toISOString(),
      csvs: [{
        name:'CSV03',
        usedPercent:94.2,
        freeBytes:1.3 * 1024 ** 4,
        sizeBytes:22.4 * 1024 ** 4,
        growthBytesPerDay:42 * 1024 ** 3,
        projectedFullDays:31,
        latencyMs:4.8,
        redirected:false
      }],
      vms:Array.from({length:18},(_,i)=>({name:`APP${i+1}`,csv:'CSV03'})),
      nodes:[{name:'HVNODE01',state:'Up'}],
      health:{score:78,evidenceComplete:true},
      quorum:{healthy:true},
      capacity:{survivableNodeFailures:1}
    }
  };
}

export function renderAlertEmail({transition, snapshot, settings = {}}) {
  const alert = transition.alert;
  const targetType = alertTargetType(alert, snapshot);
  const environmentLabel = targetType === 'standalone' ? 'Environment' : 'Cluster';
  const state = lifecycleLabel(transition.type, alert.severity, transition.maintenanceRecovery === true);
  const palette = colors(transition.type, alert.severity);
  const prefix = String(settings.subjectPrefix || '[HyperWatch]').trim();
  const subject = `${prefix ? prefix + ' ' : ''}[${state}] ${alert.title} — ${alert.clusterName}`;
  const dashboardUrl = buildUrl(settings, alert);
  const details = findContext(snapshot, alert);
  // A failed poll leaves only what the last successful one saw.
  const contextLabel = /poll failed$/.test(alert.title) ? 'Last successful poll' : 'Current context';
  const sender = settings.senderName || 'HyperWatch';

  const timeline = transition.type === 'test' ? [['Sent', when(alert.lastSeenAt)]] : [
    ['First detected', when(alert.firstSeenAt)],
    [transition.type === 'resolved' ? 'Resolved' : 'Last seen', when(transition.type === 'resolved' ? alert.resolvedAt : alert.lastSeenAt)]
  ];

  if (transition.type === 'escalated' && transition.previousSeverity) {
    timeline.push(['Previous severity', String(transition.previousSeverity).toUpperCase()]);
  }
  if (transition.maintenanceRecovery === true) {
    timeline.push(['Maintenance', 'Condition remained active after maintenance ended']);
  }

  const plain = [
    sender,
    `${state} — ${alert.title}`,
    '',
    `${environmentLabel}: ${alert.clusterName}`,
    `Resource: ${alert.resource}`,
    `Category: ${alert.category}`,
    `Severity: ${String(alert.severity).toUpperCase()}`,
    ...timeline.map(([key,value]) => `${key}: ${value}`),
    '',
    alert.message
  ];

  if (details.length) {
    plain.push('', contextLabel);
    for (const [key,value] of details) plain.push(`${key}: ${value}`);
  }
  if (dashboardUrl) plain.push('', `Open HyperWatch: ${dashboardUrl}`);
  plain.push('', 'HyperWatch · Hyper-V Operations');

  const detailRows = details.map(([key,value]) => `
    <td style="width:50%;padding:10px 12px;border-top:1px solid #e5e9e9;vertical-align:top;">
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;line-height:14px;color:#758084;text-transform:uppercase;letter-spacing:.5px;">${esc(key)}</div>
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:20px;color:#1c2326;font-weight:600;margin-top:3px;overflow-wrap:anywhere;word-break:break-word;">${esc(value)}</div>
    </td>
  `);

  const pairedRows = [];
  for (let i = 0; i < detailRows.length; i += 2) {
    pairedRows.push(`<tr>${detailRows[i]}${detailRows[i+1] || '<td style="width:50%;"></td>'}</tr>`);
  }

  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"></head>
<body style="margin:0;padding:0;background:#eef1f1;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:#eef1f1;">
<tr><td align="center" style="padding:28px 12px;">
  <table role="presentation" width="640" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:640px;background:#ffffff;border:1px solid #dce2e2;border-radius:10px;overflow:hidden;">
    <tr>
      <td style="background:#15191c;padding:18px 22px;border-bottom:3px solid ${palette.accent};">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
          <tr>
            <td>
              <div style="font-family:Segoe UI,Arial,sans-serif;font-size:18px;line-height:24px;color:#f3f6f6;font-weight:700;">${esc(sender)}</div>
              <div style="font-family:Segoe UI,Arial,sans-serif;font-size:11px;line-height:17px;color:#9aa6aa;margin-top:2px;">Hyper-V health, capacity and operations</div>
            </td>
            <td align="right">
              <span style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;line-height:14px;font-weight:700;letter-spacing:.7px;color:${palette.label};background:${palette.soft};padding:6px 9px;border-radius:999px;display:inline-block;white-space:nowrap;">${esc(state)}</span>
            </td>
          </tr>
        </table>
      </td>
    </tr>

    <tr><td style="padding:24px 22px 8px 22px;">
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:22px;line-height:29px;color:#182024;font-weight:700;overflow-wrap:anywhere;word-break:break-word;">${esc(alert.title)}</div>
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:20px;color:#657276;margin-top:5px;overflow-wrap:anywhere;word-break:break-word;">${esc(alert.clusterName)} · ${esc(alert.resource)}</div>
    </td></tr>

    <tr><td style="padding:10px 22px 18px 22px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:${palette.soft};border-left:4px solid ${palette.accent};">
        <tr><td style="padding:14px 15px;font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:21px;color:#2c3538;overflow-wrap:anywhere;word-break:break-word;">${esc(alert.message)}</td></tr>
      </table>
    </td></tr>

    <tr><td style="padding:0 22px 18px 22px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border:1px solid #e5e9e9;border-radius:7px;">
        <tr>
          ${transition.type === 'test' ? `<td colspan="2" style="padding:10px 12px;"><div style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;color:#758084;text-transform:uppercase;letter-spacing:.5px;">Sent</div><div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1c2326;font-weight:600;margin-top:3px;">${esc(when(alert.lastSeenAt))}</div></td>` : `<td style="width:50%;padding:10px 12px;">
            <div style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;color:#758084;text-transform:uppercase;letter-spacing:.5px;">First detected</div>
            <div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1c2326;font-weight:600;margin-top:3px;overflow-wrap:anywhere;word-break:break-word;">${esc(when(alert.firstSeenAt))}</div>
          </td>
          <td style="width:50%;padding:10px 12px;">
            <div style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;color:#758084;text-transform:uppercase;letter-spacing:.5px;">${transition.type === 'resolved' ? 'Resolved' : 'Last seen'}</div>
            <div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1c2326;font-weight:600;margin-top:3px;overflow-wrap:anywhere;word-break:break-word;">${esc(when(transition.type === 'resolved' ? alert.resolvedAt : alert.lastSeenAt))}</div>
          </td>`}
        </tr>
        ${transition.type === 'escalated' && transition.previousSeverity ? `<tr><td colspan="2" style="padding:10px 12px;border-top:1px solid #e5e9e9;"><div style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;color:#758084;text-transform:uppercase;letter-spacing:.5px;">Previous severity</div><div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1c2326;font-weight:600;margin-top:3px;overflow-wrap:anywhere;word-break:break-word;">${esc(String(transition.previousSeverity).toUpperCase())}</div></td></tr>` : ''}
      </table>
    </td></tr>

    ${details.length ? `<tr><td style="padding:0 22px 18px 22px;">
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:11px;line-height:16px;color:#657276;font-weight:700;text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px;">${contextLabel}</div>
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border:1px solid #e5e9e9;border-radius:7px;">${pairedRows.join('')}</table>
    </td></tr>` : ''}

    ${dashboardUrl ? `<tr><td style="padding:2px 22px 24px 22px;">
      <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr><td style="background:#34a18f;border-radius:6px;">
        <a href="${esc(dashboardUrl)}" style="display:inline-block;padding:11px 16px;font-family:Segoe UI,Arial,sans-serif;font-size:12px;font-weight:700;color:#0d1b19;text-decoration:none;">Open in HyperWatch</a>
      </td></tr></table>
    </td></tr>` : ''}

    <tr><td style="background:#f7f9f9;border-top:1px solid #e5e9e9;padding:13px 22px;font-family:Segoe UI,Arial,sans-serif;font-size:10px;line-height:15px;color:#7b878b;">
      HyperWatch · Hyper-V Operations
    </td></tr>
  </table>
</td></tr>
</table>
</body>
</html>`;

  return {subject, text: plain.join('\n'), html, dashboardUrl};
}

// HW-36: maintenance start / end notice, in the same layout as alert emails.
const maintenanceScope = window => {
  if (window.scopeType === 'global') return 'Entire estate';
  const name = window.clusterName || window.clusterId || 'Environment';
  if (window.scopeType !== 'resource') return name;
  const list = (window.resources || []).map(resource => `${String(resource.kind || '').toUpperCase()} ${resource.name}`);
  const shown = list.slice(0, 8).join(', ');
  return `${name} · ${shown}${list.length > 8 ? ` and ${list.length - 8} more` : ''}`;
};

export function renderMaintenanceEmail({kind, window, settings = {}}) {
  const started = kind === 'started';
  const state = started ? 'MAINTENANCE STARTED' : 'MAINTENANCE ENDED';
  const palette = started ? {accent:'#3f7fc0', soft:'#e9f1fa', label:'#1f5a94'} : {accent:'#34a18f', soft:'#e8f5f2', label:'#1a6a68'};
  const prefix = String(settings.subjectPrefix || '[HyperWatch]').trim();
  const scope = maintenanceScope(window);
  const subject = `${prefix ? prefix + ' ' : ''}[${state}] ${window.reason} — ${scope}`;
  const sender = settings.senderName || 'HyperWatch';
  const summary = started
    ? `Maintenance has started for ${scope}. Alert emails for this scope are held until maintenance ends.`
    : `Maintenance has ended for ${scope}. Alert emails for this scope have resumed. Any condition still present is reported as active.`;
  const rows = [
    ['Scope', scope],
    ['Started', when(window.startsAt)],
    started ? ['Scheduled end', window.endsAt ? when(window.endsAt) : 'No end time set (ends manually)']
      : ['Ended', when(window.endedAt || window.endsAt)],
    started ? ['Started by', text(window.createdBy)] : ['Ended by', window.endedBy ? window.endedBy : 'Scheduled end']
  ];
  const settingsUrl = (() => {
    if (!settings.includeDashboardLink || !settings.dashboardUrl) return '';
    try { const url = new URL(String(settings.dashboardUrl).trim()); return ['http:', 'https:'].includes(url.protocol) ? url.toString() : ''; }
    catch { return ''; }
  })();
  const plain = [sender, `${state} — ${window.reason}`, '', summary, '', ...rows.map(([key, value]) => `${key}: ${value}`)];
  if (window.description) plain.push('', 'Details', window.description);
  if (settingsUrl) plain.push('', `Open HyperWatch: ${settingsUrl}`);
  plain.push('', 'HyperWatch · Hyper-V Operations');
  const cell = ([key, value]) => `<td style="width:50%;padding:10px 12px;border-top:1px solid #e5e9e9;vertical-align:top;">
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;line-height:14px;color:#758084;text-transform:uppercase;letter-spacing:.5px;">${esc(key)}</div>
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:20px;color:#1c2326;font-weight:600;margin-top:3px;overflow-wrap:anywhere;word-break:break-word;">${esc(value)}</div>
    </td>`;
  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"></head>
<body style="margin:0;padding:0;background:#eef1f1;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:#eef1f1;">
<tr><td align="center" style="padding:28px 12px;">
  <table role="presentation" width="640" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:640px;background:#ffffff;border:1px solid #dce2e2;border-radius:10px;overflow:hidden;">
    <tr><td style="background:#15191c;padding:18px 22px;border-bottom:3px solid ${palette.accent};">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr>
        <td><div style="font-family:Segoe UI,Arial,sans-serif;font-size:18px;line-height:24px;color:#f3f6f6;font-weight:700;">${esc(sender)}</div>
          <div style="font-family:Segoe UI,Arial,sans-serif;font-size:11px;line-height:17px;color:#9aa6aa;margin-top:2px;">Hyper-V health, capacity and operations</div></td>
        <td align="right"><span style="font-family:Segoe UI,Arial,sans-serif;font-size:10px;line-height:14px;font-weight:700;letter-spacing:.7px;color:${palette.label};background:${palette.soft};padding:6px 9px;border-radius:999px;display:inline-block;white-space:nowrap;">${esc(state)}</span></td>
      </tr></table>
    </td></tr>
    <tr><td style="padding:24px 22px 8px 22px;">
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:22px;line-height:29px;color:#182024;font-weight:700;overflow-wrap:anywhere;word-break:break-word;">${esc(window.reason)}</div>
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:20px;color:#657276;margin-top:5px;overflow-wrap:anywhere;word-break:break-word;">${esc(scope)}</div>
    </td></tr>
    <tr><td style="padding:10px 22px 18px 22px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:${palette.soft};border-left:4px solid ${palette.accent};">
        <tr><td style="padding:14px 15px;font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:21px;color:#2c3538;overflow-wrap:anywhere;word-break:break-word;">${esc(summary)}</td></tr>
      </table>
    </td></tr>
    <tr><td style="padding:0 22px 18px 22px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border:1px solid #e5e9e9;border-radius:7px;">
        <tr>${cell(rows[0])}${cell(rows[1])}</tr><tr>${cell(rows[2])}${cell(rows[3])}</tr>
      </table>
    </td></tr>
    ${window.description ? `<tr><td style="padding:0 22px 18px 22px;">
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:11px;line-height:16px;color:#657276;font-weight:700;text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px;">Details</div>
      <div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:21px;color:#2c3538;overflow-wrap:anywhere;word-break:break-word;white-space:pre-wrap;">${esc(window.description)}</div>
    </td></tr>` : ''}
    ${settingsUrl ? `<tr><td style="padding:2px 22px 24px 22px;">
      <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr><td style="background:#34a18f;border-radius:6px;">
        <a href="${esc(settingsUrl)}" style="display:inline-block;padding:11px 16px;font-family:Segoe UI,Arial,sans-serif;font-size:12px;font-weight:700;color:#0d1b19;text-decoration:none;">Open in HyperWatch</a>
      </td></tr></table>
    </td></tr>` : ''}
    <tr><td style="background:#f7f9f9;border-top:1px solid #e5e9e9;padding:13px 22px;font-family:Segoe UI,Arial,sans-serif;font-size:10px;line-height:15px;color:#7b878b;">
      HyperWatch · Hyper-V Operations
    </td></tr>
  </table>
</td></tr>
</table>
</body>
</html>`;
  return {subject, text: plain.join('\n'), html, dashboardUrl: settingsUrl};
}
