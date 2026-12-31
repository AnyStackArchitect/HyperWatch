// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {isStaleUiError} from './dialog-lifetime.js';

const finite = value => {
  const number = Number(value);
  return value == null || value === '' || !Number.isFinite(number) ? null : number;
};

// The newest sample. An older value would look current while this one is unknown.
const latestValue = (points, key = 'value') => finite(points?.at(-1)?.[key]);

const compact = value => {
  const number = finite(value);
  if (number == null) return '—';
  if (Math.abs(number) >= 1000) return new Intl.NumberFormat(undefined, {notation:'compact', maximumFractionDigits:1}).format(number);
  return number.toFixed(Math.abs(number) >= 100 ? 0 : 1);
};

const stateLabel = value => ({
  active:'Active',
  acknowledged:'Acknowledged',
  suppressed:'Suppressed by maintenance',
  resolved:'Resolved',
  'policy-disabled':'Disabled by policy',
  'policy-threshold':'Below current policy threshold',
  'resource-removed':'Resource removed',
  'resource-renamed':'Resource renamed',
  'condition-replaced':'Continued as another alert',
  closed:'Closed without recovery'
}[String(value || '')] || 'Unknown');

const eventLabel = value => ({
  'host-state':'Host state',
  'vm-move':'VM movement',
  'vm-relocation-burst':'VM relocation burst',
  'failover-correlation':'Host/VM correlation',
  'csv-capacity':'CSV capacity',
  'csv-latency':'CSV latency',
  'health-score':'Health Score',
  'failure-capacity':'Failure capacity',
  'cau-run':'CAU activity',
  'patch-build':'Patch/build',
  'collection-failed':'Collection failure',
  'collection-recovered':'Collection recovery',
  'history-reduced':'History reduced',
  'alert-opened':'Alert opened',
  'alert-escalated':'Alert escalated',
  'alert-resolved':'Alert resolved',
  'alert-acknowledged':'Alert acknowledged',
  'alert-note':'Alert note'
}[String(value || '')] || String(value || 'Event'));

export function historySparkline(points, key = 'value') {
  const source = points || [];
  const values = source.map((point, index) => ({index, value:finite(point?.[key])})).filter(point => point.value != null);
  if (values.length < 2) return '<span class="history-no-data">Not enough history</span>';
  const min = Math.min(...values.map(point => point.value));
  const max = Math.max(...values.map(point => point.value));
  const span = max - min || 1;
  const width = 180;
  const height = 42;
  const pad = 3;
  const denominator = Math.max(1, source.length - 1);
  // An unknown value ends the line. The next known value starts a new one.
  const lines = [];
  values.forEach((point, at) => {
    const x = pad + (point.index / denominator) * (width - pad * 2);
    const y = height - pad - ((point.value - min) / span) * (height - pad * 2);
    if (!at || values[at - 1].index !== point.index - 1) lines.push([]);
    lines.at(-1).push([x, y]);
  });
  const polylines = lines.map(line => {
    const drawn = line.length > 1 ? line : [[line[0][0] - 1, line[0][1]], [line[0][0] + 1, line[0][1]]];
    return '<polyline points="' + drawn.map(point => point[0].toFixed(1) + ',' + point[1].toFixed(1)).join(' ') + '"></polyline>';
  }).join('');
  return '<svg class="history-spark" viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="Historical trend">' + polylines + '</svg>';
}

export function alertWorkflowActions(alert, user, esc) {
  if (user?.capabilities?.operate !== true) return '';
  const fingerprint = esc(alert.fingerprint);
  const acknowledge = alert.active && !alert.acknowledgedAt
    ? '<button class="history-mini-action" data-alert-ack="' + fingerprint + '">Acknowledge</button>'
    : '';
  return '<div class="history-alert-actions">' + acknowledge + '<button class="history-mini-action" data-alert-note="' + fingerprint + '">Add note</button></div>';
}

function metricCard(title, points, esc, suffix = '') {
  const value = latestValue(points);
  return '<div class="history-metric"><span>' + esc(title) + '</span><strong>' +
    (value == null ? '—' : esc(compact(value) + suffix)) + '</strong>' +
    historySparkline(points) + '</div>';
}

function historyOverview(history, esc, targetType = 'cluster') {
  const isStandalone = targetType === 'standalone';
  // Cluster and standalone health scores use different scoring dimensions.
  // Never connect those models into one trend after a target-type transition.
  const healthPoints = (history.series?.healthScore || [])
    .filter(point => !point?.targetType || point.targetType === targetType);
  return '<section class="history-summary">' +
    metricCard('Health Score', healthPoints, esc) +
    (isStandalone ? '' :
      metricCard('Memory headroom', history.series?.memoryHeadroomPercent || history.series?.headroomPercent || [], esc, '%') +
      metricCard('CPU headroom', history.series?.cpuHeadroomPercent || [], esc, '%') +
      metricCard('Failure capacity', history.series?.survivableNodeFailures || [], esc, ' node(s)') +
      metricCard('Placement RAM spread', history.series?.placementMemorySpreadPercent || [], esc, '%')) +
    '</section>';
}

function csvHistory(history, esc) {
  const csvs = history.csvs || [];
  if (!csvs.length) return '<div class="empty compact-empty"><strong>No CSV history in this range</strong></div>';
  return '<div class="history-resource-grid">' + csvs.map(csv => {
    const used = latestValue(csv.points, 'usedPercent');
    const latency = latestValue(csv.points, 'latencyMs');
    const totalIops = latestValue(csv.points, 'totalIops');
    const latest=csv.points?.at(-1) || {};
    const forecast=latest.forecastConfidence ? ' · forecast ' + latest.forecastConfidence : '';
    const coverage=finite(latest.performanceCoveragePercent);
    const coverageText=coverage == null ? '' : ' · CSVFS ' + compact(coverage) + '% coverage';
    return '<article class="history-resource"><div class="history-resource-head"><strong>' + esc(csv.name) +
      '</strong><span>' + csv.points.length + ' samples' + esc(forecast + coverageText) + '</span></div><div class="history-resource-metrics">' +
      '<div><span>Used</span><b>' + (used == null ? '—' : esc(compact(used) + '%')) + '</b>' + historySparkline(csv.points, 'usedPercent') + '</div>' +
      '<div><span>Latency</span><b>' + (latency == null ? '—' : esc(compact(latency) + ' ms')) + '</b>' + historySparkline(csv.points, 'latencyMs') + '</div>' +
      '<div><span>Total IOPS</span><b>' + (totalIops == null ? '—' : esc(compact(totalIops))) + '</b>' + historySparkline(csv.points, 'totalIops') + '</div>' +
      '</div></article>';
  }).join('') + '</div>';
}

function hostHistory(history, esc) {
  const hosts = history.hosts || [];
  if (!hosts.length) return '<div class="empty compact-empty"><strong>No host history in this range</strong></div>';
  return '<div class="history-resource-grid">' + hosts.map(host => {
    const cpu = latestValue(host.points, 'cpuPercent');
    const memory = latestValue(host.points, 'freeMemoryPercent');
    return '<article class="history-resource"><div class="history-resource-head"><strong>' + esc(host.name) +
      '</strong><span>' + host.points.length + ' samples</span></div><div class="history-resource-metrics">' +
      '<div><span>CPU</span><b>' + (cpu == null ? '—' : esc(compact(cpu) + '%')) + '</b>' + historySparkline(host.points, 'cpuPercent') + '</div>' +
      '<div><span>Free memory</span><b>' + (memory == null ? '—' : esc(compact(memory) + '%')) + '</b>' + historySparkline(host.points, 'freeMemoryPercent') + '</div>' +
      '</div></article>';
  }).join('') + '</div>';
}

function cauSummary(history, esc, when) {
  const latest = (history.cau || []).slice(-1)[0];
  if (!latest) return '<div class="empty compact-empty"><strong>No CAU history in this range</strong></div>';
  return '<div class="history-cau">' +
    '<div><span>Latest result</span><strong>' + esc(latest.result || 'Unknown') + '</strong></div>' +
    '<div><span>Last run</span><strong>' + esc(latest.lastRunAt ? when(latest.lastRunAt) : 'Unknown') + '</strong></div>' +
    '<div><span>Last successful</span><strong>' + esc(latest.lastSuccessfulRunAt ? when(latest.lastSuccessfulRunAt) : 'Unknown') + '</strong></div>' +
    '<div><span>Builds</span><strong>' + (latest.buildMismatch == null ? 'Unknown' : latest.buildMismatch ? 'Mismatch observed' : 'No mismatch observed') + '</strong></div>' +
    '</div>';
}

function timelineRows(events, esc, when) {
  if (!events?.length) return '<div class="empty compact-empty"><strong>No operational events in this range</strong><span>History remains available even when nothing changed.</span></div>';
  return '<div class="timeline-list">' + events.map(event => {
    const correlation = event.correlation
      ? '<span class="correlation" title="Time proximity only; HyperWatch is not asserting causality.">Related observation window · ' +
        event.correlation.relatedCount + ' other event' + (event.correlation.relatedCount === 1 ? '' : 's') + ' · correlation only</span>'
      : '';
    return '<div class="timeline-row"><div class="timeline-mark"></div><div class="timeline-main"><div><span class="timeline-kind">' +
      esc(eventLabel(event.kind)) + '</span><strong>' + esc(event.title) + '</strong></div><p>' + esc(event.detail || '') +
      '</p><small>' + esc(event.clusterName || '') + ' · ' + esc(event.resource || '') + '</small>' + correlation +
      '</div><time>' + esc(when(event.occurredAt)) + '</time></div>';
  }).join('') + '</div>';
}

function alertRows(alerts, user, esc, when) {
  if (!alerts?.length) return '<div class="empty compact-empty"><strong>No alerts match these filters</strong></div>';
  return '<div class="history-alert-list">' + alerts.map(alert => {
    const acknowledged = alert.acknowledgedAt
      ? '<small>Acknowledged by ' + esc(alert.acknowledgedBy || 'Unknown') + ' · ' + esc(when(alert.acknowledgedAt)) + '</small>'
      : '';
    return '<div class="history-alert-row ' + esc(alert.state) + '"><div class="history-alert-state"><span>' +
      esc(stateLabel(alert.state)) + '</span><b class="' + esc(alert.severity) + '">' + esc(alert.severity) +
      '</b></div><div class="history-alert-copy"><strong>' + esc(alert.title) + '</strong><span>' +
      esc(alert.clusterName) + ' · ' + esc(alert.resource) + '</span><p>' + esc(alert.message) + '</p>' +
      (alert.observationState === 'unverified' ? '<small>Unverified: recovery not confirmed</small>' : '') + acknowledged +
      '</div><time>' + esc(when(alert.resolvedAt || alert.lastSeenAt)) + '</time>' +
      alertWorkflowActions(alert, user, esc) + '</div>';
  }).join('') + '</div>';
}

function workflowEditor(root, options) {
  const mode = options.mode;
  const fingerprint = options.fingerprint;
  const api = options.api;
  const reload = options.reload;
  const esc = options.esc;
  root.querySelector('.history-workflow-editor')?.remove();
  const host = root.querySelector('.history-workflow-host');
  if (!host) return;
  host.innerHTML = '<div class="history-workflow-editor"><div><strong>' +
    (mode === 'ack' ? 'Acknowledge alert' : 'Add operator note') + '</strong><span>' +
    esc(options.title || 'Alert') + '</span></div><textarea rows="3" maxlength="2000" placeholder="' +
    (mode === 'ack' ? 'Optional acknowledgement note' : 'Operator note') +
    '"></textarea><div class="history-editor-actions"><button class="ghost" data-history-cancel>Cancel</button>' +
    '<button class="primary" data-history-submit>' + (mode === 'ack' ? 'Acknowledge' : 'Add note') +
    '</button></div><div data-history-workflow-message></div></div>';
  const editor = host.querySelector('.history-workflow-editor');
  editor.querySelector('[data-history-cancel]').onclick = () => editor.remove();
  editor.querySelector('[data-history-submit]').onclick = async event => {
    const eventTarget = event.currentTarget;
    eventTarget.disabled = true;
    const note = editor.querySelector('textarea').value.trim();
    const message = editor.querySelector('[data-history-workflow-message]');
    if (mode === 'note' && !note) {
      message.innerHTML = '<div class="error">A note is required.</div>';
      eventTarget.disabled = false;
      return;
    }
    try {
      await api('/api/alerts/' + encodeURIComponent(fingerprint) + '/' + (mode === 'ack' ? 'acknowledge' : 'notes'), {
        method:'POST',
        body:JSON.stringify({note})
      });
      if(!editor.isConnected)return;
      await reload();
    } catch (error) {
      if(isStaleUiError(error))return;
      message.innerHTML = '<div class="error">' + esc(error.message) + '</div>';
      eventTarget.disabled = false;
    }
  };
  editor.querySelector('textarea')?.focus();
}

export async function openHistoryModal({api, state, showModal, esc, when}) {
  const clusters = state.clusters || [];
  showModal('History & Timeline', '<div class="history-loading">Loading historical operations…</div>');
  const root = document.querySelector('#modal .modal');
  const body = root?.querySelector('[data-modal-body]');
  root?.classList.add('history-modal');
  if (!root || !body) return;
  if (!clusters.length) {
    root.querySelector('.history-loading').outerHTML = '<div class="empty"><strong>No environments configured</strong><span>Historical operations become available after HyperWatch collects snapshots.</span></div>';
    return;
  }

  let clusterId = state.selected && clusters.some(cluster => cluster.id === state.selected) ? state.selected : clusters[0].id;
  let range = '24h';
  let filters = {state:'', severity:'', category:'', resource:'', search:''};
  let serial = 0;

  const loadView = async () => {
    const current = ++serial;
    const historyQuery = new URLSearchParams({clusterId, range});
    const alertQuery = new URLSearchParams({
      clusterId,
      range,
      state:filters.state,
      severity:filters.severity,
      category:filters.category,
      resource:filters.resource,
      search:filters.search
    });

    try {
      const [history, timeline, alertData] = await Promise.all([
        api('/api/history?' + historyQuery.toString()),
        api('/api/timeline?' + historyQuery.toString() + '&limit=500'),
        api('/api/alerts/history?' + alertQuery.toString())
      ]);
      if (current !== serial) return;
      // The chosen category stays in the list even when no alert matches it.
      const categories = [...new Set([filters.category, ...(alertData.alerts || []).map(alert => alert.category)].filter(Boolean))].sort();
      const environment = clusters.find(item => item.id === clusterId) || clusters[0];
      const targetType = environment?.targetType === 'standalone' ? 'standalone' : 'cluster';
      const clusterCsvSection = targetType === 'standalone' ? '' :
        '<section class="history-section"><div class="panel-head"><div><h3>CSV history</h3><p>Utilization, latency, IOPS, and retained capacity evidence.</p></div></div>' + csvHistory(history, esc) + '</section>';
      const clusterCauSection = targetType === 'standalone' ? '' :
        '<section class="history-section"><div class="panel-head"><div><h3>CAU and patch activity</h3><p>Observed CAU result and build-consistency history.</p></div></div>' + cauSummary(history, esc, when) + '</section>';
      const historicalTargetTypes = Array.isArray(history.targetTypes) ? history.targetTypes : [];
      const hasPriorModelSamples = historicalTargetTypes.some(type => type !== targetType);
      const modelTransitionWarning = hasPriorModelSamples
        ? '<div class="history-warning"><strong>History includes a different environment type.</strong><span>Health Score trend shows only samples from the current ' +
          esc(targetType === 'standalone' ? 'standalone-host' : 'failover-cluster') +
          ' model. Host telemetry and operational history can still include retained observations from the prior model.</span></div>'
        : '';
      body.innerHTML =
        '<p class="modal-intro">Operational history comes from retained snapshots and observed lifecycle events. Correlated items share time and environment context only; HyperWatch does not claim causality.</p>' +
        '<div class="history-controls"><label>Environment<select id="history-cluster">' +
        clusters.map(cluster => '<option value="' + esc(cluster.id) + '" ' + (cluster.id === clusterId ? 'selected' : '') + '>' + esc(cluster.name) + '</option>').join('') +
        '</select></label><label>Range<select id="history-range"><option value="24h" ' + (range === '24h' ? 'selected' : '') +
        '>24 hours</option><option value="7d" ' + (range === '7d' ? 'selected' : '') +
        '>7 days</option><option value="30d" ' + (range === '30d' ? 'selected' : '') +
        '>30 days</option></select></label><div class="history-sample"><span>Usable samples</span><strong>' +
        history.sampledPoints + '</strong></div></div><div data-history-content>' +
        (history.limited === true
          ? '<div class="history-warning"><strong>History was bounded.</strong><span>' + esc(String(history.omittedSamples || 0)) + ' sampled observations were omitted to stay within the history point and byte budget. This is not a complete event record.</span></div>'
          : '') +
        (history.corruptSamples > 0
          ? '<div class="history-warning"><strong>History is partial.</strong><span>' + esc(String(history.corruptSamples)) + ' retained sample' + (history.corruptSamples === 1 ? '' : 's') + ' could not be read and were excluded.</span></div>'
          : '') +
        modelTransitionWarning +
        historyOverview(history, esc, targetType) +
        clusterCsvSection +
        '<section class="history-section"><div class="panel-head"><div><h3>Host history</h3><p>CPU and free-memory history from successful collection snapshots.</p></div></div>' + hostHistory(history, esc) + '</section>' +
        clusterCauSection +
        '<section class="history-section"><div class="panel-head"><div><h3>Operational timeline</h3><p>Observed changes, alert lifecycle, collection failures/recovery, and operator workflow events.</p></div></div>' + timelineRows(timeline.events || [], esc, when) + '</section>' +
        '<section class="history-section alert-history-section"><div class="panel-head"><div><h3>Alert history</h3><p>Acknowledgement changes workflow state only. It never removes the underlying active condition.</p></div></div>' +
        '<div class="history-alert-filters"><label>State<select id="history-state"><option value="">All states</option><option value="active">Active</option><option value="acknowledged">Acknowledged</option><option value="suppressed">Suppressed</option><option value="resolved">Resolved</option></select></label>' +
        '<label>Severity<select id="history-severity"><option value="">All severities</option><option value="critical">Critical</option><option value="warning">Warning</option></select></label>' +
        '<label>Category<select id="history-category"><option value="">All categories</option>' +
        categories.map(category => '<option value="' + esc(category) + '">' + esc(category) + '</option>').join('') +
        '</select></label><label>Resource<input id="history-resource" placeholder="Resource name"></label>' +
        '<label class="history-search">Search<input id="history-search" placeholder="Title, message, environment, resource"></label>' +
        '<button class="ghost" data-history-filter>Apply filters</button></div>' +
        alertRows(alertData.alerts || [], state.user, esc, when) +
        '<div class="history-workflow-host"></div></section></div>';

      root.querySelector('#history-cluster').onchange = event => { clusterId = event.currentTarget.value; loadView(); };
      root.querySelector('#history-range').onchange = event => { range = event.currentTarget.value; loadView(); };
      root.querySelector('#history-state').value = filters.state;
      root.querySelector('#history-severity').value = filters.severity;
      root.querySelector('#history-category').value = filters.category;
      root.querySelector('#history-resource').value = filters.resource;
      root.querySelector('#history-search').value = filters.search;
      root.querySelector('[data-history-filter]').onclick = () => {
        filters = {
          state:root.querySelector('#history-state').value,
          severity:root.querySelector('#history-severity').value,
          category:root.querySelector('#history-category').value,
          resource:root.querySelector('#history-resource').value.trim(),
          search:root.querySelector('#history-search').value.trim()
        };
        loadView();
      };
      root.querySelectorAll('[data-alert-ack]').forEach(button => button.onclick = () => {
        const alert = (alertData.alerts || []).find(item => item.fingerprint === button.dataset.alertAck);
        workflowEditor(root, {mode:'ack', fingerprint:button.dataset.alertAck, title:alert?.title, api, reload:loadView, esc});
      });
      root.querySelectorAll('[data-alert-note]').forEach(button => button.onclick = () => {
        const alert = (alertData.alerts || []).find(item => item.fingerprint === button.dataset.alertNote);
        workflowEditor(root, {mode:'note', fingerprint:button.dataset.alertNote, title:alert?.title, api, reload:loadView, esc});
      });
    } catch (error) {
      if(isStaleUiError(error))return;
      if (current !== serial) return;
      body.innerHTML = '<div class="error" role="alert">Historical operations are unavailable: ' + esc(error.message) + '</div>';
    }
  };

  await loadView();
}
