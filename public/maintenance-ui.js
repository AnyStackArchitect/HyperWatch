// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {isStaleUiError} from './dialog-lifetime.js';

const localDateTimeValue = iso => {
  if (!iso) return '';
  const date = new Date(iso);
  if (!Number.isFinite(date.getTime())) return '';
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
};

const isoFromLocal = value => {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : '';
};

function scopeLabel(state, window) {
  if (window.scopeType === 'global') return 'Entire estate';
  const cluster = state.clusters.find(item => item.id === window.clusterId);
  if (window.scopeType === 'cluster') return cluster?.name || window.clusterName || 'Environment';
  const names = (Array.isArray(window.resources) ? window.resources : []).map(item => item?.name).filter(Boolean);
  const visible = names.slice(0, 6).join(', ');
  const resources = names.length > 6 ? `${visible} +${names.length - 6} more` : visible;
  return (cluster?.name || window.clusterName || 'Environment') + (resources ? ' · ' + resources : '');
}

function windowRow(ctx, window) {
  const canOperate = ctx.state.user?.capabilities?.operate === true;
  const status = window.status || 'ended';
  const endLabel = window.endsAt ? ctx.when(window.endsAt) : 'Until ended';
  const actor = window.endedAt
    ? 'Ended by ' + (window.endedBy || 'Unknown')
    : window.updatedAt && window.createdAt && window.updatedAt !== window.createdAt
      ? 'Updated by ' + (window.updatedBy || 'Unknown')
      : 'Created by ' + (window.createdBy || window.updatedBy || 'Unknown');
  const controls = canOperate && status !== 'ended'
    ? '<div class="maintenance-row-actions">' +
      '<button class="ghost" data-maintenance-edit="' + ctx.esc(window.id) + '">Edit</button>' +
      '<button class="ghost" data-maintenance-end="' + ctx.esc(window.id) + '">' + (status === 'upcoming' ? 'Cancel' : 'End now') + '</button>' +
      '</div>'
    : '';

  return '<div class="maintenance-row ' + ctx.esc(status) + '">' +
    '<div><span class="maintenance-status">' + ctx.esc(status) + '</span><strong>' + ctx.esc(window.reason) + '</strong><small>' + ctx.esc(scopeLabel(ctx.state, window)) + '</small>' + (window.description ? '<p class="maintenance-description">' + ctx.esc(window.description) + '</p>' : '') + '</div>' +
    '<div><span>Starts</span><strong>' + ctx.esc(ctx.when(window.startsAt)) + '</strong></div>' +
    '<div><span>Ends</span><strong>' + ctx.esc(endLabel) + '</strong></div>' +
    '<div><span>Lifecycle</span><strong>' + ctx.esc(actor) + '</strong></div>' +
    controls +
    '</div>';
}

function resourceOptions(ctx, clusterId, selected = []) {
  const cluster = ctx.state.clusters.find(item => item.id === clusterId);
  if (!cluster?.snapshot) {
    const retained = (selected || []).map(resource =>
      '<label class="check maintenance-resource-missing"><input type="checkbox" data-mw-resource-kind="' +
      ctx.esc(resource.kind) + '" value="' + ctx.esc(resource.name) + '" checked>' +
      ctx.esc(resource.name) + ' <span>Not currently discovered</span></label>'
    ).join('');
    return retained || '<div class="muted">Current environment inventory is unavailable.</div>';
  }

  const selectedResources = Array.isArray(selected) ? selected : [];
  const selectedKeys = new Set(selectedResources.map(item => item.kind + '|' + String(item.name).toLowerCase()));
  const groups = cluster.targetType === 'standalone'
    ? [
        ['host', 'Hosts', cluster.snapshot.nodes || []],
        ['vm', 'Virtual Machines', cluster.snapshot.vms || []]
      ]
    : [
        ['csv', 'CSVs', cluster.snapshot.csvs || []],
        ['host', 'Hosts', cluster.snapshot.nodes || []],
        ['vm', 'Virtual Machines', cluster.snapshot.vms || []]
      ];

  const applicableKinds = new Set(groups.map(([kind]) => kind));
  const currentGroups = groups.map(([kind, label, rows]) => {
    const discoveredKeys = new Set(rows.map(row => String(row.name || '').toLowerCase()));
    const discovered = rows.map(row => {
      const name = String(row.name || '');
      const checked = selectedKeys.has(kind + '|' + name.toLowerCase());
      return '<label class="check"><input type="checkbox" data-mw-resource-kind="' + kind + '" value="' + ctx.esc(name) + '" ' + (checked ? 'checked' : '') + '>' + ctx.esc(name) + '</label>';
    }).join('');
    const missing = selectedResources
      .filter(resource => resource.kind === kind && !discoveredKeys.has(String(resource.name || '').toLowerCase()))
      .map(resource =>
        '<label class="check maintenance-resource-missing"><input type="checkbox" data-mw-resource-kind="' +
        kind + '" value="' + ctx.esc(resource.name) + '" checked>' +
        ctx.esc(resource.name) + ' <span>Not currently discovered</span></label>'
      ).join('');
    const body = discovered + missing || '<span>None discovered</span>';
    return '<div class="maintenance-resource-group"><strong>' + label + '</strong>' + body + '</div>';
  }).join('');

  // Preserve selections from a prior target model instead of silently deleting
  // them when the environment is edited after a cluster/standalone transition.
  const priorModelSelections = selectedResources
    .filter(resource => !applicableKinds.has(resource.kind))
    .map(resource =>
      '<label class="check maintenance-resource-missing"><input type="checkbox" data-mw-resource-kind="' +
      ctx.esc(resource.kind) + '" value="' + ctx.esc(resource.name) + '" checked>' +
      ctx.esc(resource.name) + ' <span>Not applicable to current environment type</span></label>'
    ).join('');
  const priorModelGroup = priorModelSelections
    ? '<div class="maintenance-resource-group"><strong>Previous selections</strong>' + priorModelSelections + '</div>'
    : '';
  return currentGroups + priorModelGroup;
}

async function editMaintenance(ctx, window) {
  const q = ctx.query;
  const editing = !!window;
  const active = window?.status === 'active';
  const hasClusters = ctx.state.clusters.length > 0;
  const scope = window?.scopeType || (hasClusters ? 'cluster' : 'global');
  const clusterId = window?.clusterId || ctx.state.selected || ctx.state.clusters[0]?.id || '';
  const startsAt = window?.startsAt || new Date().toISOString();
  let draftResources = Array.isArray(window?.resources)
    ? window.resources.map(resource => ({kind:resource.kind,name:resource.name}))
    : [];
  const clusterOptions = ctx.state.clusters.map(cluster =>
    '<option value="' + ctx.esc(cluster.id) + '" ' + (cluster.id === clusterId ? 'selected' : '') + '>' + ctx.esc(cluster.name) + '</option>'
  ).join('');

  ctx.showModal(editing ? 'Edit Maintenance' : 'Schedule Maintenance',
    '<p class="modal-intro">Only matching email delivery is suppressed. Monitoring, health scoring, and alert lifecycle continue during the window.</p>' +
    '<div class="split even">' +
      '<label>Scope<select id="mw-scope">' +
        '<option value="global" ' + (scope === 'global' ? 'selected' : '') + '>Entire estate</option>' +
        '<option value="cluster" ' + (scope === 'cluster' ? 'selected' : '') + (hasClusters ? '' : ' disabled') + '>Environment</option>' +
        '<option value="resource" ' + (scope === 'resource' ? 'selected' : '') + (hasClusters ? '' : ' disabled') + '>Selected resources</option>' +
      '</select></label>' +
      '<label id="mw-cluster-wrap">Environment<select id="mw-cluster">' + clusterOptions + '</select></label>' +
    '</div>' +
    '<div class="split even">' +
      '<label>Start<input id="mw-start" type="datetime-local" value="' + ctx.esc(localDateTimeValue(startsAt)) + '" ' + (active ? 'disabled' : '') + '></label>' +
      '<label>End <span class="field-hint">Leave blank for until ended</span><input id="mw-end-time" type="datetime-local" value="' + ctx.esc(localDateTimeValue(window?.endsAt)) + '"></label>' +
    '</div>' +
    '<label>Reason<input id="mw-reason" maxlength="120" value="' + ctx.esc(window?.reason || '') + '" placeholder="Storage maintenance"></label>' +
    '<label>Description<textarea id="mw-description" maxlength="1000" placeholder="Optional change context">' + ctx.esc(window?.description || '') + '</textarea></label>' +
    '<div id="mw-resources" class="maintenance-resources"></div>' +
    '<div id="mw-edit-msg"></div>' +
    '<div class="modal-actions"><button class="ghost" id="mw-back">Back</button><button class="primary" id="mw-save">' + (editing ? 'Save changes' : 'Schedule maintenance') + '</button></div>'
  );
  q('#modal .modal')?.classList.add('maintenance-edit-modal');

  const captureResources = () => {
    draftResources = [...ctx.queryAll('[data-mw-resource-kind]:checked')].map(input => ({
      kind:input.dataset.mwResourceKind,
      name:input.value
    }));
  };
  const renderResources = () => {
    q('#mw-resources').innerHTML = resourceOptions(ctx, q('#mw-cluster').value, draftResources);
  };
  const syncScope = () => {
    const selectedScope = q('#mw-scope').value;
    q('#mw-cluster-wrap').hidden = selectedScope === 'global';
    q('#mw-resources').hidden = selectedScope !== 'resource';
    if (selectedScope === 'resource') renderResources();
  };

  q('#mw-resources').addEventListener('change', event => {
    if (event.target?.matches?.('[data-mw-resource-kind]')) captureResources();
  });
  q('#mw-scope').addEventListener('change', () => {
    captureResources();
    syncScope();
  });
  q('#mw-cluster').addEventListener('change', () => {
    draftResources = [];
    if (q('#mw-scope').value === 'resource') renderResources();
  });
  syncScope();

  q('#mw-back').onclick = () => openMaintenanceModal(ctx);
  q('#mw-save').onclick = async event => {
    const eventTarget = event.currentTarget;
    eventTarget.disabled = true;
    q('#mw-edit-msg').innerHTML = '';
    try {
      const scopeType = q('#mw-scope').value;
      captureResources();
      const resources = draftResources;
      const body = {
        scopeType,
        clusterId: scopeType === 'global' ? '' : q('#mw-cluster').value,
        resources: scopeType === 'resource' ? resources : [],
        startsAt: active ? window.startsAt : isoFromLocal(q('#mw-start').value),
        endsAt: q('#mw-end-time').value ? isoFromLocal(q('#mw-end-time').value) : null,
        reason: q('#mw-reason').value.trim(),
        description: q('#mw-description').value.trim()
      };
      await ctx.api(editing ? '/api/maintenance/' + encodeURIComponent(window.id) : '/api/maintenance', {
        method: editing ? 'PUT' : 'POST',
        body: JSON.stringify(body)
      });
      await ctx.load();
      await openMaintenanceModal(ctx);
    } catch (error) {
      if(isStaleUiError(error))return;
      q('#mw-edit-msg').innerHTML = '<div class="error">' + ctx.esc(error.message) + '</div>';
      eventTarget.disabled = false;
    }
  };
}

export async function openMaintenanceModal(ctx) {
  const q = ctx.query;
  let data;
  try {
    data = await ctx.api('/api/maintenance');
  } catch (error) {
      if(isStaleUiError(error))return;
    ctx.showModal('Maintenance', '<div class="error" role="alert">Maintenance data is unavailable: ' + ctx.esc(error.message) + '</div>');
    return;
  }
  ctx.state.maintenance = data;

  const windows = data.windows || [];
  const current = windows.filter(window => window.status === 'active' || window.status === 'upcoming');
  const ended = windows.filter(window => window.status === 'ended')
    .sort((a, b) => String(b.endedAt || b.endsAt || b.updatedAt).localeCompare(String(a.endedAt || a.endsAt || a.updatedAt)))
    .slice(0, 10);
  const suppressed = (data.suppressed || []).slice(0, 10);
  const canOperate = ctx.state.user?.capabilities?.operate === true;

  const currentHtml = current.length ? current.map(window => windowRow(ctx, window)).join('') : '<div class="muted">No active or scheduled maintenance.</div>';
  const endedHtml = ended.length ? ended.map(window => windowRow(ctx, window)).join('') : '<div class="muted">No ended maintenance windows yet.</div>';
  const suppressedHtml = suppressed.length ? suppressed.map(item => {
    const alert = item.transition?.alert || {};
    const maintenanceReasons = (item.maintenanceWindows || []).map(window => window.reason).filter(Boolean);
    const detail = (alert.clusterName || '') +
      (alert.resource ? ' · ' + alert.resource : '') +
      (maintenanceReasons.length ? ' · Suppressed by ' + maintenanceReasons.join(' / ') : '');
    return '<div><strong>' + ctx.esc(alert.title || item.transitionType || 'Alert event') + '</strong>' +
      '<span>' + ctx.esc(detail) + '</span>' +
      '<time>' + ctx.esc(ctx.when(item.suppressedAt)) + '</time></div>';
  }).join('') : '<div class="muted">No email events have been suppressed.</div>';

  ctx.showModal('Maintenance',
    '<p class="modal-intro">Maintenance suppresses matching email notifications only. Collection, health scoring, and alert history continue normally.</p>' +
    (canOperate ? '<div class="maintenance-toolbar"><button class="primary" id="mw-new">＋ Schedule maintenance</button></div>' : '') +
    '<section class="maintenance-section"><div class="panel-head"><div><h3>Active and scheduled</h3><p>Scheduled windows end automatically. Open-ended windows remain active until an Operator ends them.</p></div></div><div class="maintenance-list">' + currentHtml + '</div></section>' +
    '<section class="maintenance-section"><div class="panel-head"><div><h3>Recently ended</h3><p>Maintenance history remains visible after delivery suppression ends.</p></div></div><div class="maintenance-list">' + endedHtml + '</div></section>' +
    '<section class="maintenance-section"><div class="panel-head"><div><h3>Suppressed email events</h3><p>Alert transitions remain recorded even when maintenance prevents delivery.</p></div></div><div class="suppressed-list">' + suppressedHtml + '</div></section>' +
    '<div id="mw-msg"></div>'
  );
  q('#modal .modal')?.classList.add('maintenance-modal');

  q('#mw-new')?.addEventListener('click', () => editMaintenance(ctx, null));

  ctx.queryAll('[data-maintenance-edit]').forEach(button => {
    button.onclick = () => {
      const window = windows.find(item => item.id === button.dataset.maintenanceEdit);
      if (window) editMaintenance(ctx, window);
    };
  });

  ctx.queryAll('[data-maintenance-end]').forEach(button => {
    button.onclick = async () => {
      const window = windows.find(item => item.id === button.dataset.maintenanceEnd);
      if (!window) return;
      const verb = window.status === 'upcoming' ? 'Cancel' : 'End';
      if (!confirm(verb + ' maintenance: ' + window.reason + '?')) return;
      button.disabled = true;
      try {
        await ctx.api('/api/maintenance/' + encodeURIComponent(window.id) + '/end', {method:'POST'});
        await ctx.load();
        await openMaintenanceModal(ctx);
      } catch (error) {
      if(isStaleUiError(error))return;
        q('#mw-msg').innerHTML = '<div class="error">' + ctx.esc(error.message) + '</div>';
        button.disabled = false;
      }
    };
  });
}
