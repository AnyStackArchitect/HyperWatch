// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {snapshotActionEligibility} from './snapshot-evidence.mjs';
import {isInstalledGatewayServerBinding} from './gateway-server-binding.mjs';
import {addAccessMember,getAccessGroupStatus,removeAccessMember,resolveAccessPrincipal} from './access-groups.mjs';
import crypto from 'node:crypto';
import {externalGatewaySetupSelection, gatewayConfigurationIdentity, gatewayStatus, normalizeGatewayConfiguration, testGatewayPairing} from './managed-gateway.mjs';
import {createOperatorBackup} from './backup-service-client.mjs';
import {reconcileVaultReservations} from './vault-reconciliation.mjs';
import {clearVaultCleanupFailure,recordVaultCleanupFailure,vaultCleanupState} from './db.mjs';
import {createStoredTargetTrustScope} from './workgroup-trust.mjs';
import {deleteTargetCredential, getCollectorVaultStatus, storeTargetCredential, testCluster, testConfiguredTarget, testStoredTarget, testTarget} from './collector-service-client.mjs';
import {applyCollectionIdentity, getCollectionIdentityStatus, normalizeCollectionIdentityRequest, restartCollectionIdentityRuntime, validateCollectionIdentity} from './collection-identity.mjs';
import {
  acknowledgeAlert, addAlertNote, checkDatabaseHealth, clearClusterDiagnostics, clearIntegratedClusterDiagnostics, createRemoteAccessSession, deleteCluster, endMaintenanceWindow, endRemoteAccessSession, getCluster, getClusterByEndpoint, getTargetByEndpoint, getTargetByStableIdentity, getLatestSnapshot, getMaintenanceWindow, getRemoteAccessSession, getSetting, insertCluster, insertTarget, insertMaintenanceWindow,
  listActiveAlerts, listAlertEvents, listAlertHistory, listAuditEvents, listClusters, listTargets, listEndedMaintenanceWindows, listMaintenanceWindows, listOperationalEvents, listRemoteAccessSessions, listSuppressedNotifications, saveClusterDiagnostics, saveSetting, updateClusterConfiguration, updateTargetConfiguration, updateMaintenanceWindow
} from './db.mjs';
import {renderAlertEmail, sampleAlert} from './email.mjs';
import {defaultSmtp, sendMail, testSmtpConnection} from './smtp.mjs';
import {HttpError, json, readJsonObject, securityHeaders, validEndpoint} from './http-utils.mjs';
import {alertFamilySchemaForClient, thresholdSchemaForClient, normalizeThresholdPolicy, clearClusterThresholds} from './thresholds.mjs';
import {drainNotificationOutbox, clearCollectionPause, getRuntimeStatus, hasClusterPollsInFlight, isClusterPollInFlight, isCollectionPaused, loadNotificationPolicy, loadSmtp, loadSmtpDeliveryStatus, loadThresholdPolicy, pauseTargetBackgroundPolling, pollOne, saveEmailSettings, saveNotificationPolicy, saveThresholdPolicy, setCollectionPause} from './runtime.mjs';
import {log} from './log.mjs';
import {normalizeRoleGroups, publicIdentity, sameWindowsIdentity} from './auth.mjs';
import {normalizeNotificationPolicy, notificationPolicyFromLegacySmtp, notificationPolicySchemaForClient} from './notification-policy.mjs';
import {getClusterHistoryAsync, normalizeHistoryRange} from './history.mjs';
import {maintenanceSchemaForClient, maintenanceStatus, normalizeMaintenanceWindow} from './maintenance.mjs';
import {getSystemStatus, readCheckedLifecycleStatus, runSystemSelfTest, systemStatusForRole} from './system-status.mjs';
import {collectionIdentityFromServiceStatus,getServiceIpcStatus,shareBriefly} from './service-health.mjs';
import {monitoringCapabilities, requireCapability} from './capabilities.mjs';
import {managedSessionProvider} from './managed-session-history.mjs';
import {permissionProofReady} from './permission-proof.mjs';
import {clusterEndpointIdentityProven, clusterToStandaloneIdentityProven, standaloneToClusterIdentityProven} from './target-transition.mjs';
import {normalizeRdpCertificateFingerprint, probeRdpCertificate as probeRdpCertificateLive} from './rdp-certificate.mjs';
import {
  approvedRdpCertificateTarget,
  buildRemoteAccessLaunch,
  defaultRemoteAccessPolicy,
  normalizeDiscoveredRdpAddresses,
  normalizeRdpOverride,
  normalizeRemoteAccessPolicy,
  remoteAccessPolicyForRole,
  remoteAccessRoleAllowed,
  remoteAccessSecretFromEnv,
  resolveRdpReadiness
} from './remote-access.mjs';

const dependencyError = (label, error) => {
  const detail = String(error?.message || error || 'unknown error').replace(/[\r\n]+/g, ' ').slice(0, 1000);
  const failure=new HttpError(502, `${label}: ${detail}`);
  if(error?.code==='HYPERWATCH_IPC_OUTCOME_INDETERMINATE')failure.outcomeIndeterminate=true;
  return failure;
};
// SMTP test responses never echo the peer (banners, addresses, TLS detail).
// Only HyperWatch's own relay-policy refusal is shown, so an Admin can see why.
const smtpTestError = (label, error) => {
  const message = String(error?.message || '');
  if (/^SMTP relay policy [^\r\n]{1,300}$/.test(message)) return new HttpError(400, message);
  // The cause goes to the host log, which application Admins cannot read
  // remotely. src/smtp.mjs already redacts authentication replies.
  log.error(`${label}:`, message.replace(/[\r\n\0]+/g, ' ').slice(0, 500));
  return new HttpError(502, `${label}. The HyperWatch log on the server has the cause.`);
};
const identityMutationOutcomeIndeterminate = error =>
  error?.code === 'HYPERWATCH_IPC_OUTCOME_INDETERMINATE' ||
  error?.code === 'HYPERWATCH_IDENTITY_MUTATION_INDETERMINATE' ||
  /task mutation may have committed|outcome is indeterminate/i.test(String(error?.message || error || ''));
const requireInstalledCapability = targetType => {
  try { return requireCapability(targetType); }
  catch (error) { throw new HttpError(409,error.message); }
};

const decodePathSegment = value => {
  try {
    return decodeURIComponent(String(value || ''));
  } catch {
    throw new HttpError(400, 'Malformed URL path segment');
  }
};

const clusterTestsInFlight = new Set();
let standaloneClusterTestsInFlight = 0;
let collectionOperationsInFlight = 0;
let vaultReconciliationTimer=null;
let identityMutationInFlight = false;
let identityRestartPending = false;
const identityCollectionBlocked = () => identityMutationInFlight || identityRestartPending || isCollectionPaused();
const withPendingIdentityRestart = result => {
  if (!identityRestartPending || !result || typeof result !== 'object') return result;
  return {
    ...result,
    restartRequired:true,
    status:result.status && typeof result.status === 'object'
      ? {...result.status,restartRequired:true}
      : result.status
  };
};
// Permission checks prove only the Collector account that ran them. Remember
// that account, so a change made or finished outside a request clears them too.
const permissionProofIdentitySetting='collector-permission-proof-sid';
const bindPermissionProofIdentity = result => {
  const sid=String(result?.status?.configuredSid||'').trim().toUpperCase();
  if(!/^S-1-[0-9-]+$/.test(sid))return;
  const proven=getSetting(permissionProofIdentitySetting,null);
  if(proven===sid)return;
  if(proven)clearIntegratedClusterDiagnostics();
  saveSetting(permissionProofIdentitySetting,sid);
};
const managedStartupPauseReason = 'collection identity startup proof is pending';
const getCollectionIdentityStatusForRuntime = async () => {
  const result = await getCollectionIdentityStatus();
  bindPermissionProofIdentity(result);
  const runtimeMatchesConfigured = result?.restartRequired !== true && result?.status?.restartRequired !== true;
  // A later successful Status completes startup proof only when this runtime is
  // actually the configured identity. Grace/previous runtimes may query Status
  // but must not resume collection.
  if (runtimeMatchesConfigured) clearCollectionPause(managedStartupPauseReason);
  return withPendingIdentityRestart(result);
};
const readServiceIpcStatus = shareBriefly(() => getServiceIpcStatus());
const readCollectorVaultStatus = shareBriefly(() => getCollectorVaultStatus());
const getSystemDependencies = async () => {
  if(process.env.HYPERWATCH_CORE_SERVICE === 'true'){
    const serviceIpc=await readServiceIpcStatus();
    let vaultStatus;
    try{
      const raw=await readCollectorVaultStatus();
      vaultStatus={
        ok:raw?.ok===true,
        formatVersion:Number.isInteger(Number(raw?.formatVersion))?Number(raw.formatVersion):null,
        secretCount:Number.isInteger(Number(raw?.secretCount))?Number(raw.secretCount):null,
        error:null
      };
    }catch(error){
      vaultStatus={
        ok:false,formatVersion:null,secretCount:null,
        error:String(error?.message || error || 'Collector vault unavailable').replace(/[\r\n\0]+/g,' ').slice(0,500)
      };
    }
    const cleanup=vaultCleanupState();
    const vaultCleanup={
      ok:cleanup.failures.length===0,
      pendingCount:cleanup.failures.length,
      updatedAt:cleanup.updatedAt || null
    };
    return {
      serviceIpc,
      collectionIdentity:collectionIdentityFromServiceStatus(serviceIpc),
      vaultStatus,
      vaultCleanup
    };
  }
  try {
    return {
      serviceIpc:{mode:'legacy'},
      collectionIdentity:await getCollectionIdentityStatusForRuntime(),
      vaultStatus:null,
      vaultCleanup:null
    };
  } catch (error) {
    return {
      serviceIpc:{mode:'legacy'},
      collectionIdentity:{error:String(error?.message || error || 'Collection identity status unavailable').replace(/[\r\n]+/g,' ').slice(0,500)},
      vaultStatus:null,
      vaultCleanup:null
    };
  }
};
const beginIdentityBoundCollectionOperation = message => {
  if (identityCollectionBlocked() || collectionOperationsInFlight > 0) {
    throw new HttpError(409, message);
  }
  collectionOperationsInFlight++;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    collectionOperationsInFlight--;
  };
};
const withIdentityBoundCollectionOperation = async (message, action) => {
  const release=beginIdentityBoundCollectionOperation(message);
  try { return await action(); }
  finally { release(); }
};

const getLegacyCluster = id => {
  const target=getCluster(id);
  return target?.targetType === 'cluster' ? target : null;
};

const clusterProofFromSnapshot = snapshot => {
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) return null;
  const snapshotType=String(snapshot.targetType || 'cluster').trim().toLowerCase();
  const clusterIdentity=String(snapshot.clusterIdentity || '').trim().toLowerCase();
  if (snapshotType!=='cluster' || !clusterIdentity) return null;
  return {
    ok:true,
    clusterIdentity,
    clusterCanonicalName:String(snapshot.clusterCanonicalName || '').trim(),
    hostStableIdentities:Array.isArray(snapshot.nodes)
      ? snapshot.nodes.map(node=>String(node?.stableIdentity || '').trim()).filter(Boolean)
      : []
  };
};
const getPersistedClusterProof = id => {
  try { return clusterProofFromSnapshot(getLatestSnapshot(id)); }
  catch { return null; }
};
const getClusterByPersistedIdentity = clusterIdentity => {
  const normalized=String(clusterIdentity || '').trim().toLowerCase();
  if (!normalized) return null;
  for (const cluster of listClusters()) {
    if (
      cluster.targetType==='cluster' &&
      String(cluster.stableIdentity || '').trim().toLowerCase()===normalized
    ) {
      return cluster;
    }
    const proof=getPersistedClusterProof(cluster.id);
    if (proof?.clusterIdentity===normalized) return cluster;
  }
  return null;
};
const getDurableClusterIdentity = id => {
  const target=getCluster(id);
  const targetIdentity=target?.targetType==='cluster'
    ? String(target.stableIdentity || '').trim().toLowerCase()
    : '';
  if(targetIdentity) return targetIdentity;
  return String(getPersistedClusterProof(id)?.clusterIdentity || '').trim().toLowerCase();
};
const requirePersistedClusterIdentity = (id, proof, message) => {
  const durableIdentity=getDurableClusterIdentity(id);
  if (!durableIdentity) return;
  const observedClusterIdentities=[
    proof?.clusterIdentity,
    proof?.diagnosticClusterIdentity,
    proof?.snapshotClusterIdentity
  ]
    .map(value=>String(value || '').trim().toLowerCase())
    .filter(Boolean);
  if (observedClusterIdentities.some(value=>value!==durableIdentity)) {
    throw new HttpError(409, message);
  }
};
const clusterDiagnosticsMayPersist = (id, proof) => {
  const durableIdentity=getDurableClusterIdentity(id);
  const diagnosticClusterIdentity=String(
    proof?.diagnosticClusterIdentity || proof?.diagnostics?.clusterIdentity || ''
  ).trim().toLowerCase();
  if (!durableIdentity) {
    // With no historical anchor, persist diagnostics only when the independent
    // diagnostic and snapshot surfaces agreed on one cluster GUID. Other failed
    // diagnostics remain response-only until the environment identity is proven.
    return Boolean(
      proof?.clusterIdentityConsistent === true &&
      diagnosticClusterIdentity &&
      diagnosticClusterIdentity===String(proof?.clusterIdentity || '').trim().toLowerCase()
    );
  }
  return Boolean(
    diagnosticClusterIdentity &&
    diagnosticClusterIdentity===durableIdentity
  );
};

const mapTargetUniquenessConflict = (error,{endpoint='',stableIdentity='',currentId='' }={}) => {
  const endpointConflict=endpoint ? getTargetByEndpoint(endpoint) : null;
  if(endpointConflict && endpointConflict.id!==currentId){
    return new HttpError(409,'That Hyper-V endpoint is already configured');
  }
  const identityConflict=stableIdentity ? getTargetByStableIdentity(stableIdentity) : null;
  if(identityConflict && identityConflict.id!==currentId){
    return new HttpError(409,'That Hyper-V environment stable identity is already configured under another endpoint.');
  }
  return error;
};

const monitoringTargetFields = Object.freeze([
  'id','name','endpoint','pollIntervalSeconds','enabled','createdAt','lastAttemptAt',
  'lastSuccessfulPollAt','lastPollAt','lastError','targetType','consecutiveFailures'
]);

const monitoringSnapshotFields = Object.freeze([
  'clusterId','clusterName','targetId','targetName','targetType','collectedAt','collection',
  'nodes','csvs','vms','storage','vmInventory','nodeInventory','csvInventory',
  'clusterStateEvidence','trendStatus','quorum','cau','capacity','placement','health','alerts'
]);

const targetForClient = (target, role = null) => {
  if (!target) return target;
  const {credentialSecretRef,...safe}=target;
  if (role !== 'Admin') {
    return Object.fromEntries(
      monitoringTargetFields
        .filter(field=>Object.hasOwn(safe,field))
        .map(field=>[field,safe[field]])
    );
  }
  return {
    ...safe,
    credentialConfigured:String(target.authenticationMode || 'integrated')==='stored' && Boolean(credentialSecretRef)
  };
};

const snapshotForClient = (snapshot, role = null) => {
  if (!snapshot || typeof snapshot !== 'object' || role === 'Admin') return snapshot;
  const monitoringSnapshot=Object.fromEntries(
    monitoringSnapshotFields
      .filter(field=>Object.hasOwn(snapshot,field))
      .map(field=>[field,snapshot[field]])
  );
  if (snapshot.collection && typeof snapshot.collection === 'object') {
    monitoringSnapshot.collection=Object.fromEntries(
      ['endpoint','mode','targetType']
        .filter(field=>Object.hasOwn(snapshot.collection,field))
        .map(field=>[field,snapshot.collection[field]])
    );
  }
  if (Array.isArray(snapshot.nodes)) {
    monitoringSnapshot.nodes=snapshot.nodes.map(node=>{
      if (!node || typeof node !== 'object') return node;
      const {stableIdentity,...monitoringNode}=node;
      return monitoringNode;
    });
  }
  return monitoringSnapshot;
};

const targetResponseForClient = (target, role, snapshot = undefined) => ({
  ...targetForClient(target,role),
  ...(snapshot === undefined ? {} : {snapshot:snapshotWithRemoteAccess(target.id,snapshot,role)})
});

const firstRunReadiness=async()=>{
  const capabilities=monitoringCapabilities();
  let identityResult=null,identityError=null;
  try{identityResult=await getCollectionIdentityStatusForRuntime();}
  catch(error){identityError=String(error?.message||error||'Collection identity status unavailable').replace(/[\r\n\0]+/g,' ').slice(0,500);}
  // Read targets after the identity: a changed account clears their proofs.
  const targets=listTargets().map(target=>targetForClient(target,'Admin'));
  const identityStatus=identityResult?.status&&typeof identityResult.status==='object'?identityResult.status:identityResult||{};
  const integratedReady=['gmsa','service-account'].includes(String(identityStatus?.configuredKind||'')) &&
    identityStatus?.serviceManaged===true && identityStatus?.running!==false && identityStatus?.restartRequired!==true;
  const targetAuthenticationReady=targets.every(target=>{
    if(target.targetType==='cluster')return integratedReady;
    return target.authenticationMode==='stored'
      ? target.credentialConfigured===true
      : integratedReady;
  });
  const capabilityAuthenticationReady=capabilities.includes('cluster')
    ? integratedReady
    : targets.length
      ? targetAuthenticationReady
      : true;
  const environmentReady=targets.length>0;
  const permissionReady=environmentReady&&targets.every(target=>permissionProofReady(target.lastDiagnostics,target.targetType,target.stableIdentity??null));
  const items=[
    {id:'access',label:'Administrator access',ready:true,detail:'Your current Windows session has HyperWatch Admin access.'},
    {id:'authentication',label:'Collection authentication',ready:capabilityAuthenticationReady,detail:capabilityAuthenticationReady
      ? 'Authentication is configured for the installed monitoring capabilities.'
      : identityError||(capabilities.includes('cluster')
        ? 'Cluster monitoring needs a domain gMSA or service account. Open Connections and set it under Primary collection identity.'
        : 'Open Connections and set the Collector identity, or a stored Windows credential on each standalone host.')},
    {id:'environment',label:'Hyper-V environment',ready:environmentReady,detail:environmentReady
      ? `${targets.length} environment${targets.length===1?'':'s'} configured.`
      : 'Add at least one Hyper-V environment.'},
    {id:'permissions',label:'Permission validation',ready:permissionReady,detail:permissionReady
      ? 'Collection permissions are validated for every configured environment.'
      : environmentReady?'Open Connections and click Test permissions on each environment.':'Permission validation begins after an environment is added.'}
  ];
  return {
    complete:items.every(item=>item.ready===true),
    capabilities,
    items
  };
};

const normalizeStoredCredentialInput = body => {
  const username=String(body?.credentialUsername ?? body?.username ?? '').trim();
  const password=String(body?.password ?? '');
  if(!username || username.length>256 || /[\r\n\0]/.test(username)){
    throw new HttpError(400,'Stored Windows credential username is invalid');
  }
  if(!password || password.length>4096 || /[\r\n\0]/.test(password)){
    throw new HttpError(400,'Stored Windows credential password is invalid');
  }
  return {username,password};
};

const normalizeTargetAuthentication = (body,targetType,{allowPassword=false}={}) => {
  const authenticationMode=String(body?.authenticationMode || 'integrated').trim().toLowerCase();
  if(!['integrated','stored'].includes(authenticationMode)){
    throw new HttpError(400,'Authentication mode must be integrated or stored');
  }
  if(targetType==='cluster' && authenticationMode!=='integrated'){
    throw new HttpError(400,'Failover Cluster targets require integrated authentication');
  }
  if(authenticationMode==='integrated'){
    if(body && ['credentialUsername','username','password','credentialSecretRef'].some(key=>Object.hasOwn(body,key))){
      throw new HttpError(400,'Stored credential fields require authenticationMode=stored');
    }
    return {authenticationMode:'integrated',credentialUsername:null,password:null};
  }
  if(targetType!=='standalone')throw new HttpError(400,'Stored credentials are supported only for standalone Hyper-V');
  if(!allowPassword)throw new HttpError(409,'Stored credential changes require the target authentication workflow');
  const credential=normalizeStoredCredentialInput(body);
  return {authenticationMode:'stored',credentialUsername:credential.username,password:credential.password};
};

async function storeTrackedTargetCredential(binding){
  const secretRef=crypto.randomUUID();
  const deadline=new Date(Date.now()+15000).toISOString();
  const reconcileAfter=new Date(Date.now()+635000).toISOString();
  // Write ahead of IPC: a timeout does not prove the service failed to commit.
  // Keep ambiguous outcomes pending rather than declaring an absent file clean
  // while the original service operation may still be running.
  recordVaultCleanupFailure({...binding,secretRef,reconcileAfter,operation:'target-store-pending',
    error:new Error('Credential storage outcome is pending; reconcile the reserved reference before clearing cleanup state.')});
  try{
    const stored=await storeTargetCredential({...binding,secretRef,deadline});
    if(stored?.secretRef!==secretRef)throw new Error('Collector vault did not return the reserved credential reference.');
    return stored;
  }catch(error){
    recordVaultCleanupFailure({...binding,secretRef,operation:'target-store-outcome-unknown',
      error:new Error('Credential storage could not be confirmed; the reserved reference requires reconciliation.')});
    throw error;
  }
}

async function compensateNewVaultSecret(binding,originalError,operation){
  try{
    await deleteTargetCredential(binding);
    clearVaultCleanupFailure(binding.secretRef);
  }catch(cleanupError){
    const failure=recordVaultCleanupFailure({
      operation,targetId:binding.targetId,secretRef:binding.secretRef,error:cleanupError
    });
    throw new HttpError(
      500,
      `HyperWatch could not complete the target change and could not prove cleanup of the newly stored credential. The vault is degraded until the orphan is remediated. Cleanup: ${failure.error}`
    );
  }
  throw originalError;
}

const sameStableIdentity=(expected,observed)=>
  Boolean(
    String(expected || '').trim() &&
    String(observed || '').trim() &&
    String(expected).trim().toLowerCase()===String(observed).trim().toLowerCase()
  );

const MAX_OPEN_MAINTENANCE_WINDOWS = 500;

function remoteAccessSetupSelection() {
  return externalGatewaySetupSelection(process.env, getSetting('remote-access-setup-selection', null));
}

function loadRemoteAccessPolicy() {
  const selection = remoteAccessSetupSelection();
  const fallback = selection
    ? {...defaultRemoteAccessPolicy(), gatewayMode:'external-linux', baseUrl:selection.baseUrl, enabled:false}
    : defaultRemoteAccessPolicy();
  const policy = normalizeRemoteAccessPolicy(getSetting('remote-access-policy', fallback));
  // Existing policy remains authoritative. Never silently switch its endpoint,
  // but never launch through an older policy while new Setup intent awaits review.
  return selection?.pending ? {...policy, enabled:false} : policy;
}

function remoteAccessPolicyStatus() {
  try {
    return {policy:loadRemoteAccessPolicy(), setupSelection:remoteAccessSetupSelection(), error:null};
  } catch (error) {
    return {
      policy:null, setupSelection:null,
      error:String(error?.message || error || 'Remote access policy is invalid').replace(/[\r\n]+/g, ' ').slice(0, 500)
    };
  }
}

function invalidRemoteAccessPolicyReadiness(error = null) {
  return {
    available:false,
    state:'broker-not-ready',
    target:null,
    source:null,
    reason:error
      ? `Remote access policy is invalid: ${error}`
      : 'Remote access policy is invalid; an Admin must correct it.'
  };
}

function loadRemoteAccessOverrides({repair = false} = {}) {
  let stored;
  try {
    stored = getSetting('remote-access-overrides', {});
  } catch (error) {
    if (repair) return {};
    throw error;
  }
  return stored && typeof stored === 'object' && !Array.isArray(stored) ? stored : {};
}

function remoteAccessSecretStatus() {
  try {
    return {configured:Boolean(remoteAccessSecretFromEnv()), error:null};
  } catch (error) {
    return {configured:false, error:String(error?.message || error || 'Invalid Guacamole secret').slice(0, 500)};
  }
}

let installedGatewayBinding=null;
// HW-20: whether the installed local gateway could be enabled, independent of the
// saved mode, so the Admin can switch to local WSL and enable it in one save.
function localGatewayRuntimeAvailable() {
  try { return isInstalledGatewayServerBinding(installedGatewayBinding) && installedGatewayBinding.installedRuntimeAvailable===true; }
  catch { return false; }
}
function remoteAccessGatewayStatus(policy) {
  try {
    if(policy.gatewayMode==='local-wsl'){
      const available=isInstalledGatewayServerBinding(installedGatewayBinding) && installedGatewayBinding.installedRuntimeAvailable===true;
      return {mode:'local-wsl',baseUrl:'',available:policy.enabled===true && available,installedRuntimeAvailable:available,guestSessionVerified:false,
        state:!available?'not-installed':policy.enabled===true?'available':'disabled',
        message:available?'The installed native gateway is running. Each session requires fresh native and guest checks.':'The installed native gateway is unavailable.'};
    }
    return gatewayStatus({configuration:gatewayConfigurationFor(policy), enabled:policy.enabled,
      secretHex:remoteAccessSecretFromEnv() || '', receipt:getSetting('remote-access-gateway-receipt', null)});
  } catch {
    return {available:false, guestSessionVerified:false, state:'unverified', message:'Gateway configuration could not be verified.'};
  }
}

function gatewayConfigurationFor(policy) {
  return normalizeGatewayConfiguration({mode:policy.gatewayMode ?? (policy.baseUrl ? 'external-linux' : 'core-only'), baseUrl:policy.baseUrl});
}

function remoteAccessOverrideFor(clusterId, vmId) {
  const overrides = loadRemoteAccessOverrides();
  const cluster = overrides[String(clusterId)] || {};
  return typeof cluster === 'object' && !Array.isArray(cluster) ? String(cluster[String(vmId)] || '') : '';
}

// Admin-approved RDP certificates: {clusterId:{vmId:{target,fingerprint,approvedBy,approvedAt}}}.
function loadRemoteAccessCertificates() {
  const stored = getSetting('remote-access-certificates', {});
  return stored && typeof stored === 'object' && !Array.isArray(stored) ? stored : {};
}

function remoteAccessCertificateFor(clusterId, vmId, certificates = null) {
  const all = certificates || loadRemoteAccessCertificates();
  const cluster = all[String(clusterId)];
  if (!cluster || typeof cluster !== 'object' || Array.isArray(cluster)) return null;
  return Object.hasOwn(cluster, String(vmId)) ? cluster[String(vmId)] : null;
}

function setRemoteAccessCertificate(clusterId, vmId, approval) {
  const next = {...loadRemoteAccessCertificates()};
  const cluster = next[clusterId] && typeof next[clusterId] === 'object' && !Array.isArray(next[clusterId]) ? {...next[clusterId]} : {};
  if (approval) cluster[vmId] = approval;
  else delete cluster[vmId];
  if (Object.keys(cluster).length) next[clusterId] = cluster;
  else delete next[clusterId];
  saveSetting('remote-access-certificates', next);
}

function remoteAccessReadinessFor(clusterId, vm, policy = null, snapshot = null, context = null) {
  const evidence=snapshotActionEligibility(context?.cluster||getCluster(clusterId),snapshot,vm);
  if(!evidence.available)return evidence;
  let normalizedPolicy;
  try {
    normalizedPolicy = policy
      ? normalizeRemoteAccessPolicy(policy)
      : loadRemoteAccessPolicy();
  } catch (error) {
    return invalidRemoteAccessPolicyReadiness(
      String(error?.message || error || '').replace(/[\r\n]+/g, ' ').slice(0, 300) || null
    );
  }

  const secret = context?.secret || remoteAccessSecretStatus();
  if (normalizedPolicy.enabled && !remoteAccessGatewayStatus(normalizedPolicy).available) {
    return {available:false, state:'broker-not-ready', target:null, source:null,
      reason:'Gateway HTTPS and key pairing require a current successful check.'};
  }
  if (normalizedPolicy.enabled && normalizedPolicy.gatewayMode!=='local-wsl' && !secret.configured) {
    return {
      available:false,
      state:'broker-not-ready',
      target:null,
      source:null,
      reason:secret.error || 'Guacamole JSON authentication secret is not configured.'
    };
  }

  let override = '';
  try {
    if(context?.overrideError)throw Error('Invalid saved overrides');
    override = context ? String(context.overrides?.[String(clusterId)]?.[String(vm?.id)]||'') : remoteAccessOverrideFor(clusterId, vm?.id);
  } catch {
    return {
      available:false,
      state:'invalid-target',
      target:null,
      source:null,
      reason:'Saved RDP target state could not be read; an Admin must update or clear it.'
    };
  }

  let certificate = null;
  try {
    certificate = remoteAccessCertificateFor(clusterId, vm?.id, context?.certificates || null);
  } catch {
    certificate = null;
  }
  return resolveRdpReadiness(vm, {override,policy:normalizedPolicy,certificate});
}

function snapshotMatchesCurrentTargetIdentity(cluster,snapshot) {
  if (!cluster || !snapshot || typeof snapshot !== 'object') return false;
  const snapshotType=String(snapshot.targetType || 'cluster').toLowerCase();
  const currentType=String(cluster.targetType || 'cluster').toLowerCase();
  if (snapshotType!==currentType) return false;
  const durableIdentity=String(cluster.stableIdentity || '').trim().toLowerCase();
  if (!durableIdentity) return true;
  const snapshotIdentity=String(
    currentType==='cluster' ? snapshot.clusterIdentity : snapshot.stableIdentity
  ).trim().toLowerCase();
  return Boolean(snapshotIdentity && snapshotIdentity===durableIdentity);
}

function snapshotWithRemoteAccess(clusterId, snapshot, role = null) {
  if (!snapshot || typeof snapshot !== 'object') return snapshot;
  const cluster=getCluster(clusterId);
  if (cluster && !snapshotMatchesCurrentTargetIdentity(cluster,snapshot)) return undefined;
  const policyStatus = remoteAccessPolicyStatus();
  const context={cluster,secret:remoteAccessSecretStatus()};
  try{context.overrides=loadRemoteAccessOverrides();}catch{context.overrideError=true;}
  try{context.certificates=loadRemoteAccessCertificates();}catch{context.certificates={};}
  return snapshotForClient({
    ...snapshot,
    vms:(snapshot.vms || []).map(vm => {
      const readiness = policyStatus.policy
        ? remoteAccessReadinessFor(clusterId, vm, policyStatus.policy, snapshot, context)
        : invalidRemoteAccessPolicyReadiness(policyStatus.error);
      return {
        ...vm,
        rdp:{
          ...readiness,
          preferredTarget:context.overrideError ? null : String(context.overrides?.[String(clusterId)]?.[String(vm.id)]||''),
          approvedCertificate:(()=>{const saved=remoteAccessCertificateFor(clusterId,vm.id,context.certificates);
            return saved && typeof saved==='object' ? {target:String(saved.target||''),fingerprint:String(saved.fingerprint||''),approvedBy:String(saved.approvedBy||''),approvedAt:String(saved.approvedAt||'')} : null;})(),
          roleAllowed:policyStatus.policy
            ? remoteAccessRoleAllowed(role, policyStatus.policy)
            : false
        }
      };
    })
  },role);
}

function recordRemoteAccessFailure(req, cluster, vm, policy, failure, readiness = null) {
  const message = String(failure?.message || failure || 'Remote access launch failed').replace(/[\r\n]+/g, ' ').slice(0, 1000);
  try {
    const session = createRemoteAccessSession({
      id:crypto.randomUUID(),
      actor:req.hyperwatchUser?.name || 'unknown',
      role:req.hyperwatchUser?.role || 'unknown',
      clusterId:cluster.id,
      clusterName:cluster.name,
      vmId:String(vm.id),
      vmName:String(vm.name || ''),
      target:readiness?.target || '',
      provider:policy?.provider || 'guacamole',
      state:'failed',
      failure:message,
      startedAt:new Date().toISOString()
    });
    req.hyperwatchAuditDetails = {
      sessionId:session.id,
      clusterId:cluster.id,
      clusterName:cluster.name,
      vmId:String(vm.id),
      vmName:String(vm.name || ''),
      target:readiness?.target || null,
      targetSource:readiness?.source || null,
      provider:policy?.provider || 'guacamole',
      failure:message
    };
    return session;
  } catch (error) {
    log.error('Remote access failure metadata could not be persisted:', error);
    req.hyperwatchAuditDetails = {
      clusterId:cluster.id,
      clusterName:cluster.name,
      vmId:String(vm.id),
      vmName:String(vm.name || ''),
      provider:policy?.provider || 'guacamole',
      failure:message
    };
    return null;
  }
}

function setRemoteAccessOverride(clusterId, vmId, target) {
  const overrides = loadRemoteAccessOverrides({repair:true});
  const next = {...overrides};
  const cluster = next[clusterId] && typeof next[clusterId] === 'object' && !Array.isArray(next[clusterId])
    ? {...next[clusterId]}
    : {};
  if (target) cluster[vmId] = target;
  else delete cluster[vmId];
  if (Object.keys(cluster).length) next[clusterId] = cluster;
  else delete next[clusterId];
  saveSetting('remote-access-overrides', next);
  return target;
}

function normalizeTargetType(value, fallback='cluster') {
  const targetType=String(value || fallback || 'cluster').trim().toLowerCase();
  if (!['cluster','standalone'].includes(targetType)) throw new HttpError(400,'Target type must be cluster or standalone');
  return targetType;
}

function normalizeClusterConnection(body, existing = null) {
  const endpoint = String(body.endpoint ?? existing?.endpoint ?? '').trim();
  if (!validEndpoint(endpoint)) throw new HttpError(400, 'Valid Hyper-V endpoint required');

  const requestedName = String(body.name ?? existing?.name ?? endpoint).replace(/[\r\n]+/g, ' ').trim();
  const rawInterval = body.pollIntervalSeconds ?? existing?.pollIntervalSeconds ?? 60;
  const requestedInterval = Number(rawInterval);
  if (!Number.isFinite(requestedInterval)) throw new HttpError(400, 'Polling interval must be a number');
  const collectionProfileId = String(body.collectionProfileId ?? existing?.collectionProfileId ?? 'primary').trim();
  if (collectionProfileId !== 'primary') throw new HttpError(400, 'Unknown collection identity profile');

  return {
    name: requestedName.slice(0, 80) || endpoint,
    endpoint,
    pollIntervalSeconds: Math.max(30, Math.min(3600, Math.round(requestedInterval))),
    enabled: body.enabled == null ? (existing?.enabled !== false) : body.enabled === true,
    collectionProfileId
  };
}


const smtpForClient=(smtp,policy,deliveryStatus)=>{
  const routed=smtpWithNotificationRouting(smtp,policy);
  const {password,...safe}=routed;
  return {
    ...safe,
    passwordConfigured:Boolean(smtp?.password),
    deliveryStatus
  };
};

function normalizeSmtp(body, existing, {requireDeliveryFields = true} = {}) {
  const passwordProvided=Object.prototype.hasOwnProperty.call(body || {},'password');
  const merged = {...defaultSmtp(), ...existing, ...body};
  const smtp = {
    enabled: merged.enabled === true,
    host: String(merged.host || '').trim(),
    port: Number(merged.port),
    security: String(merged.security || '').trim().toLowerCase(),
    auth: String(merged.auth || (merged.username ? 'login' : 'none')).trim().toLowerCase(),
    username: String(merged.username || ''),
    password: passwordProvided ? body.password : undefined,
    from: String(merged.from || '').trim(),
    to: String(merged.to || '').trim(),
    minSeverity: String(merged.minSeverity || '').trim().toLowerCase(),
    sendResolved: merged.sendResolved !== false,
    timeoutMs: Number(merged.timeoutMs),
    senderName: String(merged.senderName || 'HyperWatch').trim(),
    subjectPrefix: String(merged.subjectPrefix || '[HyperWatch]').trim(),
    dashboardUrl: String(merged.dashboardUrl || '').trim(),
    includeDashboardLink: merged.includeDashboardLink !== false
  };

  if (!Number.isInteger(smtp.port) || smtp.port < 1 || smtp.port > 65535) throw new HttpError(400, 'SMTP port is invalid');
  if (!Number.isInteger(smtp.timeoutMs) || smtp.timeoutMs < 1000 || smtp.timeoutMs > 60000) throw new HttpError(400, 'SMTP timeout must be between 1000 and 60000 ms');
  if (!['none', 'starttls', 'tls'].includes(smtp.security)) throw new HttpError(400, 'SMTP security mode is invalid');
  if (!['none', 'login'].includes(smtp.auth)) throw new HttpError(400, 'SMTP authentication mode is invalid');
  if (!['warning', 'critical'].includes(smtp.minSeverity)) throw new HttpError(400, 'SMTP minimum severity is invalid');

  for (const [label, value, max] of [
    ['SMTP server', smtp.host, 255],
    ['SMTP username', smtp.username, 320],
    ['From address', smtp.from, 320],
    ['Recipients', smtp.to, 4000]
  ]) {
    if (value.length > max || /[\r\n]/.test(value)) throw new HttpError(400, `${label} is invalid`);
  }

  if (!smtp.senderName || smtp.senderName.length > 80 || /[\r\n]/.test(smtp.senderName)) throw new HttpError(400, 'Sender name is invalid');
  if (smtp.subjectPrefix.length > 60 || /[\r\n]/.test(smtp.subjectPrefix)) throw new HttpError(400, 'Subject prefix is invalid');

  if (smtp.dashboardUrl) {
    try {
      const dashboard = new URL(smtp.dashboardUrl);
      if (!['http:', 'https:'].includes(dashboard.protocol)) throw new Error('scheme');
    } catch {
      throw new HttpError(400, 'HyperWatch URL must be a valid HTTP or HTTPS URL');
    }
  }

  if(passwordProvided){
    if(typeof body.password!=='string'||body.password.length>4096||/[\r\n\0]/.test(body.password)){
      throw new HttpError(400,'SMTP password is invalid');
    }
    if(smtp.auth==='login'&&!body.password){
      throw new HttpError(400,'SMTP password cannot be empty when explicitly supplied for LOGIN authentication');
    }
  }
  if (!passwordProvided && smtp.auth === 'login' && existing?.password) {
    const sameRelay = smtp.host.toLowerCase() === String(existing.host || '').trim().toLowerCase()
      && smtp.port === Number(existing.port)
      && smtp.security === String(existing.security || '').trim().toLowerCase();
    const previousAuth=String(existing.auth || (existing.username ? 'login' : 'none')).trim().toLowerCase();
    if (!sameRelay || previousAuth !== 'login' || smtp.username !== existing.username) {
      throw new HttpError(400,'Enter the SMTP password for the selected relay and LOGIN account.');
    }
    smtp.password=existing.password;
  }
  smtp.password=String(smtp.password||'');

  if (smtp.auth === 'none') {
    smtp.username = '';
    smtp.password = '';
  } else {
    if (!smtp.username) throw new HttpError(400, 'SMTP username is required for LOGIN authentication');
    if (!smtp.password) throw new HttpError(400, 'SMTP password is required for LOGIN authentication');
    if (smtp.security === 'none') throw new HttpError(400, 'SMTP password authentication requires TLS or STARTTLS');
  }

  if (requireDeliveryFields && smtp.enabled && (!smtp.host || !smtp.from || !smtp.to)) {
    throw new HttpError(400, 'Enabled SMTP requires a server, from address, and at least one recipient');
  }

  return smtp;
}


function notificationPolicyFromSmtpBody(body, current) {
  const next = {
    ...current,
    events: {...current.events},
    categories: {...current.categories},
    recipients: [...(current.recipients || [])]
  };
  if (Object.prototype.hasOwnProperty.call(body, 'minSeverity')) next.minSeverity = body.minSeverity;
  if (Object.prototype.hasOwnProperty.call(body, 'sendResolved')) next.events.resolved = body.sendResolved !== false;
  if (Object.prototype.hasOwnProperty.call(body, 'to')) next.recipients = body.to;
  try {
    return normalizeNotificationPolicy(next);
  } catch (error) {
    throw new HttpError(400, error.message);
  }
}

function smtpWithNotificationRouting(smtp, policy) {
  return {
    ...smtp,
    to: (policy.recipients || []).join(', '),
    minSeverity: policy.minSeverity,
    sendResolved: policy.events.resolved
  };
}

export async function safeConfigurationExport(version, authConfig) {
  const smtpStored=getSetting('smtp',{});
  const smtpSafe={
    enabled:smtpStored?.enabled === true,
    host:String(smtpStored?.host || ''),
    port:Number(smtpStored?.port || 25),
    security:String(smtpStored?.security || 'none'),
    auth:String(smtpStored?.auth || 'none'),
    username:String(smtpStored?.username || ''),
    from:String(smtpStored?.from || ''),
    to:String(smtpStored?.to || ''),
    minSeverity:String(smtpStored?.minSeverity || 'warning'),
    sendResolved:smtpStored?.sendResolved !== false,
    timeoutMs:Number(smtpStored?.timeoutMs || 10000),
    senderName:String(smtpStored?.senderName || 'HyperWatch'),
    subjectPrefix:String(smtpStored?.subjectPrefix || '[HyperWatch]'),
    dashboardUrl:String(smtpStored?.dashboardUrl || ''),
    includeDashboardLink:smtpStored?.includeDashboardLink !== false,
    passwordProtected:Boolean(smtpStored?.passwordEnc)
  };
  const storedNotificationPolicy=getSetting('notification-policy',null);
  const notificationSafe=storedNotificationPolicy
    ? normalizeNotificationPolicy(storedNotificationPolicy,{legacySmtp:smtpSafe})
    : notificationPolicyFromLegacySmtp(smtpSafe);
  const remote=remoteAccessPolicyStatus();
  let accessSafe;
  try{
    const live=await getAccessGroupStatus();
    accessSafe={
      state:'ready',
      groups:(live?.groups||[]).map(group=>({
        role:String(group.role||''),
        name:String(group.name||''),
        sid:String(group.sid||''),
        members:(group.members||[]).map(member=>({
          sid:String(member.sid||''),
          account:String(member.account||''),
          resolved:member.resolved===true
        }))
      }))
    };
  }catch(error){
    accessSafe={
      state:'unavailable',
      groups:[],
      error:String(error?.message||error||'Access state unavailable').replace(/[\r\n\0]+/g,' ').slice(0,500)
    };
  }
  const environments=listTargets().map(target=>({
    id:target.id,
    name:target.name,
    endpoint:target.endpoint,
    targetType:target.targetType || 'cluster',
    pollIntervalSeconds:target.pollIntervalSeconds,
    enabled:target.enabled,
    collectionProfileId:target.collectionProfileId
  }));
  return {
    formatVersion:1,
    exportedAt:new Date().toISOString(),
    applicationVersion:version,
    safeToShareWithinOperations:true,
    configuration:{
      monitoringCapabilities:monitoringCapabilities(),
      environments,
      // Preserve the v1 cluster-only field for existing consumers while the
      // neutral environments collection carries the schema-8 target model.
      clusters:environments.filter(target=>target.targetType==='cluster').map(({targetType,...target})=>target),
      access:{
        ...accessSafe,
        authentication:{mode:authConfig.mode,groupSource:authConfig.groupSource},
        recovery:'Elevated local RecoverAdmin against the Setup-owned HyperWatch Administrators group ledger'
      },
      thresholds:loadThresholdPolicy(),
      notifications:notificationSafe,
      smtp:smtpSafe,
      remoteAccess:{
        policy:remote.policy || defaultRemoteAccessPolicy(),
        policyError:remote.error || null,
        overrides:getSetting('remote-access-overrides',{})
      }
    },
    intentionallyExcluded:[
      'SQLite monitoring/history database',
      'SMTP plaintext password',
      'HyperWatch secret key material',
      'IIS proxy shared secret',
      'Guacamole JSON authentication secret',
      'host-specific collection identity credentials'
    ],
    recoveryNote:'This configuration export is not a complete disaster-recovery backup. Use System Administration backup for database and protected secret material.'
  };
}

function maintenanceForClient(window, now = new Date().toISOString()) {
  return {...window, status: maintenanceStatus(window, now)};
}

function validateMaintenanceInventory(window, {allowExistingResources = []} = {}) {
  if (window.scopeType === 'global') return null;
  const cluster = getCluster(window.clusterId);
  if (!cluster) throw new HttpError(404, 'Maintenance environment not found');
  if (window.scopeType !== 'resource') return cluster;

  const allowedMissing = new Set((allowExistingResources || []).map(resource =>
    `${String(resource?.kind || '').toLowerCase()}|${String(resource?.name || '').toLowerCase()}`
  ));
  const latestSnapshot = getLatestSnapshot(cluster.id);
  const snapshot = snapshotMatchesCurrentTargetIdentity(cluster,latestSnapshot) ? latestSnapshot : null;
  if (!snapshot) {
    const onlyExisting = (window.resources || []).every(resource =>
      allowedMissing.has(`${resource.kind}|${String(resource.name).toLowerCase()}`)
    );
    if (onlyExisting) return cluster;
    throw new HttpError(409, 'Current environment inventory is required before new resource maintenance can be configured');
  }

  const inventory = {
    csv: new Set((snapshot.csvs || []).map(item => String(item.name || '').toLowerCase())),
    host: new Set((snapshot.nodes || []).map(item => String(item.name || '').toLowerCase())),
    vm: new Set((snapshot.vms || []).map(item => String(item.name || '').toLowerCase()))
  };
  for (const resource of window.resources || []) {
    const resourceKey = `${resource.kind}|${String(resource.name || '').toLowerCase()}`;
    const names = inventory[resource.kind];
    if (!names?.has(String(resource.name || '').toLowerCase()) && !allowedMissing.has(resourceKey)) {
      throw new HttpError(400, `${resource.kind.toUpperCase()} resource not found in current environment inventory: ${resource.name}`);
    }
  }
  return cluster;
}

export function createApi(version, options = {}) {
  if(options.gatewayBinding!==undefined){
    if(!isInstalledGatewayServerBinding(options.gatewayBinding))throw new Error('GW_API_INSTALLED_BINDING_REQUIRED');
    if(installedGatewayBinding!==null && installedGatewayBinding!==options.gatewayBinding)throw new Error('GW_API_INSTALLED_BINDING_ALREADY_SET');
    installedGatewayBinding=options.gatewayBinding;
  }
  const probeRdpCertificate = typeof options.probeRdpCertificate === 'function' ? options.probeRdpCertificate : probeRdpCertificateLive;
  let gatewayCheckInFlight = false;
  if(process.env.HYPERWATCH_CORE_SERVICE==='true' && !vaultReconciliationTimer){
    const reconcile=()=>{
      if(identityCollectionBlocked() || collectionOperationsInFlight>0)return;
      void withIdentityBoundCollectionOperation('Vault reconciliation is already running',reconcileVaultReservations)
        .catch(error=>log.warn('Vault reconciliation remains pending:',error.message));
    };
    queueMicrotask(reconcile);
    vaultReconciliationTimer=setInterval(reconcile,30000);vaultReconciliationTimer.unref();
  }
  const authConfig = options.authConfig || {mode: 'unknown', groupSource: 'unknown', roleGroups: {Reader: [], Operator: [], Admin: []}, breakglass: {enabled: false}};

  return async function api(req, res, url) {
    try {
      if (req.method === 'GET' && url.pathname === '/api/auth/me') {
        return json(res, 200, publicIdentity(req.hyperwatchUser));
      }

      if (req.method === 'GET' && url.pathname === '/api/audit') {
        const requested = Number(url.searchParams.get('limit') || 100);
        return json(res, 200, {events: listAuditEvents(requested)});
      }

      if (url.pathname === '/api/settings/access' && req.method === 'GET') {
        try {
          const access=await getAccessGroupStatus();
          return json(res,200,{
            ...access,
            authentication:{mode:authConfig.mode,groupSource:authConfig.groupSource}
          });
        } catch (error) {
          throw dependencyError('Access status failed',error);
        }
      }

      if (url.pathname === '/api/settings/access' && req.method === 'PUT') {
        throw new HttpError(410,'Legacy AD role mappings are not supported by HyperWatch 1.3. Manage the owned local HyperWatch roles instead.');
      }

      if (url.pathname === '/api/settings/access/resolve' && req.method === 'POST') {
        const body=await readJsonObject(req);
        try{return json(res,200,await resolveAccessPrincipal(body));}
        catch(error){throw dependencyError('Windows principal resolution failed',error);}
      }

      if (url.pathname === '/api/settings/access/members' && req.method === 'POST') {
        const body=await readJsonObject(req);
        try{return json(res,200,await addAccessMember(body));}
        catch(error){
          const message=String(error?.message||error);
          if(/invalid|must be|could not be resolved|unavailable|missing|refus/i.test(message))throw new HttpError(409,message);
          throw dependencyError('Access member add failed',error);
        }
      }

      if (url.pathname === '/api/settings/access/members' && req.method === 'DELETE') {
        const body=await readJsonObject(req);
        try{
          return json(res,200,await removeAccessMember(body,{actorSid:req.hyperwatchUser?.sid||''}));
        }catch(error){
          const message=String(error?.message||error);
          if(/cannot remove|must retain|invalid|unavailable|missing|refus/i.test(message))throw new HttpError(409,message);
          throw dependencyError('Access member removal failed',error);
        }
      }

      if (url.pathname === '/api/settings/collection-identity' && req.method === 'GET') {
        try {
          return json(res, 200, await getCollectionIdentityStatusForRuntime());
        } catch (error) {
          throw dependencyError('Collection identity status failed', error);
        }
      }

      if (url.pathname === '/api/settings/collection-identity/validate' && req.method === 'POST') {
        const body = await readJsonObject(req);
        let normalized;
        try {
          normalized = normalizeCollectionIdentityRequest(body);
        } catch (error) {
          throw new HttpError(400, String(error?.message || error || 'Invalid collection identity request').replace(/[\r\n]+/g, ' ').slice(0, 1000));
        }
        try {
          return json(res, 200, await validateCollectionIdentity(normalized));
        } catch (error) {
          throw dependencyError('Collection identity validation failed', error);
        }
      }

      if (url.pathname === '/api/settings/collection-identity' && req.method === 'PUT') {
        const body = await readJsonObject(req);
        let normalized;
        try {
          normalized = normalizeCollectionIdentityRequest(body, {requirePassword:true});
        } catch (error) {
          throw new HttpError(400, String(error?.message || error || 'Invalid collection identity request').replace(/[\r\n]+/g, ' ').slice(0, 1000));
        }
        if (identityCollectionBlocked() || clusterTestsInFlight.size > 0 || standaloneClusterTestsInFlight > 0 || collectionOperationsInFlight > 0 || hasClusterPollsInFlight()) {
          throw new HttpError(409, 'Collection identity cannot be changed while collection work, a permission test, restart, or identity operation is in progress');
        }
        identityMutationInFlight = true;
        setCollectionPause('collection identity change is awaiting completion');
        try {
          const result = await applyCollectionIdentity(normalized);
          identityRestartPending = result.restartRequired === true;
          // Permission checks prove the account that ran them. Keep them only
          // when the change proved the same account, such as a new password.
          const previousSid = String(result.previousSid || '').toLowerCase();
          const permissionChecksCleared = !previousSid || previousSid !== String(result.status?.configuredSid || '').toLowerCase();
          if (permissionChecksCleared) clearIntegratedClusterDiagnostics();
          bindPermissionProofIdentity(result);
          if (!identityRestartPending) clearCollectionPause();
          return json(res, 200, {...result,permissionChecksCleared});
        } catch (error) {
          let pending = identityMutationOutcomeIndeterminate(error);
          if (!pending) {
            try {
              const status = await getCollectionIdentityStatus();
              pending = status?.restartRequired===true || status?.status?.restartRequired === true;
            } catch {}
          }
          identityRestartPending = pending;
          if (pending) {
            // The replacement account may already be configured.
            clearIntegratedClusterDiagnostics();
            // A sent credential mutation cannot be proven safe by a same-SID Status
            // read. Keep collection paused and use the managed restart path instead of
            // piling another request onto a helper operation that may still be finishing.
            setCollectionPause('collection identity change outcome is indeterminate; managed restart is required');
          } else {
            clearCollectionPause();
          }
          throw dependencyError('Collection identity update failed', error);
        } finally {
          identityMutationInFlight = false;
        }
      }

      if (url.pathname === '/api/settings/collection-identity/restart' && req.method === 'POST') {
        if (identityMutationInFlight || clusterTestsInFlight.size > 0 || standaloneClusterTestsInFlight > 0 || collectionOperationsInFlight > 0 || hasClusterPollsInFlight()) {
          throw new HttpError(409, 'HyperWatch cannot restart while collection work, a permission test, or identity operation is in progress');
        }
        const priorRestartPending = identityRestartPending;
        const priorCollectionPauseReason = String(getRuntimeStatus()?.collector?.pauseReason || '');
        identityMutationInFlight = true;
        setCollectionPause('collection identity restart is pending');
        let restartScheduled = false;
        let restartOutcomeIndeterminate = false;
        let restartConfirmed=false;
        try {
          const result = await restartCollectionIdentityRuntime();
          restartConfirmed=process.env.HYPERWATCH_CORE_SERVICE==='true' && result?.collectorRestarted===true && result?.status?.restartRequired!==true;
          restartScheduled = result?.restartScheduled === true;
          if (restartScheduled) {
            identityRestartPending = true;
            if (process.env.HYPERWATCH_MANAGED_RUNTIME === 'true') {
              // Exit the actual managed Node runtime after the HTTP response flushes.
              // Task Scheduler can stop only the PowerShell wrapper on some Windows
              // paths; self-exit prevents an orphaned old Node process from holding
              // port/runtime ownership while the replacement identity starts.
              let exitScheduled = false;
              const scheduleExit = () => {
                if (exitScheduled) return;
                exitScheduled = true;
                const timer = setTimeout(() => process.exit(0), 100);
                timer.unref?.();
              };
              const fallback = setTimeout(scheduleExit, 1500);
              fallback.unref?.();
              res.once('finish', () => {
                clearTimeout(fallback);
                scheduleExit();
              });
            }
          }
          return json(res, 200, result);
        } catch (error) {
          restartOutcomeIndeterminate = identityMutationOutcomeIndeterminate(error);
          if (restartOutcomeIndeterminate) {
            // The helper may have accepted the restart request even though transport
            // proof was lost. Keep collection fail-closed, but release the in-process
            // mutation lock so the managed restart can be retried if this runtime lives.
            identityRestartPending = true;
            setCollectionPause('collection identity restart outcome is indeterminate; retry the managed restart if this runtime remains active');
          }
          throw dependencyError('HyperWatch restart failed', error);
        } finally {
          // The helper must reply before stopping the process that owns this HTTP
          // request. Once restart is scheduled, keep both locks until Task Scheduler
          // terminates this runtime; the replacement process starts with fresh state.
          if (!restartScheduled) {
            identityMutationInFlight = false;
            if (!restartOutcomeIndeterminate) {
              if(restartConfirmed){identityRestartPending=false;clearCollectionPause();}
              else{
              identityRestartPending = priorRestartPending;
              if (priorCollectionPauseReason) {
                setCollectionPause(priorCollectionPauseReason);
              } else {
                clearCollectionPause('collection identity restart is pending');
              }
              }
            }
          }
        }
      }

      if (url.pathname === '/api/settings/remote-access' && req.method === 'GET') {
        const secret = remoteAccessSecretStatus();
        const policyStatus = remoteAccessPolicyStatus();
        return json(res, 200, {
          policy:policyStatus.policy || defaultRemoteAccessPolicy(),
          policyError:policyStatus.error,
          setupSelection:policyStatus.setupSelection,
          secretConfigured:secret.configured,
          secretError:secret.error,
          gateway:remoteAccessGatewayStatus(policyStatus.policy || defaultRemoteAccessPolicy()),
          localGatewayRuntimeAvailable:localGatewayRuntimeAvailable()
        });
      }

      if (url.pathname === '/api/settings/remote-access' && req.method === 'PUT') {
        const body = await readJsonObject(req);
        let policy;
        try {
          policy = normalizeRemoteAccessPolicy(body.policy ?? body);
          // Also validate legacy inferred-external policy; omission of the mode
          // must not retain the old HTTP exception or skip pairing admission.
          gatewayConfigurationFor(policy);
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        let selection;
        try { selection = remoteAccessSetupSelection(); }
        catch { throw new HttpError(409, 'The protected external gateway selection requires repair.'); }
        if (body.setupSelectionId !== undefined && (!selection || body.setupSelectionId !== selection.id)) {
          throw new HttpError(409, 'The selected external endpoint changed; reload and review it.');
        }
        if (selection?.pending) {
          if (policy.enabled || body.setupSelectionId !== selection.id ||
              gatewayConfigurationFor(policy).mode !== 'external-linux' || policy.baseUrl !== selection.baseUrl) {
            throw new HttpError(409, 'Review and save the endpoint selected by Setup with browser RDP disabled before checking and enabling it.');
          }
        }
        const secret = remoteAccessSecretStatus();
        if(policy.enabled && policy.gatewayMode==='local-wsl' && !remoteAccessGatewayStatus(policy).available){
          throw new HttpError(409,'The private installed native gateway must be running before enabling browser RDP.');
        }
        if (policy.enabled && policy.gatewayMode!=='local-wsl' && !secret.configured) {
          throw new HttpError(409, secret.error || 'Configure HYPERWATCH_GUACAMOLE_JSON_SECRET on the HyperWatch host before enabling browser RDP.');
        }
        if (policy.enabled && gatewayConfigurationFor(policy).mode === 'external-linux' &&
            !remoteAccessGatewayStatus({...policy, enabled:true}).available) {
          throw new HttpError(409, 'Check this saved external gateway and its paired key before enabling browser RDP.');
        }
        // Revoke first, then policy, then acknowledge last. A failure before the
        // last write retains the pending selection and disabled effective policy.
        if (selection?.pending || !policy.enabled) saveSetting('remote-access-gateway-receipt', null);
        saveSetting('remote-access-policy', policy);
        if (selection?.pending) saveSetting('remote-access-setup-selection', selection.id);
        req.hyperwatchAuditDetails = {
          provider:policy.provider,
          enabled:policy.enabled,
          allowOperator:policy.allowOperator,
          redirection:policy.redirection
        };
        return json(res, 200, {policy,setupSelection:remoteAccessSetupSelection(),secretConfigured:secret.configured,secretError:secret.error,gateway:remoteAccessGatewayStatus(policy),localGatewayRuntimeAvailable:localGatewayRuntimeAvailable()});
      }

      if (url.pathname === '/api/settings/remote-access/check-gateway' && req.method === 'POST') {
        await readJsonObject(req);
        if (gatewayCheckInFlight) throw new HttpError(409, 'A gateway check is already running.');
        gatewayCheckInFlight = true;
        try {
          // Revoke before reading configuration/key: even a malformed key or
          // corrupt saved policy must not resurrect earlier successful evidence.
          saveSetting('remote-access-gateway-receipt', null);
          let setupSelection;
          try { setupSelection = remoteAccessSetupSelection(); }
          catch { throw new HttpError(409, 'The protected external gateway selection requires repair.'); }
          if (setupSelection?.pending) throw new HttpError(409, 'Review and save the endpoint selected by Setup before checking it.');
          const policy = loadRemoteAccessPolicy();
          if(policy.gatewayMode==='local-wsl'){
            const gateway=remoteAccessGatewayStatus(policy);
            if(!gateway.installedRuntimeAvailable)throw new HttpError(409,'The private installed native gateway is unavailable.');
            return json(res,200,{gateway,guestSessionVerified:false});
          }
          let configuration, secretHex;
          try { configuration = gatewayConfigurationFor(policy); secretHex = remoteAccessSecretFromEnv() || ''; }
          catch { throw new HttpError(409, 'Save a valid gateway configuration and pair its launch key first.'); }
          const identity = gatewayConfigurationIdentity(configuration, secretHex);
          // Receipts are server-owned evidence, never request input.
          let receipt;
          try { receipt = await (options.testGatewayPairing || testGatewayPairing)({configuration, secretHex}); }
          catch (error) { throw new HttpError(502, error.message); }
          const currentPolicy = loadRemoteAccessPolicy();
          if (remoteAccessSetupSelection()?.pending || identity !== gatewayConfigurationIdentity(gatewayConfigurationFor(currentPolicy), remoteAccessSecretFromEnv() || '')) {
            throw new HttpError(409, 'Gateway configuration changed during its check. Check the saved configuration again.');
          }
          saveSetting('remote-access-gateway-receipt', receipt);
          req.hyperwatchAuditDetails = {gatewayMode:configuration.mode, status:receipt.status};
          return json(res, 200, {gateway:remoteAccessGatewayStatus(currentPolicy)});
        } finally { gatewayCheckInFlight = false; }
      }

      if (req.method === 'GET' && url.pathname === '/api/remote-access/sessions') {
        const requested = Number(url.searchParams.get('limit') || 100);
        return json(res, 200, {sessions:listRemoteAccessSessions(requested)});
      }

      if (req.method === 'GET' && url.pathname === '/api/system') {
        const {collectionIdentity,serviceIpc,vaultStatus,vaultCleanup}=await getSystemDependencies();
        const status = getSystemStatus({
          version,
          runtimeStatus:getRuntimeStatus(),
          smtpStatus:loadSmtpDeliveryStatus(),
          authConfig,
          collectionIdentity,
          serviceIpc,
          vaultStatus,
          vaultCleanup,
          lastSelfTest:getSetting('system-self-test',null)
        });
        return json(res, 200, systemStatusForRole(status, req.hyperwatchUser?.role));
      }

      if (req.method === 'POST' && url.pathname === '/api/system/self-test') {
        const lifecycle=await readCheckedLifecycleStatus();
        const {collectionIdentity,serviceIpc,vaultStatus,vaultCleanup}=await getSystemDependencies();
        const result=runSystemSelfTest({
          lifecycle,authConfig,runtimeStatus:getRuntimeStatus(),collectionIdentity,serviceIpc,vaultStatus,vaultCleanup
        });
        saveSetting('system-self-test',result);
        req.hyperwatchAuditDetails={ok:result.ok,failedChecks:result.checks.filter(check=>check.ok!==true).map(check=>check.id)};
        return json(res,result.ok?200:503,result);
      }

      if (req.method === 'POST' && url.pathname === '/api/system/backup') {
        let backup;
        try {
          backup=await withIdentityBoundCollectionOperation('Backup cannot start while another connection mutation is running',()=>createOperatorBackup(version));
        } catch (error) {
          const failure=dependencyError('HyperWatch backup failed',error);
          req.hyperwatchPrivilegedAction?.complete({
            outcome:failure.outcomeIndeterminate===true?'indeterminate':'failed',
            statusCode:failure.statusCode,
            details:{error:failure.message}
          });
          throw failure;
        }
        req.hyperwatchAuditDetails={
          schemaVersion:backup.manifest.schemaVersion,
          completeForRestore:backup.manifest.completeForRestore,
          reason:backup.manifest.reason
        };
        req.hyperwatchPrivilegedAction?.complete({outcome:'success',statusCode:201,details:req.hyperwatchAuditDetails});
        return json(res,201,{
          createdAt:backup.manifest.createdAt,
          schemaVersion:backup.manifest.schemaVersion,
          completeForRestore:backup.manifest.completeForRestore,
          sameHostRollbackReady:backup.manifest.sameHostRollbackReady,
          requiredExternalMaterial:backup.manifest.requiredExternalMaterial,
          validation:backup.validation.ok ? 'passed' : 'failed',
          backupPath:backup.backupDir
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/system/export') {
        return json(res,200,await safeConfigurationExport(version,authConfig));
      }

      if (req.method === 'GET' && url.pathname === '/api/health') {
        const database = checkDatabaseHealth();
        const runtime = getRuntimeStatus();
        // A managed runtime is not operationally ready until the configured
        // collection identity has proven itself through the LocalSystem helper.
        // Other intentional collection pauses do not make the process unhealthy.
        const collectionIdentityReady = runtime.collector?.pauseReason !== managedStartupPauseReason;
        const healthy = database.ok && collectionIdentityReady;
        return json(res, healthy ? 200 : 503, {
          ok: healthy,
          version,
          database,
          collectionIdentityReady,
          collectorMode: process.env.HYPERWATCH_COLLECTOR_MODE || (process.platform === 'win32' ? 'powershell' : 'mock')
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/capabilities') {
        return json(res,200,{monitoring:monitoringCapabilities()});
      }

      if(req.method==='GET'&&url.pathname==='/api/onboarding/readiness'){
        return json(res,200,await firstRunReadiness());
      }

      if (req.method === 'GET' && url.pathname === '/api/targets') {
        return json(res,200,listTargets().map(target=>targetResponseForClient(target,req.hyperwatchUser?.role,getLatestSnapshot(target.id))));
      }

      if (req.method === 'POST' && url.pathname === '/api/targets/test') {
        const body=await readJsonObject(req);
        const targetType=normalizeTargetType(body.targetType);
        const endpoint=String(body.endpoint || '').trim();
        if (!validEndpoint(endpoint)) throw new HttpError(400,'Valid Hyper-V endpoint required');
        try { requireCapability(targetType); }
        catch(error){ throw new HttpError(409,error.message); }
        const authentication=normalizeTargetAuthentication(body,targetType,{allowPassword:true});
        if (identityCollectionBlocked() || collectionOperationsInFlight > 0) throw new HttpError(409,'Target permissions cannot be tested while environment mutation or collection identity transition is in progress');
        standaloneClusterTestsInFlight++;
        let trust=null;
        try {
          trust=authentication.authenticationMode==='stored'?await createStoredTargetTrustScope(endpoint):null;
          const result=authentication.authenticationMode==='stored'
            ? await testStoredTarget({endpoint,username:authentication.credentialUsername,password:authentication.password},{trust})
            : await testTarget(targetType,endpoint);
          await trust?.close();
          return json(res,200,result);
        }
        catch(error){ throw dependencyError('Hyper-V environment access test failed',error); }
        finally {
          authentication.password=null;
          if(Object.hasOwn(body,'password'))body.password=null;
          standaloneClusterTestsInFlight--;
          await trust?.close();
        }
      }

      if (req.method === 'POST' && url.pathname === '/api/targets') {
        if (identityCollectionBlocked()) throw new HttpError(409,'Hyper-V environment cannot be added while collection identity restart is pending');
        const body=await readJsonObject(req);
        if (identityCollectionBlocked()) throw new HttpError(409,'Hyper-V environment cannot be added while collection identity restart is pending');
        const targetType=normalizeTargetType(body.targetType);
        const endpoint=String(body.endpoint || '').trim();
        if (!validEndpoint(endpoint)) throw new HttpError(400,'Valid Hyper-V endpoint required');
        try { requireCapability(targetType); }
        catch(error){ throw new HttpError(409,error.message); }
        if (getTargetByEndpoint(endpoint)) throw new HttpError(409,'That Hyper-V endpoint is already configured');
        const connection=normalizeClusterConnection({...body,enabled:body.enabled==null?true:body.enabled});
        const authentication=normalizeTargetAuthentication(body,targetType,{allowPassword:true});

        if (targetType === 'standalone') {
          return await withIdentityBoundCollectionOperation(
            'Standalone Hyper-V validation cannot start while collection identity restart is pending',
            async()=>{
              const targetId=crypto.randomUUID();
              let trust=null;
              try {
              trust=authentication.authenticationMode==='stored'?await createStoredTargetTrustScope(endpoint):null;
              let proof;
              try {
                proof=authentication.authenticationMode==='stored'
                  ? await testStoredTarget({endpoint,username:authentication.credentialUsername,password:authentication.password},{trust})
                  : await testTarget('standalone',endpoint);
              } catch(error) {
                throw dependencyError('Standalone Hyper-V access proof failed',error);
              } finally {
                if(authentication.authenticationMode!=='stored'){
                  authentication.password=null;
                  if(Object.hasOwn(body,'password'))body.password=null;
                }
              }
              if (proof.ok !== true || !proof.stableIdentity) {
                authentication.password=null;
                if(Object.hasOwn(body,'password'))body.password=null;
                throw new HttpError(409,'Standalone Hyper-V host must pass diagnostics, collection, and stable-identity consistency before it can be added.');
              }
              const stableIdentity=String(proof.stableIdentity).trim();
              const existingIdentity=getTargetByStableIdentity(stableIdentity);
              if(existingIdentity){
                authentication.password=null;
                if(Object.hasOwn(body,'password'))body.password=null;
                throw new HttpError(409,'That standalone Hyper-V host is already configured under another endpoint.');
              }

              let stored=null;
              if(authentication.authenticationMode==='stored'){
                try{
                  stored=await storeTrackedTargetCredential({
                    targetId,endpoint,username:authentication.credentialUsername,password:authentication.password
                  });
                }catch(error){
                  throw dependencyError('Stored Windows credential could not be committed to the Collector vault',error);
                }finally{
                  authentication.password=null;
                  if(Object.hasOwn(body,'password'))body.password=null;
                }
              }

              const target={
                id:targetId,...connection,targetType,stableIdentity,
                authenticationMode:authentication.authenticationMode,
                credentialUsername:authentication.authenticationMode==='stored'?authentication.credentialUsername:null,
                credentialSecretRef:stored?.secretRef || null,
                createdAt:new Date().toISOString(),lastError:null
              };
              try {
                insertTarget(target,{completeVaultReservation:Boolean(stored?.secretRef)});
                trust?.commit();
              } catch(error) {
                const mapped=mapTargetUniquenessConflict(error,{endpoint,stableIdentity});
                if(stored?.secretRef){
                  return await compensateNewVaultSecret({
                    secretRef:stored.secretRef,targetId,endpoint,username:authentication.credentialUsername
                  },mapped,'target-create-db-compensation');
                }
                throw mapped;
              }

              let snapshot=null;
              try { snapshot=await pollOne(getCluster(target.id)); } catch {}
              const committed=getCluster(target.id);
              return json(res,201,targetResponseForClient(committed,req.hyperwatchUser?.role,snapshot));
              }finally{
                authentication.password=null;
                if(Object.hasOwn(body,'password'))body.password=null;
                await trust?.close();
              }
            }
          );
        }

        if(authentication.authenticationMode!=='integrated'){
          throw new HttpError(400,'Failover Cluster targets require integrated authentication');
        }
        return await withIdentityBoundCollectionOperation(
          'Cluster Hyper-V validation cannot start while collection identity restart is pending',
          async()=>{
            let proof;
            try { proof=await testCluster(endpoint); }
            catch(error){ throw dependencyError('Cluster Hyper-V access proof failed',error); }
            if (
              proof?.ok !== true ||
              proof?.clusterIdentityConsistent !== true ||
              !String(proof?.clusterIdentity || '').trim()
            ) {
              throw new HttpError(409,'Cluster Hyper-V environment must pass diagnostics, collection, and consistent cluster-identity proof before it can be added.');
            }
            const existingClusterIdentity=getClusterByPersistedIdentity(proof.clusterIdentity);
            if (existingClusterIdentity) {
              throw new HttpError(409,'That failover cluster is already configured under another endpoint.');
            }

            const stableIdentity=String(proof.clusterIdentity).trim().toLowerCase();
            const existingIdentity=getTargetByStableIdentity(stableIdentity);
            if(existingIdentity){
              throw new HttpError(409,'That failover cluster is already configured under another endpoint.');
            }
            const target={
              id:crypto.randomUUID(),...connection,targetType,stableIdentity,
              authenticationMode:'integrated',credentialUsername:null,credentialSecretRef:null,
              createdAt:new Date().toISOString(),lastError:null
            };
            try { insertTarget(target); }
            catch(error){ throw mapTargetUniquenessConflict(error,{endpoint,stableIdentity}); }

            let snapshot=null;
            try {
              snapshot=await pollOne(target,{expectedClusterIdentity:proof.clusterIdentity});
            } catch(error) {
              if (error?.code==='HYPERWATCH_CLUSTER_IDENTITY_MISMATCH' || error?.code==='HYPERWATCH_CLUSTER_IDENTITY_UNPROVEN') {
                try {
                  deleteCluster(target.id);
                } catch(rollbackError) {
                  throw new HttpError(500,`Cluster identity changed before first committed poll and target rollback failed: ${String(rollbackError?.message || rollbackError || 'unknown rollback error').replace(/[\r\n]+/g,' ').slice(0,500)}`);
                }
                throw new HttpError(409,'Cluster identity changed or became unproven before the first committed poll; the environment was not saved.');
              }
            }
            return json(res,201,targetResponseForClient(getCluster(target.id),req.hyperwatchUser?.role,snapshot));
          }
        );
      }

      const targetMatch=url.pathname.match(/^\/api\/targets\/([^/]+)$/);
      if (targetMatch && req.method === 'GET') {
        const target=getCluster(targetMatch[1]);
        if (!target) throw new HttpError(404,'Hyper-V environment not found');
        return json(res,200,targetResponseForClient(target,req.hyperwatchUser?.role,getLatestSnapshot(target.id)));
      }
      if (targetMatch && req.method === 'PUT') {
        if (identityCollectionBlocked()) throw new HttpError(409,'Hyper-V environment cannot be changed while collection identity restart is pending');
        const body=await readJsonObject(req);
        if(collectionOperationsInFlight>0)throw new HttpError(409,'Hyper-V environment cannot be changed while another connection mutation is in progress');
        if (identityCollectionBlocked()) throw new HttpError(409,'Hyper-V environment cannot be changed while collection identity restart is pending');
        const existing=getCluster(targetMatch[1]);
        if (!existing) throw new HttpError(404,'Hyper-V environment not found');
        if(['authenticationMode','credentialUsername','credentialSecretRef','username','password'].some(key=>Object.hasOwn(body,key))){
          throw new HttpError(409,'Authentication changes require the dedicated target authentication workflow.');
        }
        if (clusterTestsInFlight.has(existing.id)) {
          throw new HttpError(409,'Hyper-V environment cannot be changed while a permission test is in progress');
        }
        if (body.targetType && normalizeTargetType(body.targetType,existing.targetType)!==existing.targetType) {
          throw new HttpError(409,'Changing environment type requires an identity-proven transition workflow, not a normal edit.');
        }
        const next=normalizeClusterConnection(body,existing);
        const duplicate=getTargetByEndpoint(next.endpoint);
        if (duplicate && duplicate.id!==existing.id) throw new HttpError(409,'That Hyper-V endpoint is already configured');
        let stableIdentity=existing.stableIdentity;
        const endpointChanged=existing.endpoint.localeCompare(next.endpoint,undefined,{sensitivity:'accent'})!==0;
        if(existing.authenticationMode==='stored' && endpointChanged){
          throw new HttpError(409,'Stored-credential endpoint changes require the target authentication workflow with credential re-entry.');
        }
        if (existing.targetType==='standalone' && endpointChanged) {
          return await withIdentityBoundCollectionOperation(
            'Standalone Hyper-V validation cannot start while collection identity restart is pending',
            async()=>{
              let proof;
              try { proof=await testTarget('standalone',next.endpoint); }
              catch(error){ throw dependencyError('Standalone Hyper-V endpoint proof failed',error); }
              if (proof.ok !== true || !proof.stableIdentity || (stableIdentity && proof.stableIdentity.toLowerCase()!==String(stableIdentity).toLowerCase())) {
                throw new HttpError(409,'Standalone endpoint change must pass diagnostics, collection, and match the environment stable identity.');
              }
              stableIdentity=proof.stableIdentity;
              const currentAfterProof=getCluster(existing.id);
              if (!currentAfterProof) throw new HttpError(409,'Hyper-V environment was removed while standalone validation was in progress.');
              if (currentAfterProof.configurationRevision!==existing.configurationRevision) {
                throw new HttpError(409,'Hyper-V environment configuration changed while standalone validation was in progress.');
              }
              if (
                currentAfterProof.targetType!==existing.targetType ||
                String(currentAfterProof.stableIdentity||'').toLowerCase()!==String(existing.stableIdentity||'').toLowerCase()
              ) {
                throw new HttpError(409,'Hyper-V environment identity changed while standalone validation was in progress.');
              }
              const currentNext=normalizeClusterConnection(body,currentAfterProof);
              if (isClusterPollInFlight(existing.id)) throw new HttpError(409,'Hyper-V environment cannot be changed while a poll is in progress');
              try { updateTargetConfiguration(existing.id,{...currentNext,targetType:currentAfterProof.targetType,stableIdentity}); }
              catch(error){ throw mapTargetUniquenessConflict(error,{endpoint:currentNext.endpoint,stableIdentity,currentId:existing.id}); }
              clearClusterDiagnostics(existing.id);
              return json(res,200,targetResponseForClient(getCluster(existing.id),req.hyperwatchUser?.role,getLatestSnapshot(existing.id)));
            }
          );
        }
        if (existing.targetType==='cluster' && endpointChanged) {
          return await withIdentityBoundCollectionOperation(
            'Cluster endpoint validation cannot start while collection identity restart is pending',
            async()=>{
              let currentProof=getPersistedClusterProof(existing.id),candidateProof;
              try {
                candidateProof=await testCluster(next.endpoint);
                if (!currentProof) currentProof=await testCluster(existing.endpoint);
              } catch(error) {
                throw dependencyError('Cluster endpoint identity proof failed',error);
              }
              requirePersistedClusterIdentity(
                existing.id,
                currentProof,
                'Cluster endpoint change refused: the current endpoint no longer matches the durable failover-cluster identity.'
              );
              requirePersistedClusterIdentity(
                existing.id,
                candidateProof,
                'Cluster endpoint change refused: the candidate endpoint does not match the durable failover-cluster identity.'
              );
              if (!clusterEndpointIdentityProven(currentProof,candidateProof)) {
                throw new HttpError(409,'Cluster endpoint change refused: the current and candidate endpoints were not proven to represent the same cluster membership.');
              }

              const currentAfterProof=getCluster(existing.id);
              if (!currentAfterProof) throw new HttpError(409,'Hyper-V environment was removed while cluster endpoint validation was in progress.');
              if (currentAfterProof.configurationRevision!==existing.configurationRevision) {
                throw new HttpError(409,'Hyper-V environment configuration changed while cluster endpoint validation was in progress.');
              }
              if (
                currentAfterProof.targetType!=='cluster' ||
                currentAfterProof.endpoint.localeCompare(existing.endpoint,undefined,{sensitivity:'accent'})!==0
              ) {
                throw new HttpError(409,'Cluster environment changed while endpoint validation was in progress.');
              }
              const currentDurableIdentity=String(currentAfterProof.stableIdentity || '').trim().toLowerCase();
              const provenClusterIdentity=String(candidateProof?.clusterIdentity || '').trim().toLowerCase();
              if (currentDurableIdentity && currentDurableIdentity!==provenClusterIdentity) {
                throw new HttpError(409,'Cluster identity changed while endpoint validation was in progress.');
              }
              const committedStableIdentity=currentDurableIdentity || provenClusterIdentity;
              const identityDuplicate=getClusterByPersistedIdentity(committedStableIdentity);
              if(identityDuplicate && identityDuplicate.id!==existing.id){
                throw new HttpError(409,'That failover cluster is already configured under another endpoint.');
              }
              const currentNext=normalizeClusterConnection(body,currentAfterProof);
              if (isClusterPollInFlight(existing.id)) throw new HttpError(409,'Hyper-V environment cannot be changed while a poll is in progress');
              try { updateTargetConfiguration(existing.id,{...currentNext,targetType:'cluster',stableIdentity:committedStableIdentity}); }
              catch(error){ throw mapTargetUniquenessConflict(error,{endpoint:currentNext.endpoint,stableIdentity:committedStableIdentity,currentId:existing.id}); }
              clearClusterDiagnostics(existing.id);
              return json(res,200,targetResponseForClient(getCluster(existing.id),req.hyperwatchUser?.role,getLatestSnapshot(existing.id)));
            }
          );
        }
        if (isClusterPollInFlight(existing.id)) throw new HttpError(409,'Hyper-V environment cannot be changed while a poll is in progress');
        try { updateTargetConfiguration(existing.id,{...next,targetType:existing.targetType,stableIdentity}); }
        catch(error){ throw mapTargetUniquenessConflict(error,{endpoint:next.endpoint,stableIdentity,currentId:existing.id}); }
        if (endpointChanged) clearClusterDiagnostics(existing.id);
        return json(res,200,targetResponseForClient(getCluster(existing.id),req.hyperwatchUser?.role,getLatestSnapshot(existing.id)));
      }
      if (targetMatch && req.method === 'DELETE') {
        const target=getCluster(targetMatch[1]);
        if (!target) throw new HttpError(404,'Hyper-V environment not found');
        if (isClusterPollInFlight(target.id)) {
          throw new HttpError(409,'Hyper-V environment cannot be deleted while a poll is in progress');
        }
        if (clusterTestsInFlight.has(target.id)) {
          throw new HttpError(409,'Hyper-V environment cannot be deleted while a permission test is in progress');
        }
        if(collectionOperationsInFlight>0){
          throw new HttpError(409,'Hyper-V environment cannot be deleted while another connection mutation is in progress');
        }

        return await withIdentityBoundCollectionOperation(
          'Hyper-V environment cannot be deleted while another connection mutation is in progress',async()=>{
          let vaultDeleted=false;
          try{
            if(target.authenticationMode==='stored'){
              try{
                await deleteTargetCredential({
                  secretRef:target.credentialSecretRef,targetId:target.id,endpoint:target.endpoint,username:target.credentialUsername
                });
                vaultDeleted=true;
              }catch(error){
                throw dependencyError('Stored credential deletion could not be proven; target deletion was refused',error);
              }
              clearVaultCleanupFailure(target.credentialSecretRef);
              saveSetting('collector-vault-delete-proof:'+target.id,{
                secretRef:target.credentialSecretRef,endpoint:target.endpoint,username:target.credentialUsername,
                removedAt:new Date().toISOString()
              });
            }
            const cleanedThresholds=clearClusterThresholds(loadThresholdPolicy(),target.id);
            deleteCluster(target.id,{maintenanceActor:req.hyperwatchUser.name,thresholdPolicy:cleanedThresholds});
          }catch(error){
            if(vaultDeleted){
              recordVaultCleanupFailure({
                operation:'target-delete-db-after-vault-delete',
                targetId:target.id,secretRef:target.credentialSecretRef,
                error:new Error('Vault credential was deleted but target database deletion failed: '+String(error?.message||error||'unknown error'))
              });
            }
            throw error;
          }
          res.writeHead(204,securityHeaders);return res.end();
        });
      }

      const targetAuth=url.pathname.match(/^\/api\/targets\/([^/]+)\/auth$/);
      if(targetAuth && req.method==='PUT'){
        if(identityCollectionBlocked())throw new HttpError(409,'Target authentication cannot change while collection identity restart is pending');
        const body=await readJsonObject(req);
        const existing=getCluster(targetAuth[1]);
        if(!existing)throw new HttpError(404,'Hyper-V environment not found');
        if(existing.targetType!=='standalone')throw new HttpError(409,'Failover Cluster authentication is fixed to Integrated Collector Identity.');
        if(isClusterPollInFlight(existing.id)||clusterTestsInFlight.has(existing.id)||collectionOperationsInFlight>0){
          throw new HttpError(409,'Target authentication cannot change while collection or another connection mutation is in progress');
        }

        return await withIdentityBoundCollectionOperation(
          'Target authentication change cannot start while another connection mutation is in progress',
          async()=>{
            const requestedEndpoint=String(body.endpoint ?? existing.endpoint).trim();
            if(!validEndpoint(requestedEndpoint))throw new HttpError(400,'Valid Hyper-V endpoint required');
            const duplicate=getTargetByEndpoint(requestedEndpoint);
            if(duplicate && duplicate.id!==existing.id)throw new HttpError(409,'That Hyper-V endpoint is already configured');

            const requestedMode=String(body.authenticationMode || '').trim().toLowerCase();
            if(!['integrated','stored'].includes(requestedMode))throw new HttpError(400,'Authentication mode must be integrated or stored');
            let storedUsername='';
            let transientPassword='';
            let trust=null;
            const resumeBackgroundPolling=pauseTargetBackgroundPolling(existing.id);
            try{
              let proof;
              try{
                if(requestedMode==='stored'){
                  const credential=normalizeStoredCredentialInput(body);
                  storedUsername=credential.username;
                  transientPassword=credential.password;
                  credential.password='';
                  trust=await createStoredTargetTrustScope(requestedEndpoint);
                  proof=await testStoredTarget({endpoint:requestedEndpoint,username:storedUsername,password:transientPassword},{trust});
                }else{
                  if(['credentialUsername','username','password'].some(key=>Object.hasOwn(body,key))){
                    throw new HttpError(400,'Stored credential fields are not allowed when switching to integrated authentication');
                  }
                  proof=await testTarget('standalone',requestedEndpoint);
                }
              }catch(error){
                if(error instanceof HttpError)throw error;
                throw dependencyError('Standalone authentication proof failed',error);
              }

              if(proof?.ok!==true || !sameStableIdentity(existing.stableIdentity,proof.stableIdentity)){
                throw new HttpError(409,'Authentication change must pass diagnostics, collection, and match the existing standalone host stable identity.');
              }

              const currentAfterProof=getCluster(existing.id);
              if(!currentAfterProof)throw new HttpError(409,'Hyper-V environment was removed while authentication proof was in progress.');
              if(currentAfterProof.configurationRevision!==existing.configurationRevision){
                throw new HttpError(409,'Hyper-V environment configuration changed while authentication proof was in progress.');
              }

              let stored=null;
              if(requestedMode==='stored'){
                if(!transientPassword){
                  throw new HttpError(500,'Stored credential transaction lost its transient password before vault commit.');
                }
                try{
                  stored=await storeTrackedTargetCredential({
                    targetId:existing.id,endpoint:requestedEndpoint,
                    username:storedUsername,password:transientPassword
                  });
                }catch(error){
                  throw dependencyError('Stored Windows credential could not be committed to the Collector vault',error);
                }finally{
                  transientPassword='';
                }
              }

              const currentBeforeCommit=getCluster(existing.id);
              if(!currentBeforeCommit || currentBeforeCommit.configurationRevision!==existing.configurationRevision || isClusterPollInFlight(existing.id)){
                if(stored?.secretRef){
                  await compensateNewVaultSecret({
                    secretRef:stored.secretRef,targetId:existing.id,endpoint:requestedEndpoint,username:storedUsername
                  },new HttpError(409,'Hyper-V environment configuration changed or collection started before authentication commit.'),'target-auth-race-compensation');
                }
                throw new HttpError(409,'Hyper-V environment configuration changed or collection started before authentication commit.');
              }

              const priorRef=currentBeforeCommit.credentialSecretRef;
              const priorUsername=currentBeforeCommit.credentialUsername;
              const priorEndpoint=currentBeforeCommit.endpoint;
              try{
                updateTargetConfiguration(existing.id,{
                  ...currentBeforeCommit,
                  endpoint:requestedEndpoint,
                  authenticationMode:requestedMode,
                  credentialUsername:requestedMode==='stored'?storedUsername:null,
                  credentialSecretRef:requestedMode==='stored'?stored.secretRef:null
                },{commitCredentialChange:true});
                trust?.commit();
              }catch(error){
                if(stored?.secretRef){
                  await compensateNewVaultSecret({
                    secretRef:stored.secretRef,targetId:existing.id,endpoint:requestedEndpoint,username:storedUsername
                  },error,'target-auth-db-compensation');
                }
                throw error;
              }

              let cleanup={ok:true};
              if(priorRef){
                try{
                  await deleteTargetCredential({
                    secretRef:priorRef,targetId:existing.id,endpoint:priorEndpoint,username:priorUsername
                  });
                  clearVaultCleanupFailure(priorRef);
                }catch(error){
                  const failure=recordVaultCleanupFailure({
                    operation:'target-auth-retire-old-secret',targetId:existing.id,secretRef:priorRef,error
                  });
                  cleanup={ok:false,pending:true,error:failure.error};
                }
              }
              const committed=getCluster(existing.id);
              req.hyperwatchAuditDetails={
                targetId:existing.id,targetType:'standalone',authenticationMode:requestedMode,
                endpointChanged:requestedEndpoint.toLowerCase()!==existing.endpoint.toLowerCase(),
                credentialRotated:requestedMode==='stored',cleanupPending:cleanup.ok!==true
              };
              return json(res,cleanup.ok?200:202,{
                target:targetForClient(committed,req.hyperwatchUser?.role),
                cleanup
              });
            }finally{
              transientPassword='';
              if(Object.hasOwn(body,'password'))body.password=null;
              try{await trust?.close();}finally{resumeBackgroundPolling();}
            }
          }
        );
      }

      const targetTransition=url.pathname.match(/^\/api\/targets\/([^/]+)\/transition$/);
      if (targetTransition && req.method === 'POST') {
        const body=await readJsonObject(req);
        const existing=getCluster(targetTransition[1]);
        if (!existing) throw new HttpError(404,'Hyper-V environment not found');
        const targetType=normalizeTargetType(body.targetType,existing.targetType);
        if (targetType===existing.targetType) throw new HttpError(409,'Hyper-V environment is already the requested type.');
        try { requireCapability(targetType); }
        catch(error){ throw new HttpError(409,error.message); }
        if (targetType==='cluster' && existing.authenticationMode==='stored') {
          throw new HttpError(409,'A failover cluster cannot use a stored Windows credential. Set the authentication of this host to the primary collection identity first, then change its type.');
        }
        if (isClusterPollInFlight(existing.id) || identityCollectionBlocked() || clusterTestsInFlight.has(existing.id)) {
          throw new HttpError(409,'Hyper-V environment cannot transition while collection, permission testing, or identity mutation is in progress.');
        }
        const endpoint=String(body.endpoint || '').trim();
        if (!validEndpoint(endpoint)) throw new HttpError(400,'Valid Hyper-V endpoint required');
        const duplicate=getTargetByEndpoint(endpoint);
        if (duplicate && duplicate.id!==existing.id) throw new HttpError(409,'The transition endpoint is already configured as another Hyper-V environment.');
        const anchor=String(existing.stableIdentity || '').trim();
        if (existing.targetType==='standalone' && !anchor) {
          throw new HttpError(409,'Standalone-to-cluster transition cannot be proven because the existing host has no stable identity.');
        }

        return await withIdentityBoundCollectionOperation(
          'Environment transition validation cannot start while collection identity restart is pending',
          async()=>{
            let transitionStableIdentity=anchor;
            // Cluster proof is re-used after the branch to revalidate any durable
            // cluster identity that appeared while transition proof was running.
            let clusterProof=null;
            if (existing.targetType==='standalone' && targetType==='cluster') {
              let proof;
              try { proof=await testCluster(endpoint); }
              catch(error){ throw dependencyError('Cluster transition validation failed',error); }
              if (!standaloneToClusterIdentityProven(anchor, proof)) {
                throw new HttpError(409,'Cluster transition refused: the standalone host stable identity was not proven as a member of the target cluster.');
              }
              transitionStableIdentity=String(proof.clusterIdentity || '').trim().toLowerCase();
              if(!transitionStableIdentity){
                throw new HttpError(409,'Cluster transition refused: failover-cluster identity was not proven.');
              }
            } else if (existing.targetType==='cluster' && targetType==='standalone') {
              let standaloneProof;
              try {
                [clusterProof,standaloneProof]=await Promise.all([
                  testCluster(existing.endpoint),
                  testTarget('standalone',endpoint)
                ]);
              } catch(error) {
                throw dependencyError('Cluster-to-standalone transition proof failed',error);
              }
              requirePersistedClusterIdentity(
                existing.id,
                clusterProof,
                'Standalone transition refused: the configured cluster endpoint no longer matches the last proven failover-cluster identity.'
              );
              if (!clusterToStandaloneIdentityProven(clusterProof,standaloneProof)) {
                throw new HttpError(409,'Standalone transition refused: the selected host was not proven as a member of the current cluster with a successful standalone collection proof.');
              }
              transitionStableIdentity=String(standaloneProof.stableIdentity || '').trim();
            } else {
              throw new HttpError(409,'Unsupported Hyper-V environment transition.');
            }

            const currentAfterProof=getCluster(existing.id);
            if (!currentAfterProof) throw new HttpError(409,'Hyper-V environment was removed while transition validation was in progress.');
            // The transition request carries editable connection fields captured before
            // the slow identity proof. Reject any concurrent configuration mutation
            // instead of silently overwriting it with stale request state.
            if (currentAfterProof.configurationRevision!==existing.configurationRevision) {
              throw new HttpError(409,'Hyper-V environment configuration changed while transition validation was in progress.');
            }
            if (currentAfterProof.targetType!==existing.targetType) {
              throw new HttpError(409,'Hyper-V environment type changed while transition validation was in progress.');
            }
            if (
              existing.targetType==='standalone' &&
              String(currentAfterProof.stableIdentity||'').toLowerCase()!==anchor.toLowerCase()
            ) {
              throw new HttpError(409,'Hyper-V environment identity changed while transition validation was in progress.');
            }
            if (
              existing.targetType==='cluster' &&
              currentAfterProof.endpoint.localeCompare(existing.endpoint,undefined,{sensitivity:'accent'})!==0
            ) {
              throw new HttpError(409,'Cluster endpoint changed while transition membership validation was in progress.');
            }
            if (existing.targetType==='cluster') {
              const currentDurableIdentity=String(currentAfterProof.stableIdentity || '').trim().toLowerCase();
              const provenClusterIdentity=String(clusterProof?.clusterIdentity || '').trim().toLowerCase();
              if (currentDurableIdentity && currentDurableIdentity!==provenClusterIdentity) {
                throw new HttpError(409,'Cluster identity changed while transition membership validation was in progress.');
              }
            }
            if (isClusterPollInFlight(existing.id)) throw new HttpError(409,'Hyper-V environment cannot transition while a poll is in progress.');
            const next=normalizeClusterConnection({...currentAfterProof,...body,endpoint},currentAfterProof);
            try { updateTargetConfiguration(existing.id,{...next,targetType,stableIdentity:transitionStableIdentity}); }
            catch(error){ throw mapTargetUniquenessConflict(error,{endpoint:next.endpoint,stableIdentity:transitionStableIdentity,currentId:existing.id}); }
            clearClusterDiagnostics(existing.id);
            let snapshot=null;
            try { snapshot=await pollOne(getCluster(existing.id)); }
            catch {
              // The transition itself is already committed. A post-commit poll failure
              // is recorded on the target by pollOne and must not turn a successful
              // mutation into a misleading 5xx response.
            }
            return json(res,200,{
              ...targetForClient(getCluster(existing.id),req.hyperwatchUser?.role),
              // A transition can commit successfully even when the immediate
              // post-commit poll fails. Return explicit null so browser state
              // cannot retain a snapshot from the previous target model.
              snapshot:snapshotWithRemoteAccess(existing.id,snapshot,req.hyperwatchUser?.role) || null
            });
          }
        );
      }

      const targetRefresh=url.pathname.match(/^\/api\/targets\/([^/]+)\/refresh$/);
      if (targetRefresh && req.method === 'POST') {
        if (identityCollectionBlocked()) throw new HttpError(409,'Hyper-V environment cannot be refreshed while collection identity restart is pending');
        const target=getCluster(targetRefresh[1]);
        if (!target) throw new HttpError(404,'Hyper-V environment not found');
        try { return json(res,200,snapshotWithRemoteAccess(target.id,await pollOne(target),req.hyperwatchUser?.role)); }
        catch(error){ throw dependencyError('Hyper-V environment refresh failed',error); }
      }
      const targetTest=url.pathname.match(/^\/api\/targets\/([^/]+)\/test$/);
      if (targetTest && req.method === 'POST') {
        const target=getCluster(targetTest[1]);
        if (!target) throw new HttpError(404,'Hyper-V environment not found');
        if (identityCollectionBlocked() || collectionOperationsInFlight > 0) throw new HttpError(409,'Target permissions cannot be tested while environment mutation or collection identity transition is in progress');
        if (clusterTestsInFlight.has(target.id)) throw new HttpError(409,'A permission test is already running for this Hyper-V environment');
        clusterTestsInFlight.add(target.id);
        try {
          const testedType=target.targetType;
          const testedEndpoint=target.endpoint;
          const result=target.authenticationMode==='stored'
            ? await testConfiguredTarget(target)
            : await testTarget(testedType,testedEndpoint);
          if (testedType==='cluster') {
            requirePersistedClusterIdentity(
              target.id,
              result,
              'Cluster permission test refused: the configured endpoint no longer matches the last proven failover-cluster identity.'
            );
          } else if(result.ok===false && !String(result.stableIdentity || '').trim()) {
            // A failed transport cannot establish identity. Show its diagnostic
            // without replacing the last identity-proven permission evidence.
            return json(res,200,result);
          } else if(!sameStableIdentity(target.stableIdentity,result.stableIdentity)) {
            throw new HttpError(409,'Standalone permission test refused: the configured endpoint no longer matches the saved host stable identity.');
          }
          const current=getCluster(target.id);
          if (
            current &&
            current.targetType===testedType &&
            current.endpoint.localeCompare(testedEndpoint,undefined,{sensitivity:'accent'})===0 &&
            result.diagnostics &&
            (testedType!=='cluster' || clusterDiagnosticsMayPersist(target.id,result))
          ) {
            saveClusterDiagnostics(target.id,result.diagnostics,result.diagnostics.checkedAt);
          }
          return json(res,200,result);
        } catch(error){
          if (error instanceof HttpError) throw error;
          throw dependencyError('Hyper-V environment access test failed',error);
        }
        finally { clusterTestsInFlight.delete(target.id); }
      }

      if (req.method === 'GET' && url.pathname === '/api/clusters') {
        return json(res, 200, listClusters().map(cluster => targetResponseForClient(cluster,req.hyperwatchUser?.role,getLatestSnapshot(cluster.id))));
      }

      if (req.method === 'GET' && url.pathname === '/api/alerts') {
        return json(res, 200, listActiveAlerts());
      }

      if (req.method === 'GET' && url.pathname === '/api/history') {
        const clusterId = String(url.searchParams.get('clusterId') || '').trim();
        if (!clusterId) throw new HttpError(400, 'clusterId is required');
        const cluster = getCluster(clusterId);
        if (!cluster) throw new HttpError(404, 'Hyper-V environment not found');
        const range = String(url.searchParams.get('range') || '24h');
        try {
          const history = await getClusterHistoryAsync(clusterId, range);
          return json(res, 200, {cluster:{id:cluster.id,name:cluster.name}, ...history});
        } catch (error) {
          if (/History range must be/.test(String(error?.message || error))) throw new HttpError(400, error.message);
          throw dependencyError('Historical telemetry query failed', error);
        }
      }

      if (req.method === 'GET' && url.pathname === '/api/timeline') {
        const clusterId = String(url.searchParams.get('clusterId') || '').trim();
        if (clusterId && !getCluster(clusterId)) throw new HttpError(404, 'Hyper-V environment not found');
        let range;
        try {
          range = normalizeHistoryRange(String(url.searchParams.get('range') || '24h'));
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const since = new Date(Date.now() - range.hours * 3600000).toISOString();
        return json(res, 200, {
          range:range.key,
          events:listOperationalEvents({
            clusterId,
            since,
            kind:String(url.searchParams.get('kind') || ''),
            limit:Number(url.searchParams.get('limit') || 500)
          })
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/alerts/history') {
        let range;
        try {
          range = normalizeHistoryRange(String(url.searchParams.get('range') || '30d'));
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const since = new Date(Date.now() - range.hours * 3600000).toISOString();
        const clusterId = String(url.searchParams.get('clusterId') || '').trim();
        if (clusterId && !getCluster(clusterId)) throw new HttpError(404, 'Hyper-V environment not found');
        const fingerprint = String(url.searchParams.get('fingerprint') || '');
        return json(res, 200, {
          range:range.key,
          alerts:listAlertHistory({
            clusterId,
            since,
            severity:String(url.searchParams.get('severity') || ''),
            category:String(url.searchParams.get('category') || ''),
            resource:String(url.searchParams.get('resource') || ''),
            state:String(url.searchParams.get('state') || ''),
            search:String(url.searchParams.get('search') || ''),
            limit:Number(url.searchParams.get('limit') || 500)
          }),
          events:listAlertEvents({clusterId,fingerprint,since,limit:Number(url.searchParams.get('eventLimit') || 1000)})
        });
      }

      const alertAcknowledgeMatch = url.pathname.match(/^\/api\/alerts\/([^/]+)\/acknowledge$/);
      if (alertAcknowledgeMatch && req.method === 'POST') {
        const body = await readJsonObject(req);
        const note = String(body.note || '').trim();
        if (note.length > 2000) throw new HttpError(400, 'Acknowledgement note must be 2000 characters or fewer');
        const fingerprint = decodePathSegment(alertAcknowledgeMatch[1]);
        const result = acknowledgeAlert(fingerprint, req.hyperwatchUser?.name || 'unknown', note);
        if (!result) throw new HttpError(404, 'Alert not found');
        if (!result.active) throw new HttpError(409, 'Resolved alerts cannot be acknowledged');
        req.hyperwatchAuditDetails = {
          fingerprint,
          clusterId:result.clusterId,
          resource:result.resource,
          title:result.title,
          note:note || null
        };
        return json(res, 200, result);
      }

      const alertNoteMatch = url.pathname.match(/^\/api\/alerts\/([^/]+)\/notes$/);
      if (alertNoteMatch && req.method === 'POST') {
        const body = await readJsonObject(req);
        const note = String(body.note || '').trim();
        if (!note) throw new HttpError(400, 'Operator note is required');
        if (note.length > 2000) throw new HttpError(400, 'Operator note must be 2000 characters or fewer');
        const fingerprint = decodePathSegment(alertNoteMatch[1]);
        const result = addAlertNote(fingerprint, req.hyperwatchUser?.name || 'unknown', note);
        if (!result) throw new HttpError(404, 'Alert not found');
        req.hyperwatchAuditDetails = {fingerprint,note};
        return json(res, 201, result);
      }

      if (req.method === 'GET' && url.pathname === '/api/maintenance') {
        const now = new Date().toISOString();
        const current = listMaintenanceWindows({includeEnded:false, now, limit:500});
        if (req.hyperwatchUser?.role === 'Reader') {
          return json(res, 200, {
            windows: current
              .map(window => maintenanceForClient(window, now))
              .filter(window => window.status === 'active')
              .map(window => ({
                id:window.id,
                scopeType:window.scopeType,
                clusterId:window.clusterId,
                clusterName:window.clusterName,
                resources:window.resources,
                startsAt:window.startsAt,
                endsAt:window.endsAt,
                reason:window.reason,
                status:window.status
              })),
            suppressed:[],
            schema:maintenanceSchemaForClient()
          });
        }

        const history = listEndedMaintenanceWindows(now, 200);
        const byId = new Map([...current, ...history].map(window => [window.id, window]));
        return json(res, 200, {
          windows: [...byId.values()].map(window => maintenanceForClient(window, now)),
          suppressed: listSuppressedNotifications(100),
          schema: maintenanceSchemaForClient()
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/maintenance') {
        const body = await readJsonObject(req);
        let normalized;
        try {
          normalized = normalizeMaintenanceWindow(body);
        } catch (error) {
          throw new HttpError(400, error.message);
        }

        const now = new Date().toISOString();
        if (
          maintenanceStatus(normalized, now) !== 'ended' &&
          listMaintenanceWindows({includeEnded:false, now, limit:MAX_OPEN_MAINTENANCE_WINDOWS}).length >= MAX_OPEN_MAINTENANCE_WINDOWS
        ) {
          throw new HttpError(409, `HyperWatch supports at most ${MAX_OPEN_MAINTENANCE_WINDOWS} active or scheduled maintenance windows at once`);
        }

        const cluster = validateMaintenanceInventory(normalized);
        const created = insertMaintenanceWindow(
          {id: crypto.randomUUID(), ...normalized, clusterName: cluster?.name || ''},
          req.hyperwatchUser.name
        );
        req.hyperwatchAuditDetails = {
          maintenanceId:created.id,
          scopeType:created.scopeType,
          clusterId:created.clusterId || null,
          reason:created.reason,
          status:maintenanceStatus(created)
        };
        queueMicrotask(() => drainNotificationOutbox().catch(() => {}));
        return json(res, 201, maintenanceForClient(created));
      }

      const maintenanceMatch = url.pathname.match(/^\/api\/maintenance\/([^/]+)$/);
      if (maintenanceMatch && req.method === 'PUT') {
        const body = await readJsonObject(req);
        // Re-read after the body wait so an explicit End, elapsed endsAt, or concurrent
        // edit cannot be overwritten by a request that captured an older window state.
        const existing = getMaintenanceWindow(maintenanceMatch[1]);
        if (!existing) throw new HttpError(404, 'Maintenance window not found');
        if (existing.endedAt || maintenanceStatus(existing) === 'ended') {
          throw new HttpError(409, 'Ended maintenance windows cannot be changed');
        }

        let normalized;
        try {
          normalized = normalizeMaintenanceWindow(
            {...existing, ...body},
            {defaultStartAt: existing.startsAt}
          );
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const existingStatus = maintenanceStatus(existing);
        if (existingStatus === 'active' && normalized.startsAt !== existing.startsAt) {
          throw new HttpError(409, 'The start time of active maintenance cannot be changed');
        }
        if (existingStatus !== 'ended' && maintenanceStatus(normalized) === 'ended') {
          throw new HttpError(409, existingStatus === 'upcoming'
            ? 'Upcoming maintenance cannot be cancelled by backdating it; use Cancel'
            : 'Active maintenance cannot be ended by backdating it; use End now');
        }
        const allowExistingResources = normalized.scopeType === 'resource' && normalized.clusterId === existing.clusterId
          ? existing.resources
          : [];
        const cluster = validateMaintenanceInventory(normalized, {allowExistingResources});
        let updated;
        try {
          updated = updateMaintenanceWindow(
            existing.id,
            {
              ...normalized,
              clusterName: normalized.scopeType === 'global' ? '' : (cluster?.name || existing.clusterName || '')
            },
            req.hyperwatchUser.name
          );
        } catch (error) {
          throw new HttpError(409, error.message);
        }
        req.hyperwatchAuditDetails = {
          maintenanceId:updated.id,
          scopeType:updated.scopeType,
          clusterId:updated.clusterId || null,
          reason:updated.reason,
          status:maintenanceStatus(updated)
        };
        return json(res, 200, maintenanceForClient(updated));
      }

      const maintenanceEndMatch = url.pathname.match(/^\/api\/maintenance\/([^/]+)\/end$/);
      if (maintenanceEndMatch && req.method === 'POST') {
        const existing = getMaintenanceWindow(maintenanceEndMatch[1]);
        if (!existing) throw new HttpError(404, 'Maintenance window not found');
        if (maintenanceStatus(existing) === 'ended') {
          req.hyperwatchAuditDetails = {
            maintenanceId:existing.id,
            scopeType:existing.scopeType,
            clusterId:existing.clusterId || null,
            reason:existing.reason,
            status:'ended',
            noChange:true
          };
          return json(res, 200, maintenanceForClient(existing));
        }
        const ended = endMaintenanceWindow(existing.id, req.hyperwatchUser.name);
        req.hyperwatchAuditDetails = {
          maintenanceId:ended.id,
          scopeType:ended.scopeType,
          clusterId:ended.clusterId || null,
          reason:ended.reason,
          status:maintenanceStatus(ended)
        };
        queueMicrotask(() => drainNotificationOutbox().catch(() => {}));
        return json(res, 200, maintenanceForClient(ended));
      }

      if (req.method === 'POST' && url.pathname === '/api/clusters/test') {
        requireInstalledCapability('cluster');
        const body = await readJsonObject(req);
        const endpoint = String(body.endpoint || '').trim();
        if (!validEndpoint(endpoint)) throw new HttpError(400, 'Valid cluster endpoint required');
        if (identityCollectionBlocked() || collectionOperationsInFlight > 0) throw new HttpError(409, 'Cluster permissions cannot be tested while environment mutation or collection identity transition is in progress');

        // Standalone permission tests are not tied to a saved cluster ID, but they
        // still execute under the active collection identity. Track them so an
        // identity apply/restart cannot overlap and invalidate the result mid-test.
        standaloneClusterTestsInFlight++;
        try {
          return json(res, 200, await testCluster(endpoint));
        } catch (error) {
          throw dependencyError('Cluster access test failed', error);
        } finally {
          standaloneClusterTestsInFlight--;
        }
      }

      if (req.method === 'POST' && url.pathname === '/api/clusters') {
        requireInstalledCapability('cluster');
        if (identityCollectionBlocked()) throw new HttpError(409, 'Cluster cannot be added while collection identity restart is pending');
        const body = await readJsonObject(req);
        if (identityCollectionBlocked()) throw new HttpError(409, 'Cluster cannot be added while collection identity restart is pending');
        const endpoint = String(body.endpoint || '').trim();
        if (!validEndpoint(endpoint)) throw new HttpError(400, 'Valid cluster endpoint required');
        if (getClusterByEndpoint(endpoint)) throw new HttpError(409, 'That cluster endpoint is already configured');
        const connection = normalizeClusterConnection({...body, enabled: body.enabled == null ? true : body.enabled});

        return await withIdentityBoundCollectionOperation(
          'Cluster Hyper-V validation cannot start while collection identity restart is pending',
          async()=>{
            let proof;
            try { proof=await testCluster(endpoint); }
            catch(error){ throw dependencyError('Cluster Hyper-V access proof failed',error); }
            if (
              proof?.ok !== true ||
              proof?.clusterIdentityConsistent !== true ||
              !String(proof?.clusterIdentity || '').trim()
            ) {
              throw new HttpError(409,'Cluster Hyper-V environment must pass diagnostics, collection, and consistent cluster-identity proof before it can be added.');
            }
            const existingClusterIdentity=getClusterByPersistedIdentity(proof.clusterIdentity);
            if (existingClusterIdentity) {
              throw new HttpError(409,'That failover cluster is already configured under another endpoint.');
            }

            const stableIdentity=String(proof.clusterIdentity).trim().toLowerCase();
            const cluster = {
              id: crypto.randomUUID(),
              ...connection,
              targetType:'cluster',
              stableIdentity,
              createdAt: new Date().toISOString(),
              lastError: null
            };

            try { insertCluster(cluster); }
            catch(error){ throw mapTargetUniquenessConflict(error,{endpoint,stableIdentity}); }
            let snapshot=null;
            try {
              snapshot=await pollOne(cluster,{expectedClusterIdentity:proof.clusterIdentity});
            } catch(error) {
              if (error?.code==='HYPERWATCH_CLUSTER_IDENTITY_MISMATCH' || error?.code==='HYPERWATCH_CLUSTER_IDENTITY_UNPROVEN') {
                try {
                  deleteCluster(cluster.id);
                } catch(rollbackError) {
                  throw new HttpError(500,`Cluster identity changed before first committed poll and target rollback failed: ${String(rollbackError?.message || rollbackError || 'unknown rollback error').replace(/[\r\n]+/g,' ').slice(0,500)}`);
                }
                throw new HttpError(409,'Cluster identity changed or became unproven before the first committed poll; the environment was not saved.');
              }
            }
            return json(res,201,targetResponseForClient(getLegacyCluster(cluster.id),req.hyperwatchUser?.role,snapshot));
          }
        );
      }

      const clusterMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)$/);
      if (clusterMatch && req.method === 'GET') {
        const cluster = getLegacyCluster(clusterMatch[1]);
        if (!cluster) throw new HttpError(404, 'Cluster not found');
        return json(res, 200, targetResponseForClient(cluster,req.hyperwatchUser?.role,getLatestSnapshot(cluster.id)));
      }

      if (clusterMatch && req.method === 'PUT') {
        requireInstalledCapability('cluster');
        const body = await readJsonObject(req);
        // Body parsing yields to the event loop. Resolve the current row afterward so
        // concurrent partial updates compose against current state instead of reviving
        // stale endpoint/profile values captured before the await.
        const existing = getLegacyCluster(clusterMatch[1]);
        if (!existing) throw new HttpError(404, 'Cluster not found');
        const next = normalizeClusterConnection(body, existing);
        const duplicate = getClusterByEndpoint(next.endpoint);
        if (duplicate && duplicate.id !== existing.id) throw new HttpError(409, 'That cluster endpoint is already configured');

        if (isClusterPollInFlight(existing.id)) throw new HttpError(409, 'Cluster connection cannot be changed while a poll is in progress');
        if (clusterTestsInFlight.has(existing.id)) throw new HttpError(409, 'Cluster connection cannot be changed while a permission test is in progress');
        const endpointChanged = existing.endpoint.localeCompare(next.endpoint, undefined, {sensitivity:'accent'}) !== 0;

        if (endpointChanged) {
          return await withIdentityBoundCollectionOperation(
            'Cluster endpoint validation cannot start while collection identity restart is pending',
            async()=>{
              let currentProof=getPersistedClusterProof(existing.id),candidateProof;
              try {
                candidateProof=await testCluster(next.endpoint);
                if (!currentProof) currentProof=await testCluster(existing.endpoint);
              } catch(error) {
                throw dependencyError('Cluster endpoint identity proof failed',error);
              }
              requirePersistedClusterIdentity(
                existing.id,
                currentProof,
                'Cluster endpoint change refused: the current endpoint no longer matches the durable failover-cluster identity.'
              );
              requirePersistedClusterIdentity(
                existing.id,
                candidateProof,
                'Cluster endpoint change refused: the candidate endpoint does not match the durable failover-cluster identity.'
              );
              if (!clusterEndpointIdentityProven(currentProof,candidateProof)) {
                throw new HttpError(409,'Cluster endpoint change refused: the current and candidate endpoints were not proven to represent the same cluster membership.');
              }

              const currentAfterProof=getLegacyCluster(existing.id);
              if (!currentAfterProof) throw new HttpError(409,'Cluster was removed or changed type while endpoint validation was in progress.');
              if (currentAfterProof.configurationRevision!==existing.configurationRevision) {
                throw new HttpError(409,'Cluster configuration changed while endpoint validation was in progress.');
              }
              if (currentAfterProof.endpoint.localeCompare(existing.endpoint,undefined,{sensitivity:'accent'})!==0) {
                throw new HttpError(409,'Cluster endpoint changed while endpoint validation was in progress.');
              }
              const currentDurableIdentity=String(currentAfterProof.stableIdentity || '').trim().toLowerCase();
              const provenClusterIdentity=String(candidateProof?.clusterIdentity || '').trim().toLowerCase();
              if (currentDurableIdentity && currentDurableIdentity!==provenClusterIdentity) {
                throw new HttpError(409,'Cluster identity changed while endpoint validation was in progress.');
              }
              const committedStableIdentity=currentDurableIdentity || provenClusterIdentity;
              const identityDuplicate=getClusterByPersistedIdentity(committedStableIdentity);
              if(identityDuplicate && identityDuplicate.id!==existing.id){
                throw new HttpError(409,'That failover cluster is already configured under another endpoint.');
              }
              const currentNext=normalizeClusterConnection(body,currentAfterProof);
              const currentDuplicate=getClusterByEndpoint(currentNext.endpoint);
              if (currentDuplicate && currentDuplicate.id!==existing.id) throw new HttpError(409,'That cluster endpoint is already configured');
              if (isClusterPollInFlight(existing.id)) throw new HttpError(409,'Cluster connection cannot be changed while a poll is in progress');
              if (clusterTestsInFlight.has(existing.id)) throw new HttpError(409,'Cluster connection cannot be changed while a permission test is in progress');
              try { updateClusterConfiguration(existing.id,{...currentNext,targetType:'cluster',stableIdentity:committedStableIdentity}); }
              catch(error){ throw mapTargetUniquenessConflict(error,{endpoint:currentNext.endpoint,stableIdentity:committedStableIdentity,currentId:existing.id}); }
              clearClusterDiagnostics(existing.id);
              return json(res,200,targetResponseForClient(getLegacyCluster(existing.id),req.hyperwatchUser?.role,getLatestSnapshot(existing.id)));
            }
          );
        }

        updateClusterConfiguration(existing.id, next);
        return json(res, 200, targetResponseForClient(getLegacyCluster(existing.id),req.hyperwatchUser?.role,getLatestSnapshot(existing.id)));
      }

      if (clusterMatch && req.method === 'DELETE') {
        requireInstalledCapability('cluster');
        const cluster=getLegacyCluster(clusterMatch[1]);
        if (!cluster) throw new HttpError(404, 'Cluster not found');
        // Keep the legacy cluster surface under the same delete-vs-poll contract as
        // /api/targets. Otherwise an in-flight poll can recreate state after deletion.
        if (isClusterPollInFlight(cluster.id)) {
          throw new HttpError(409, 'Cluster cannot be deleted while a poll is in progress');
        }
        if (clusterTestsInFlight.has(cluster.id)) {
          throw new HttpError(409, 'Cluster cannot be deleted while a permission test is in progress');
        }
        const cleanedThresholds = clearClusterThresholds(loadThresholdPolicy(), cluster.id);
        deleteCluster(cluster.id, {maintenanceActor:req.hyperwatchUser.name,thresholdPolicy:cleanedThresholds});
        res.writeHead(204, securityHeaders);
        return res.end();
      }

      const refreshMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)\/refresh$/);
      if (refreshMatch && req.method === 'POST') {
        requireInstalledCapability('cluster');
        if (identityCollectionBlocked()) throw new HttpError(409, 'Cluster cannot be refreshed while collection identity restart is pending');
        const cluster = getLegacyCluster(refreshMatch[1]);
        if (!cluster) throw new HttpError(404, 'Cluster not found');
        try {
          return json(res, 200, snapshotWithRemoteAccess(cluster.id, await pollOne(cluster), req.hyperwatchUser?.role));
        } catch (error) {
          throw dependencyError('Cluster refresh failed', error);
        }
      }

      const testMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)\/test$/);
      if (testMatch && req.method === 'POST') {
        requireInstalledCapability('cluster');
        const cluster = getLegacyCluster(testMatch[1]);
        if (!cluster) throw new HttpError(404, 'Cluster not found');
        if (identityCollectionBlocked() || collectionOperationsInFlight > 0) throw new HttpError(409, 'Cluster permissions cannot be tested while environment mutation or collection identity transition is in progress');
        if (clusterTestsInFlight.has(cluster.id)) throw new HttpError(409, 'A permission test is already running for this cluster');
        clusterTestsInFlight.add(cluster.id);
        try {
          const testedEndpoint = cluster.endpoint;
          const result = await testCluster(testedEndpoint);
          requirePersistedClusterIdentity(
            cluster.id,
            result,
            'Cluster permission test refused: the configured endpoint no longer matches the last proven failover-cluster identity.'
          );
          const current = getCluster(cluster.id);
          if (
            current &&
            current.endpoint.localeCompare(testedEndpoint, undefined, {sensitivity:'accent'}) === 0 &&
            result.diagnostics &&
            clusterDiagnosticsMayPersist(cluster.id,result)
          ) {
            saveClusterDiagnostics(cluster.id, result.diagnostics, result.diagnostics.checkedAt);
          }
          return json(res, 200, result);
        } catch (error) {
          if (error instanceof HttpError) throw error;
          throw dependencyError('Cluster access test failed', error);
        } finally {
          clusterTestsInFlight.delete(cluster.id);
        }
      }

      const rediscoverMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)\/rediscover$/);
      if (rediscoverMatch && req.method === 'POST') {
        requireInstalledCapability('cluster');
        if (identityCollectionBlocked()) throw new HttpError(409, 'Cluster cannot be rediscovered while collection identity restart is pending');
        const cluster = getLegacyCluster(rediscoverMatch[1]);
        if (!cluster) throw new HttpError(404, 'Cluster not found');
        try {
          const snapshot = await pollOne(cluster);
          return json(res, 200, targetResponseForClient(getCluster(cluster.id),req.hyperwatchUser?.role,snapshot));
        } catch (error) {
          throw dependencyError('Cluster rediscovery failed', error);
        }
      }

      const rdpTargetMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)\/vms\/([^/]+)\/rdp$/);
      if (rdpTargetMatch && req.method === 'PUT') {
        const body = await readJsonObject(req);
        let preferredTarget;
        try {
          preferredTarget = normalizeRdpOverride(body.preferredTarget || '');
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        // Reading the body yields to the event loop. Re-resolve cluster and inventory
        // afterward so a concurrent configuration change/delete cannot authorize a
        // persistent override using stale pre-body evidence.
        const cluster = getCluster(rdpTargetMatch[1]);
        if (!cluster) throw new HttpError(404, 'Hyper-V environment not found');
        const snapshot = getLatestSnapshot(cluster.id);
        const vm = (snapshot?.vms || []).find(item => String(item.id) === rdpTargetMatch[2]);
        if (!vm) throw new HttpError(404, 'VM not found in current environment inventory');
        const actionEvidence=snapshotActionEligibility(cluster,snapshot,vm);
        if(!actionEvidence.available){
          throw new HttpError(409,actionEvidence.reason || 'Current VM inventory is not verified for this action');
        }
        setRemoteAccessOverride(cluster.id, String(vm.id), preferredTarget);
        // Clearing the approved target also withdraws the certificate approval
        // bound to it, so launch stays disabled until an Admin approves again.
        if (!preferredTarget) setRemoteAccessCertificate(cluster.id, String(vm.id), null);
        const readiness = remoteAccessReadinessFor(cluster.id, vm, null, snapshot);
        req.hyperwatchAuditDetails = {
          clusterId:cluster.id,
          vmId:String(vm.id),
          vmName:String(vm.name || ''),
          preferredTarget:preferredTarget || null,
          readiness:readiness.state
        };
        return json(res, 200, {preferredTarget,rdp:readiness});
      }

      // RDP certificate approval (HW-21). The target always comes from saved
      // Admin state or, for a VM with none, the single discovered suggestion.
      // The request body can only confirm that target, never choose it.
      const rdpCertificateMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)\/vms\/([^/]+)\/rdp\/certificate$/);
      if (rdpCertificateMatch && (req.method === 'POST' || req.method === 'PUT')) {
        const body = req.method === 'PUT' ? await readJsonObject(req) : {};
        let requested = '';
        if (req.method === 'PUT') {
          try { requested = normalizeRdpCertificateFingerprint(body.fingerprint || ''); }
          catch (error) { throw new HttpError(400, error.message); }
        }
        const cluster = getCluster(rdpCertificateMatch[1]);
        if (!cluster) throw new HttpError(404, 'Hyper-V environment not found');
        const snapshot = getLatestSnapshot(cluster.id);
        const vm = (snapshot?.vms || []).find(item => String(item.id) === rdpCertificateMatch[2]);
        if (!vm) throw new HttpError(404, 'VM not found in current environment inventory');
        const vmId = String(vm.id);
        if (req.method === 'PUT' && !requested) {
          setRemoteAccessCertificate(cluster.id, vmId, null);
          req.hyperwatchAuditDetails = {clusterId:cluster.id, vmId, vmName:String(vm.name || ''), certificate:null};
          return json(res, 200, {approvedCertificate:null, rdp:remoteAccessReadinessFor(cluster.id, vm, null, snapshot)});
        }
        const actionEvidence = snapshotActionEligibility(cluster, snapshot, vm);
        if (!actionEvidence.available) throw new HttpError(409, actionEvidence.reason || 'Current VM inventory is not verified for this action');
        if (String(vm.state || '').toLowerCase() !== 'running') throw new HttpError(409, 'The VM must be running to read its RDP certificate.');
        let target, savedTarget;
        try { savedTarget = normalizeRdpOverride(remoteAccessOverrideFor(cluster.id, vmId)); }
        catch { throw new HttpError(409, 'The saved RDP target is invalid; update or clear it first.'); }
        target = savedTarget || approvedRdpCertificateTarget(remoteAccessCertificateFor(cluster.id, vmId));
        const approvedTarget = target;
        if (!target) {
          // A discovered address is only a suggestion. The Admin sees it with
          // the certificate and approves both together.
          const addresses = vm.guestNetworkStatusKnown === false ? [] : normalizeDiscoveredRdpAddresses(vm.ipAddresses);
          if (addresses.length !== 1) throw new HttpError(409, 'Approve an RDP target first; the VM has no single discovered address to suggest.');
          target = addresses[0];
        }
        if (req.method === 'PUT') {
          let confirmed = '';
          try { confirmed = normalizeRdpOverride(typeof body.target === 'string' ? body.target : ''); } catch { confirmed = ''; }
          if (confirmed !== target) throw new HttpError(409, 'The RDP target changed since the certificate was read. Read it again and compare.');
        }
        let presented;
        try { presented = await probeRdpCertificate(target); }
        catch (error) { throw new HttpError(502, 'Could not read the RDP certificate from '+target+': '+String(error?.message || error).replace(/[\r\n]+/g, ' ').slice(0, 300)); }
        if (req.method === 'POST') return json(res, 200, {certificate:presented});
        // Reading the certificate can take seconds. Another Admin may have
        // changed the target or removed the environment in the meantime.
        const currentOverride = remoteAccessOverrideFor(cluster.id, vmId);
        const currentTarget = currentOverride ? normalizeRdpOverride(currentOverride) : approvedRdpCertificateTarget(remoteAccessCertificateFor(cluster.id, vmId));
        if (!getCluster(cluster.id) || (currentTarget || '') !== (approvedTarget || '')) {
          throw new HttpError(409, 'The RDP target changed while the certificate was being read. Read it again and compare.');
        }
        // Approval is only for the certificate the target presents right now.
        if (presented.fingerprint !== requested) {
          throw new HttpError(409, 'The certificate the VM presents now does not match the fingerprint you approved. Read it again and compare.');
        }
        const approval = {target, fingerprint:requested, approvedBy:String(req.hyperwatchUser?.name || ''), approvedAt:new Date().toISOString()};
        setRemoteAccessCertificate(cluster.id, vmId, approval);
        // Approving the certificate for a suggested address approves that target.
        if (!savedTarget) setRemoteAccessOverride(cluster.id, vmId, target);
        req.hyperwatchAuditDetails = {clusterId:cluster.id, vmId, vmName:String(vm.name || ''), target, certificate:requested};
        return json(res, 200, {approvedCertificate:approval, certificate:presented, rdp:remoteAccessReadinessFor(cluster.id, vm, null, snapshot)});
      }

      const rdpLaunchMatch = url.pathname.match(/^\/api\/clusters\/([^/]+)\/vms\/([^/]+)\/rdp\/sessions$/);
      if (rdpLaunchMatch && req.method === 'POST') {
        const cluster = getCluster(rdpLaunchMatch[1]);
        if (!cluster) throw new HttpError(404, 'Hyper-V environment not found');
        const snapshot = getLatestSnapshot(cluster.id);
        const vm = (snapshot?.vms || []).find(item => String(item.id) === rdpLaunchMatch[2]);
        if (!vm) throw new HttpError(404, 'VM not found in current environment inventory');
        const policyStatus = remoteAccessPolicyStatus();
        if (!policyStatus.policy) {
          recordRemoteAccessFailure(
            req,
            cluster,
            vm,
            defaultRemoteAccessPolicy(),
            'Remote access policy is invalid; an Admin must correct it'
          );
          throw new HttpError(503, 'Remote access policy is invalid; an Admin must correct it');
        }
        const policy = policyStatus.policy;
        if(policy.gatewayMode==='local-wsl')throw new HttpError(409,'Use the private managed desktop session endpoint.');
        if (!remoteAccessRoleAllowed(req.hyperwatchUser?.role, policy)) {
          recordRemoteAccessFailure(req, cluster, vm, policy, 'Remote access policy does not allow this HyperWatch role');
          throw new HttpError(403, 'Remote access policy does not allow this HyperWatch role');
        }
        const effectivePolicy=remoteAccessPolicyForRole(req.hyperwatchUser.role,policy);

        let secret;
        try {
          secret = remoteAccessSecretFromEnv();
        } catch (error) {
          recordRemoteAccessFailure(req, cluster, vm, policy, error);
          throw new HttpError(503, 'Guacamole JSON authentication secret is invalid');
        }
        if (!secret) {
          recordRemoteAccessFailure(req, cluster, vm, policy, 'Guacamole JSON authentication secret is not configured');
          throw new HttpError(503, 'Guacamole JSON authentication secret is not configured');
        }

        const readiness = remoteAccessReadinessFor(cluster.id, vm, policy, snapshot);
        if (!readiness.available) {
          recordRemoteAccessFailure(req, cluster, vm, policy, readiness.reason || 'VM is not ready for browser RDP', readiness);
          throw new HttpError(409, readiness.reason || 'VM is not ready for browser RDP');
        }

        let launch;
        try {
          launch = buildRemoteAccessLaunch({
            humanUser:req.hyperwatchUser.name,
            clusterName:cluster.name,
            vmName:vm.name,
            target:readiness.target,
            certificateFingerprint:readiness.certificateFingerprint,
            policy:effectivePolicy,
            secretHex:secret
          });
        } catch (error) {
          recordRemoteAccessFailure(req, cluster, vm, policy, error, readiness);
          throw dependencyError('Remote access launch failed', error);
        }

        const session = createRemoteAccessSession({
          id:crypto.randomUUID(),
          actor:req.hyperwatchUser.name,
          role:req.hyperwatchUser.role,
          clusterId:cluster.id,
          clusterName:cluster.name,
          vmId:String(vm.id),
          vmName:String(vm.name || ''),
          target:readiness.target,
          provider:launch.provider,
          state:'issued',
          startedAt:new Date().toISOString()
        });
        req.hyperwatchAuditDetails = {
          sessionId:session.id,
          clusterId:cluster.id,
          clusterName:cluster.name,
          vmId:String(vm.id),
          vmName:String(vm.name || ''),
          target:readiness.target,
          targetSource:readiness.source,
          provider:launch.provider
        };
        return json(res, 201, {session,launch});
      }

      const rdpEndMatch = url.pathname.match(/^\/api\/remote-access\/sessions\/([^/]+)\/end$/);
      if (rdpEndMatch && req.method === 'POST') {
        const existing = getRemoteAccessSession(rdpEndMatch[1]);
        if (!existing) throw new HttpError(404, 'Remote access session not found');
        // Windows account identity is case-insensitive. Do not strand an Operator's
        // own session if IIS/AD presents different casing on a later request.
        if (req.hyperwatchUser?.role !== 'Admin' && !sameWindowsIdentity(existing.actor, req.hyperwatchUser?.name)) {
          throw new HttpError(403, 'Remote access session belongs to another user');
        }
        // Only the gateway itself can end its session and record that.
        if (existing.provider === managedSessionProvider) throw new HttpError(409, 'Disconnect this session in its own window.');
        const ended = endRemoteAccessSession(existing.id, req.hyperwatchUser.name, {state:'ended'});
        req.hyperwatchAuditDetails = {
          sessionId:existing.id,
          clusterId:existing.clusterId,
          vmId:existing.vmId,
          target:existing.target,
          provider:existing.provider
        };
        return json(res, 200, ended);
      }

      if (url.pathname === '/api/settings/thresholds' && req.method === 'GET') {
        return json(res, 200, {
          policy: loadThresholdPolicy(),
          schema: thresholdSchemaForClient(),
          familySchema: alertFamilySchemaForClient()
        });
      }

      if (url.pathname === '/api/settings/thresholds' && req.method === 'PUT') {
        const body = await readJsonObject(req);
        let policy;
        try {
          policy = normalizeThresholdPolicy(body.policy ?? body);
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        return json(res, 200, {
          policy: saveThresholdPolicy(policy),
          schema: thresholdSchemaForClient(),
          familySchema: alertFamilySchemaForClient()
        });
      }

      if (url.pathname === '/api/settings/notifications' && req.method === 'GET') {
        return json(res, 200, {
          policy: loadNotificationPolicy(),
          schema: notificationPolicySchemaForClient()
        });
      }

      if (url.pathname === '/api/settings/notifications' && req.method === 'PUT') {
        const body = await readJsonObject(req);
        let policy;
        try {
          policy = normalizeNotificationPolicy(body.policy ?? body, {legacySmtp:loadSmtp()});
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const smtp = loadSmtp();
        if (smtp.enabled && !policy.recipients.length) {
          throw new HttpError(400, 'Enabled email delivery requires at least one notification recipient');
        }
        return json(res, 200, {
          policy: saveNotificationPolicy(policy),
          schema: notificationPolicySchemaForClient()
        });
      }

      if (url.pathname === '/api/settings/smtp' && req.method === 'GET') {
        const smtp = loadSmtp();
        const policy = loadNotificationPolicy();
        return json(res,200,smtpForClient(smtp,policy,loadSmtpDeliveryStatus()));
      }

      if (url.pathname === '/api/settings/smtp' && req.method === 'PUT') {
        const body = await readJsonObject(req);
        const existing = loadSmtp();
        let policy;
        if (Object.prototype.hasOwnProperty.call(body, 'notificationPolicy')) {
          try {
            policy = normalizeNotificationPolicy(body.notificationPolicy, {legacySmtp:existing});
          } catch (error) {
            throw new HttpError(400, error.message);
          }
        } else {
          policy = notificationPolicyFromSmtpBody(body, loadNotificationPolicy());
        }
        const smtp=normalizeSmtp(smtpWithNotificationRouting(body,policy),existing);
        if (smtp.enabled && !policy.recipients.length) {
          throw new HttpError(400, 'Enabled email delivery requires at least one notification recipient');
        }
        saveEmailSettings(smtp, policy);
        return json(res,200,smtpForClient(smtp,policy,loadSmtpDeliveryStatus()));
      }

      if (url.pathname === '/api/settings/smtp/connection-test' && req.method === 'POST') {
        const body = await readJsonObject(req);
        const existing = loadSmtp();
        const smtp = normalizeSmtp(body, existing, {requireDeliveryFields:false});
        try {
          return json(res, 200, await testSmtpConnection(smtp));
        } catch (error) {
          throw smtpTestError('SMTP connection test failed', error);
        }
      }

      if (url.pathname === '/api/settings/smtp/preview' && req.method === 'POST') {
        const body = await readJsonObject(req);
        const existing = loadSmtp();
        const policy = notificationPolicyFromSmtpBody(body, loadNotificationPolicy());
        const smtp = normalizeSmtp(
          smtpWithNotificationRouting(body, policy),
          existing
        );
        const installedCapabilities=monitoringCapabilities();
        const previewTargetType=installedCapabilities.includes('standalone') && !installedCapabilities.includes('cluster')
          ? 'standalone'
          : 'cluster';
        const sample = sampleAlert(previewTargetType);
        return json(res, 200, renderAlertEmail({...sample, settings: smtp}));
      }

      if (url.pathname === '/api/settings/smtp/test' && req.method === 'POST') {
        const body = await readJsonObject(req);
        const existing = loadSmtp();
        const policy = notificationPolicyFromSmtpBody(body, loadNotificationPolicy());
        const smtp = normalizeSmtp(
          smtpWithNotificationRouting(body, policy),
          existing
        );
        const now = new Date().toISOString();
        const installedCapabilities=monitoringCapabilities();
        const testTargetType=installedCapabilities.includes('standalone') && !installedCapabilities.includes('cluster')
          ? 'standalone'
          : 'cluster';
        const message = renderAlertEmail({
          transition: {
            type: 'test',
            alert: {
              clusterId: '',
              clusterName: 'HyperWatch',
              targetType:testTargetType,
              severity: 'warning',
              category: 'collection',
              resource: 'Email delivery',
              title: 'Email delivery test',
              message: 'This is a HyperWatch email delivery test. SMTP and HTML rendering are working.',
              firstSeenAt: now,
              lastSeenAt: now,
              active: true
            }
          },
          snapshot: null,
          settings: smtp
        });
        message.subject = `${smtp.subjectPrefix || '[HyperWatch]'} [TEST] Email delivery`;
        let delivery;
        try {
          delivery = await sendMail(smtp, message);
        } catch (error) {
          throw smtpTestError('SMTP test failed', error);
        }
        return json(res, 200, {ok: true, refusedRecipients: delivery.refused});
      }

      return false;
    } catch (error) {
      const knownHttpError = error instanceof HttpError && Number.isInteger(Number(error.statusCode));
      const status = knownHttpError ? Number(error.statusCode) : 500;
      if (status >= 500) log.error('API error:', error);
      return json(res, status, {error: knownHttpError ? error.message : 'Internal server error',
        ...(knownHttpError&&error.outcomeIndeterminate===true?{outcomeIndeterminate:true}:{})});
    }
  };
}
