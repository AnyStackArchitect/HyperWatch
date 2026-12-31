// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

const finiteTelemetry = value => ['number','string'].includes(typeof value) && String(value).trim() !== '' && Number.isFinite(Number(value));

function linearGrowth(points) {
  if (points.length < 3) return null;
  const n = points.length;
  const meanT = points.reduce((sum, point) => sum + point.t, 0) / n;
  const meanY = points.reduce((sum, point) => sum + point.y, 0) / n;
  const denominator = points.reduce((sum, point) => sum + (point.t - meanT) ** 2, 0);
  if (!denominator) return null;
  return points.reduce((sum, point) => sum + (point.t - meanT) * (point.y - meanY), 0) / denominator;
}

function median(values) {
  if (!values.length) return null;
  const sorted=[...values].sort((a,b)=>a-b);
  const middle=Math.floor(sorted.length/2);
  return sorted.length%2 ? sorted[middle] : (sorted[middle-1]+sorted[middle])/2;
}

export function robustCapacityForecast(points) {
  const ordered=(Array.isArray(points)?points:[])
    .filter(point=>finiteTelemetry(point?.t)&&finiteTelemetry(point?.y))
    .map(point=>({t:Number(point.t),y:Number(point.y)}))
    .sort((a,b)=>a.t-b.t);
  const inputSampleCount=ordered.length;
  if(ordered.length>129){
    const chosen=Array.from({length:129},(_,i)=>ordered[Math.round(i*(ordered.length-1)/128)]);
    ordered.splice(0,ordered.length,...chosen);
  }
  const sampling={inputSampleCount,sampled:ordered.length<inputSampleCount,
    method:'Theil-Sen median; at most 129 evenly spaced retained observations'};
  const sampleCount=ordered.length;
  const distinctObservationCount=new Set(ordered.map(point=>point.t)).size;
  if (sampleCount < 5 || distinctObservationCount < 5) {
    return {
      ...sampling,confidence:'insufficient',
      sampleCount,
      distinctObservationCount,
      observationDays:0,
      growthBytesPerDay:null,
      positiveSlopeShare:null,
      reason:'at least 5 valid samples at distinct observation times are required'
    };
  }
  const observationDays=Math.max(0,ordered.at(-1).t-ordered[0].t);
  if (observationDays < 1) {
    return {...sampling,confidence:'insufficient',sampleCount,distinctObservationCount,observationDays:Math.round(observationDays*10)/10,growthBytesPerDay:null,positiveSlopeShare:null,reason:'at least 1 day of observation is required'};
  }

  const slopes=[];
  for(let i=0;i<ordered.length-1;i++){
    for(let j=i+1;j<ordered.length;j++){
      const deltaT=ordered[j].t-ordered[i].t;
      if(deltaT<=0) continue;
      slopes.push((ordered[j].y-ordered[i].y)/deltaT);
    }
  }
  if(!slopes.length){
    return {...sampling,confidence:'insufficient',sampleCount,distinctObservationCount,observationDays:Math.round(observationDays*10)/10,growthBytesPerDay:null,positiveSlopeShare:null,reason:'historical samples do not span distinct observation times'};
  }

  const robustSlope=median(slopes);
  const positiveSlopeShare=slopes.filter(value=>value>0).length/slopes.length;
  const roundedSpan=Math.round(observationDays*10)/10;
  const roundedShare=Math.round(positiveSlopeShare*1000)/1000;
  if(robustSlope == null || robustSlope<=0){
    return {
      ...sampling,confidence:'low',sampleCount,distinctObservationCount,observationDays:roundedSpan,growthBytesPerDay:robustSlope==null?null:Math.max(0,robustSlope),
      positiveSlopeShare:roundedShare,reason:'no sustained positive growth is proven by the retained samples'
    };
  }

  const high=sampleCount>=8&&observationDays>=3&&positiveSlopeShare>=0.8;
  const medium=positiveSlopeShare>=0.65;
  return {
    ...sampling,confidence:high?'high':medium?'medium':'low',
    sampleCount,
    distinctObservationCount,
    observationDays:roundedSpan,
    growthBytesPerDay:robustSlope,
    positiveSlopeShare:roundedShare,
    reason:high
      ? 'retained samples show a sustained positive trend over at least 3 days'
      : medium
        ? 'retained samples show a positive trend with moderate directional consistency'
        : 'retained samples are too directionally inconsistent for an exhaustion projection'
  };
}


export function computeTrendEnrichment({csvHistory,moveHistory,historyReadFailures=0,historyLimited=false,
  csvHistoryLimited=historyLimited,csvHistoryReadFailures=historyReadFailures,
  moveHistoryLimited=historyLimited,moveHistoryReadFailures=historyReadFailures,movePollTimes=null,
  expectedMoveIntervalSeconds=60,pollIntervalSeconds=expectedMoveIntervalSeconds},csvs,vms,now=Date.now()){
  const csvPoints = new Map();
  for (const snapshot of csvHistory) {
    const timestamp = new Date(snapshot.collectedAt).getTime();
    if (!Number.isFinite(timestamp)) continue;
    const timeDays = timestamp / 86400000;
    for (const csv of snapshot.csvs || []) {
      if (!finiteTelemetry(csv.sizeBytes) || !finiteTelemetry(csv.freeBytes)) continue;
      const size = Number(csv.sizeBytes);
      const free = Number(csv.freeBytes);
      if (!Number.isFinite(size) || !Number.isFinite(free) || size <= 0 || free < 0 || free > size) continue;
      const key = String(csv.name || '').toLowerCase();
      if (!key) continue;
      if (!csvPoints.has(key)) csvPoints.set(key, []);
      csvPoints.get(key).push({t: timeDays, y: size - free});
    }
  }

  for (const csv of csvs) {
    const points=csvPoints.get(String(csv.name || '').toLowerCase()) || [];
    const slopeRaw = linearGrowth(points);
    const slope = slopeRaw == null ? null : Math.max(0, slopeRaw);
    const forecast=robustCapacityForecast(points);
    const csvHistoryComplete=Number(csvHistoryReadFailures||0)===0;
    csv.growthBytesPerDay = csvHistoryComplete ? slope : null;
    csv.forecastGrowthBytesPerDay = csvHistoryComplete && forecast.growthBytesPerDay != null ? Math.max(0,forecast.growthBytesPerDay) : null;
    csv.forecastConfidence = csvHistoryComplete ? forecast.confidence : 'insufficient';
    csv.forecastSampleCount = forecast.sampleCount;
    csv.forecastObservationDays = forecast.observationDays;
    csv.forecastPositiveSlopeShare = forecast.positiveSlopeShare;
    csv.forecastReason = csvHistoryComplete
      ? forecast.reason
      : 'one or more retained CSV history samples could not be read; exhaustion projection is withheld';
    csv.forecastSampling={
      inputSampleCount:forecast.inputSampleCount,
      sampled:forecast.sampled||csvHistoryLimited,
      method:forecast.method,
      incompleteHistory:!csvHistoryComplete
    };

    const currentFree = finiteTelemetry(csv.freeBytes) ? Number(csv.freeBytes) : null;
    const sizeAbsent = csv.sizeBytes == null || csv.sizeBytes === '';
    const currentSize = finiteTelemetry(csv.sizeBytes) ? Number(csv.sizeBytes) : null;
    const currentCapacityValid = currentFree != null && Number.isFinite(currentFree) && currentFree >= 0 &&
      (sizeAbsent || (currentSize != null && currentSize > 0 && currentFree <= currentSize));
    const projectable=csvHistoryComplete && ['medium','high'].includes(forecast.confidence) &&
      csv.forecastGrowthBytesPerDay != null && csv.forecastGrowthBytesPerDay > 0 && currentCapacityValid;
    csv.projectedFullDays = projectable ? currentFree / csv.forecastGrowthBytesPerDay : null;
  }

  const configuredInterval=Number(pollIntervalSeconds);
  const expectedInterval=Number.isFinite(configuredInterval)&&configuredInterval>=30&&configuredInterval<=3600?configuredInterval:60;
  const gapAfterMs=Math.max(120,expectedInterval*2)*1000;
  // When only some polls of the day were read, the times of all of them still show a pause.
  const pollTimes=(movePollTimes||moveHistory.map(snapshot=>Date.parse(snapshot.collectedAt))).filter(Number.isFinite);
  const pausedUntil=[...pollTimes,now].reduce((latest,at,i,all)=>i>0&&at-all[i-1]>gapAfterMs?at:latest,-Infinity);
  const hostHistory=new Map();
  for(const [index,snapshot] of moveHistory.entries()){
    const at=Date.parse(snapshot.collectedAt);
    if(!Number.isFinite(at))continue;
    for(const vm of snapshot.vms||[]){
      if(!vm?.id||!vm.host)continue;
      const id=String(vm.id).toLowerCase();
      if(!hostHistory.has(id))hostHistory.set(id,[]);
      hostHistory.get(id).push({host:String(vm.host).toLowerCase(),at,index});
    }
  }
  for(const vm of vms){
    const history=hostHistory.get(String(vm.id).toLowerCase())||[];
    let moves=0,previous=null;
    for(const item of history){if(previous&&previous!==item.host)moves++;previous=item.host;}
    const current=String(vm.host||'').toLowerCase();
    if(previous&&current&&previous!==current)moves++;
    vm.recentHostMoves24h=moves;
    vm.hostMoveObservationHours=history.length?Math.min(24,Math.max(0,(now-history[0].at)/3600000)):0;
    vm.hostMoveSampleCount=history.length+(current?1:0);
    const missed=moveHistoryReadFailures>0||!current||history.some((item,i)=>i>0&&item.index!==history[i-1].index+1)||
      (history.length>0&&(history.at(-1).index!==moveHistory.length-1||history[0].at<pausedUntil));
    vm.hostMoveObservationGaps=moveHistoryLimited||missed;
    vm.hostMoveObservationSampled=moveHistoryLimited&&!missed;
    vm.hostMoveCountBasis='lower bound of host changes between retained observations; not a complete migration event count';
  }
  return{historyReadFailures,historyLimited,csvs,vms};
}
