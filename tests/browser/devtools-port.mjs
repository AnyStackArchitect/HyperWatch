// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

const transientCodes=new Set(['EBUSY','EACCES','EPERM','ENOENT']);

export function readDevToolsActivePort(fsApi,file){
  try{
    if(!fsApi.existsSync(file)) return null;
    const lines=fsApi.readFileSync(file,'utf8').trim().split(/\r?\n/);
    if(lines.length<2 || !/^\d+$/.test(lines[0]) || !lines[1].startsWith('/')) return null;
    return lines;
  }catch(error){
    if(transientCodes.has(error?.code)) return null;
    throw error;
  }
}
