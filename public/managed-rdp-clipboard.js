// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Says which copy is the newer one: what is on the clipboard of this computer, or what is on the one of the guest.
// It has no timers and knows no keys, messages or browser objects. The rules are in docs/CLIPBOARD-RULES.md.
//
// Nobody tells the window when something was copied on this computer. But a person has to leave the window for that. So
// a new content is from the last absence, unless the browser reports the moment (clipboardchange). What is copied on the
// guest comes from the last key or click there. Each copy gets a span of time in which it was made. If the spans of two
// copies overlap, nothing shows their order.
export const sameText=(one,other)=>one===other || typeof one==='string' && typeof other==='string' && one.replace(/\r\n?/g,'\n')===other.replace(/\r\n?/g,'\n');

// The browser reports a copy from the absence right after the focus.
const entryReportMilliseconds=500;
// The guest answers a key that copies within this time, or the key copied nothing. After an absence, a late answer can still come for longer.
const copyMilliseconds=1000,lateCopyMilliseconds=10000;
const always=-Infinity,before={from:always,to:always};

// clock: the time in ms. reports: whether the browser reports each copy on this computer. busyMilliseconds: for how long a program there can be busy with a key.
export function createClipboardOrder({clock,reports,busyMilliseconds}){
  // When the person came to the window last, and when they left it last.
  // unreported: when they came back the first time since the browser reported something. Until it does, or half a second has passed in the window, a report can be about any absence since then. There is none before the start.
  let enteredAt=clock(),leftAt=always,away=false,unreported=null;
  // The last key or click on the guest, and a key that copies there and that the guest has not answered. at: when it was pressed. sent: when it went out, because it may have had to wait.
  // again: another such key was not answered either when it was pressed, so that two copies can follow.
  // first: the first one of those that went out shortly before. Each of them can be the one that copied something.
  // beforeAbsence: when the last one before the last absence went out.
  let last={at:always,sent:always},first=last,copyKey=null,copyEndsAt=always,beforeAbsence=always;
  // here: the content of this computer that was seen last: a text, null for something else, or undefined if it is not known. at: when it was seen. change: the span in which it was copied.
  // done: the guest does not need it any more. reported: the span in which the newest content was copied that the browser reported (latest: the last return, if it can be from an absence), and reportedFrom: when it did so first. absentSince: the first absence since the content was seen. ownWrite: the next report is about a text that the window wrote itself.
  let here={text:undefined,at:always,change:{from:always,to:enteredAt},done:false},reported=null,reportedFrom=null,absentSince=null,ownWrite=false;
  // own: a text of this computer. text is undefined if it is not known. after: when the last key or click before that copy went out.
  let guest={own:false,text:undefined,after:undefined,...before};
  const absence=()=>({from:absentSince,to:enteredAt});
  // If the browser does not hand over the content, it is still the one from before, unless the browser reports a new one or there was an absence that it says nothing about.
  // The first content that is seen can be older than the session. If there was an absence that the browser says nothing about, it can also be from then.
  const same=text=>reported===null && (here.at===always || text===undefined?reports || absentSince===null:sameText(text,here.text));
  const awaited=()=>{if(!away && clock()-enteredAt>=entryReportMilliseconds)unreported=null;return unreported;};
  // If there was an absence after the last report, the content can also be from then, as long as the browser can still say so. known: when it was copied if the browser says nothing more.
  const newChange=()=>reported!==null?leftAt>reported.to && awaited()!==null?{from:reported.from,to:enteredAt,known:reported}:reported:absentSince===null?{from:here.at,to:clock()}:here.at===always?{from:always,to:enteredAt}:absence();
  // How a content of this computer compares with the copy on the guest.
  const compare=change=>{
    if(change.known && awaited()===null)Object.assign(change,change.known,{known:null});
    return guest.from>=change.to?'older':change.from>=guest.to?'newer':'unclear';
  };
  const settle=({change})=>{if(change===here.change)here.done=true;},seen=content=>{here=content;reported=reportedFrom=null;absentSince=away?leftAt:null;};
  return Object.freeze({
    enter(){if(away){away=false;enteredAt=clock();unreported??=enteredAt;}},
    leave(){if(!away){awaited();away=true;leftAt=clock();beforeAbsence=last.sent;absentSince??=leftAt;ownWrite=false;}},
    // The browser reports a new content of this computer.
    reported(){
      if(ownWrite){ownWrite=false;unreported=null;return;}
      const at=clock(),back=awaited();unreported=null;if(back!==null && here.change.known)here.change.known=null;
      // A paste right after the return can come before the report about a copy from the absence, and find that content already.
      // The first report after a return is about the absence. But if it comes late, it can also be about something that was copied since, or come only after another return.
      if(back===null || here.change.to<enteredAt){reported={from:back??at,to:at,latest:back===null?at:enteredAt};reportedFrom??=reported.from;}
    },
    // A key or button that was pressed at that time goes to the guest. A paste does not count, because it copies nothing.
    pressed({at,copy=false}){
      last={at,sent:clock()};if(at<=leftAt)beforeAbsence=last.sent;if(copy)copyKey={...last,again:copyKey!==null && last.sent-copyKey.sent<busyMilliseconds};if(last.sent-first.sent>copyMilliseconds)first=last;
    },
    // The content that a paste found on this computer, or undefined if the browser did not hand it over. The result belongs to that paste. pressedAt: when the paste was pressed.
    read(text,pressedAt){
      // Something was copied here after the key, or can have been, and before the browser answered. Only the content from before the key belongs to this paste.
      const from=reports?reportedFrom:absentSince;
      if(from!==null && (reports?reported.latest:leftAt)>pressedAt)return sameText(text,here.text) && (from>pressedAt || !reports)?{text,change:here.change,done:here.done}:{text:undefined,change:{from:Math.min(from,pressedAt),to:pressedAt},done:false};
      // The browser can have read the text from before just when a new one was copied. So the report still counts for the next paste.
      if(reported?.to>pressedAt && sameText(text,here.text))return {text,change:{from:here.change.from,to:reported.to},done:false};
      seen(same(text)?{...here,text:here.text===undefined?text:here.text,at:clock()}:{text,at:clock(),change:newChange(),done:false});return {text,change:here.change,done:here.done};
    },
    // Where the newest copy is for that paste: 'guest', 'here', 'unclear', or 'copying' while the guest can still answer a key that copies. That can also be an older one. A program that is slow
    // to copy would put it in the place of the text of this computer. asked: the person wants the text of this computer there in any case.
    newest({text,change,done,asked}){
      if(done && !asked)return 'guest';
      copyEndsAt=copyKey===null?always:copyKey.at<change.to?copyKey.sent+busyMilliseconds:copyKey.answered?always:copyKey.sent+copyMilliseconds;if(clock()<copyEndsAt)return 'copying';
      if(asked)return 'here';
      const found=typeof text==='string' && sameText(text,guest.text) && (!guest.own || change===guest.change)?'older':guest.own?'newer':compare(change);
      // The browser can still say for a moment that the content is from the last absence.
      if(found==='unclear' && change.known && !away){copyEndsAt=enteredAt+entryReportMilliseconds;return 'copying';}
      return found==='older'?'guest':found==='newer'?'here':'unclear';
    },
    get copyEndsAt(){return copyEndsAt;},
    // From when on it is known whether something was copied here during the last absence. The browser says so only after the return.
    get reportDueAt(){return !reports || absentSince===null || !away && awaited()===null?always:away?Infinity:enteredAt+entryReportMilliseconds;},
    // The guest has the text of this paste. Or what the guest has counts as the newest copy from now on.
    sent(paste){guest={own:true,text:paste.text,change:paste.change,...before};settle(paste);},settle,
    // Something was copied on the guest. Says whether a key that copies was the reason: 'key', 'again' for the same reason as the last one, or 'other'.
    copied(){
      const at=clock(),byKey=copyKey!==null,passed=byKey?at-copyKey.sent:Infinity,repeated=!guest.own && guest.after===last.sent;
      // The time that the guest needed for it counts from when the key went out.
      // What was pressed before the last absence can have copied it, if that did not go out longer ago than a program there can be busy.
      // If the guest got to the copy only after a paste of a new text of this computer was pressed, it can also be from before that text. Then only a key that copies shows the order.
      const to=last.at===always?always:last.at+at-last.sent,pasting=!here.done && here.at>=last.at && here.at<=to;
      const earliest=passed<lateCopyMilliseconds?Math.min(copyKey.at,first.at):at-beforeAbsence<busyMilliseconds || pasting?Math.min(first.at,leftAt):first.at;
      // Windows can report one copy twice. Without a key or click in between, this one can be from as early as the one before.
      const from=repeated?Math.min(earliest,guest.from):earliest;
      guest=passed<copyMilliseconds?{from:copyKey.at,to:copyKey.at}:away || last.at<enteredAt?{from:Math.min(from,leftAt),to:Math.min(to,leftAt)}:{from,to};
      Object.assign(guest,{own:false,after:last.sent});copyKey=copyKey?.again?{...copyKey,again:false,answered:true}:null;return byKey?'key':repeated?'again':'other';
    },
    // The text of that copy is here now, maybe much later than the report. Says how the content of this computer compares with it: 'older', 'newer' or 'unclear'.
    copiedText(text){
      if(guest.own)return 'newer';guest.text=text;
      return reported!==null || !reports && absentSince!==null?compare(newChange()):compare(here.change);
    },
    // The window has put a text of the guest on the clipboard of this computer. text: what a paste finds there now.
    wrote(text){seen({text,at:clock(),change:before,done:true});ownWrite=!away;}
  });
}
