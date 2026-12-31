// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {createManagedRdpViewer,pasteFits} from './managed-rdp-viewer.js';
import {createClipboardOrder} from './managed-rdp-clipboard.js';
import {createManagedRdpTimers} from './managed-rdp-timers.js';
import {launchManagedDesktop} from './managed-rdp-launch.js';
import {managedDesktopApplicationPath} from './managed-rdp-publication.js';

// The launch checks sign-in, role and policy again, exactly as Connect in HyperWatch does.
const launchAgain=target=>launchManagedDesktop({...target,assertCurrent(){},api:async(path,init)=>{
  const response=await fetch(managedDesktopApplicationPath(path.slice(1)),{...init,credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json'}});
  if(!response.ok)throw new Error('Managed desktop unavailable.');return response.json();
}});

// Exported for actual-browser fixture mounting. Importing does not launch a
// session; the page entry below consumes one fragment and immediately erases it.
export function mountManagedRdpPage({document,window,Guacamole,sessionId,controllerFactory=createManagedRdpViewer,launch=launchAgain,
  // Only the part after # differs, so the page has to be loaded again for its new session.
  reopen=url=>{window.history.replaceState(null,'',url);window.location.reload();}}){
  const find=id=>document.getElementById(id),status=find('desktop-status'),viewport=find('desktop-viewport'),
    credentials=find('guest-credentials'),fields=find('guest-fields'),form=find('guest-form'),disconnect=find('desktop-disconnect'),escape=find('desktop-escape'),
    sendText=find('desktop-send-text'),upload=find('desktop-upload'),uploadFile=find('desktop-upload-file'),transferText=find('desktop-transfer'),transferHelp=find('transfer-help'),clipboardHelp=find('clipboard-help'),mousePasteHelp=find('mouse-paste-help'),transferBar=find('desktop-transfer-bar'),notice=find('desktop-notice'),noticeText=find('desktop-notice-text'),waitingLine=find('desktop-waiting');
  let controller,keyboard=null,mouse=null,displayElement=null,closed=false,pointerTimer=null,pendingPointer=null;
  // The tips above the desktop can be hidden; the choice is remembered in this browser.
  const helpClose=find('input-help-close'),helpKey='hyperwatch.managedRdp.tipsHidden';
  const hideHelp=()=>{document.body?.classList.add('help-hidden');};
  try{if(window.localStorage?.getItem(helpKey)==='1')hideHelp();}catch{}
  if(helpClose)helpClose.onclick=()=>{hideHelp();try{window.localStorage?.setItem(helpKey,'1');}catch{}viewport?.focus?.();};
  // Shown over a picture that may be out of date, while HyperWatch holds the session back.
  const pausedNote=find('desktop-paused'),submit=form.querySelector('button[type=submit]');let paused=false,shownStatus='';
  const ended=find('desktop-ended'),endedReason=find('desktop-ended-reason'),endedDetail=find('desktop-ended-detail'),reconnect=find('desktop-reconnect');
  let target=null;
  let guestDisplay=null,sizeTimer=null,sentSize='',resizeObserver=null,remoteInput=null;
  // Shown over the desktop, where the person is looking, until it is closed or no longer true.
  // A message about a dropped paste stays until a paste gets through.
  // Someone needs so long to see a message. Until then it stays, and a new one comes behind it.
  const reactionMilliseconds=700;let noticeKind='',noticeAt=-Infinity,noticeParts=[];const unreadNotice=()=>notice?.hidden===false && window.performance.now()-noticeAt<reactionMilliseconds;
  const showNotice=(text,kind='')=>{
    if(!notice || !noticeText)return;if(!text || !unreadNotice())noticeParts=[];
    // One that says more about the same takes the place of the first.
    const same=noticeParts.findIndex(part=>text.startsWith(part));if(text)noticeParts.splice(same<0?noticeParts.length:same,1,text);
    notice.hidden=!text;noticeText.textContent=noticeParts.join(' ');noticeKind=kind;noticeAt=window.performance.now();
  };
  const endNotice=kind=>{if(noticeKind===kind && !unreadNotice())showNotice('');};
  // A click on the message must not take the keyboard away from the desktop below it.
  for(const note of [pausedNote,notice])if(note)note.onmousedown=event=>{event.preventDefault();displayElement?.focus();};
  const noticeClose=find('desktop-notice-close');if(noticeClose)noticeClose.onclick=()=>{showNotice('');displayElement?.focus();};
  // HW-33: copy and paste. docs/CLIPBOARD-RULES.md has the rules, and managed-rdp-clipboard.js finds out which copy is the newest one.
  // A text of this computer goes to the guest only when someone presses Ctrl+V there. The browser hands it over with that key, in its
  // paste event. So each paste has its own text, no matter what is copied later, and the browser does not ask for a permission. The key goes
  // out when the guest has taken over the text, and everything that is pressed after it waits behind it.
  //
  // The guest does not say which program took a text, or whether a paste is finished. A program that is still busy with a paste would insert
  // the next text instead. So after a paste, another text goes out pasteMilliseconds later at the earliest, and nextPasteMilliseconds more
  // for each further one if several pastes came quickly. If nobody has asked for the last text by then, its paste is not finished for certain.
  // Then the other text waits for openMilliseconds more, and is dropped if that does not help.
  // Measured on Windows Server 2025: if a text is fetched within 0.8 seconds after it was offered, Windows takes over no other one until
  // these are over, but it says that it did. offerMilliseconds is longer than that.
  //
  // A paste that cannot get its text is dropped with a message, together with everything after it. None of it comes later.
  const pasteMilliseconds=3000,nextPasteMilliseconds=1000,openMilliseconds=1000,offerMilliseconds=1200,answerMilliseconds=3000,eventMilliseconds=50,readMilliseconds=1000,lineMilliseconds=1000,inputLimit=1000;
  // What waits for the guest, in its order. An input with a paste waits for the text of that paste. A paste without a key is the button "Send copied text".
  let queue=[],working=false,wakeTimer=null,lineTimer=null;
  // The paste that the browser has not handed over the text for yet.
  let reading=null;
  // sharing: false if the policy does not allow to paste. offline: the guest does not answer, or is not ready for texts, for example at its sign-in screen.
  let sharing=true,offline=false;
  // Until when the last paste can still be busy, and when the guest answered a text last. The number of the last text of this computer that the guest has, if it was pasted, and of the last one that was fetched.
  let pastesUntil=-Infinity,answeredAt=-Infinity,pasted=null,textNumber=null,fetched=0;
  // Until when everything that is pressed belongs to a paste that was dropped, and the message that has to say so.
  let droppingUntil=-Infinity,dropMessage=null;
  // The keys that are down here, the ones that are down on the guest, and those whose press was
  // dropped, which count again only when they are pressed anew. The same for the mouse button.
  const keysDown=new Set(),guestKeys=new Set(),droppedKeys=new Set();let buttonDown=false,guestButton=false,droppedButton=false;
  // A click or a paste that waited keeps its distance to what was pressed before it. Otherwise two clicks become a double-click,
  // a click comes before the menu that it was meant for, or a paste comes before the command before it has copied something.
  // Everything keeps its distance to the last paste and the last click as well. Otherwise a program that is still busy with a paste finds what was copied after it,
  // here or there, instead of its text. A click can be a paste too, and the window cannot know which one is.
  // The distance to a paste, and the one of a paste or of a key that copies, goes up to pasteMilliseconds. Everything else goes up to stepMilliseconds, or someone who goes on without a pause never catches up.
  const stepMilliseconds=1000;let last={at:-Infinity,sent:-Infinity},lastPaste=last,lastClick=last;
  const restAfter=(before,input,most)=>before.sent+Math.min(input.at-before.at,most)-clock();
  const restOf=input=>{
    if(!input.press && !input.isPaste)return 0;const most=input.isPaste || input.copy?pasteMilliseconds:stepMilliseconds;
    return Math.max(restAfter(lastPaste,input,pasteMilliseconds),restAfter(lastClick,input,most),input.mouse || input.isPaste?restAfter(last,input,most):0);
  };
  // The modifier keys that are really down, the paste keys that had to wait, and the key that was released in this very moment.
  const modifiersDown=new Set(),waitedKeys=new Set();let justReleased=null;
  const again=' If you press Ctrl+V again, you get what the remote desktop already has.';
  const messages={
    unread:'The browser did not hand over the copied text, so nothing was pasted. Allow this page to read the clipboard in the browser.'+again,
    noText:'The clipboard of this computer is empty, or its content is not text, so nothing was pasted. Only text can be pasted from here.'+again,
    long:'The copied text is too long for the remote desktop, so nothing was pasted. Copy it in smaller parts.'+again,
    unusable:'The copied text has characters that cannot be sent to the remote desktop, so nothing was pasted.'+again,
    unclear:'Something was copied on this computer and on the remote desktop, and it is not clear which copy is newer. So nothing was pasted.'+again+' To use the text of this computer, select Send copied text.',
    replaced:'Something was copied on the remote desktop at the same moment, so nothing was pasted. Copy what you want to paste once more, then press Ctrl+V.',
    unanswered:'The remote desktop did not take the copied text, so nothing was pasted. Press Ctrl+V again.',
    offline:'The remote desktop does not take copied text at the moment, so nothing was pasted.'+again,
    behind:'The remote desktop has not taken the text of your last paste yet, so the next one was not pasted. Check the last one, then press Ctrl+V again.',
    interrupted:'The session was interrupted before the copied text could be pasted, so nothing was pasted. Press Ctrl+V again.',
    full:'Too much is still waiting for the remote desktop, so the last keys or clicks were not sent. Wait a moment, then try again.',
    replacedSend:'Something was copied on the remote desktop at the same moment, so the copied text of this computer may not be there. To send it again, select Send copied text.',
    offlineSend:'The remote desktop does not take copied text at the moment, so the copied text was not sent.',
    behindSend:'The remote desktop has not taken the text of your last paste yet, so the copied text was not sent. Check the last paste, then try again.',
    interruptedInput:'The session was interrupted before your last keys or clicks could be sent, so they were not sent. Try again.',
    interruptedSend:'The session was interrupted before the copied text could be sent to the remote desktop, so it was not sent. Try again.',
    after:' What you typed or clicked right after that was not sent either.',
    notSent:'The copied text could not be sent to the remote desktop. Try again in a moment. If the browser asks, allow this page to read the clipboard.',
    kept:'The text that was copied on the remote desktop is not on this computer, because something newer may have been copied here. To get it, copy it there again.',
    notHere:'The text that was copied on the remote desktop did not get to this computer. Keep this window in front until it is copied, and allow this page to use the clipboard. Then copy it there again.'
  };
  const clock=()=>window.performance.now();
  const order=createClipboardOrder({clock,reports:'onclipboardchange' in (window.navigator?.clipboard??{}),busyMilliseconds:pasteMilliseconds});
  const pressed=({mouse,down})=>mouse?mouse.left===true || mouse.middle===true || mouse.right===true:down===1;
  const isModifier=keysym=>keysym>=0xffe1 && keysym<=0xffee || keysym===0xfe03;
  // Ctrl+V, also with Shift or Alt, Shift+Insert, and the paste key of some keyboards.
  const anyDown=(...keys)=>keys.some(key=>keysDown.has(key));
  const isPaste=keysym=>(keysym===0x76 || keysym===0x56) && anyDown(0xffe3,0xffe4) || (keysym===0xff63 || keysym===0xff9e) && anyDown(0xffe1,0xffe2) || keysym===0x1008ff6d;
  // Ctrl+C, Ctrl+X, Ctrl+Insert, Shift+Delete, and the copy and cut keys of some keyboards.
  const isCopy=keysym=>[0x63,0x43,0x78,0x58,0xff63,0xff9e].includes(keysym) && anyDown(0xffe3,0xffe4) || (keysym===0xffff || keysym===0xff9f) && anyDown(0xffe1,0xffe2) || keysym===0x1008ff57 || keysym===0x1008ff58;
  const send=input=>{
    // A key keeps no distance to the key before it, so that typing catches up.
    if(input.press){order.pressed(input);last={at:input.at,sent:clock()};if(input.mouse)lastClick=last;}
    if(input.mouse){guestButton=pressed(input);remoteInput?.mouse(input.mouse);return;}
    if(input.isPaste){
      const now=clock(),next=Math.max(pastesUntil+nextPasteMilliseconds,now+pasteMilliseconds);lastPaste={at:input.at,sent:now};
      pastesUntil=Math.min(next,now+pasteMilliseconds+3*nextPasteMilliseconds);pasted=textNumber;endNotice('paste');
    }
    if(input.down)guestKeys.add(input.keysym);else guestKeys.delete(input.keysym);
    remoteInput?.key(input.down,input.keysym);
  };
  // Drops everything that waits, and sends only what the guest needs so that no key or button stays pressed there.
  // What is still held down here counts again when it is pressed anew. Returns what was dropped.
  const dropQueue=()=>{
    const dropped=queue,lost=new Set();let last=null;queue=[];
    for(const {paste} of dropped)if(paste){window.clearTimeout(paste.timer);paste.state='dropped';if(reading===paste)reading=null;}
    for(const input of dropped){
      if(input.mouse)last=input;
      else if(input.down)lost.add(input.keysym);
      else if(input.down===0){lost.delete(input.keysym);if(guestKeys.has(input.keysym))send(input);}
    }
    for(const keysym of lost){if(!guestKeys.has(keysym))keysDown.delete(keysym);if(!isModifier(keysym))droppedKeys.add(keysym);}
    if(last && !pressed(last)){if(guestButton)send(last);}
    else if(last && !guestButton){droppedButton=true;buttonDown=false;}
    return dropped;
  };
  // Whether something was pressed after the first paste of what was dropped.
  const isFollowed=dropped=>dropped.slice(dropped.findIndex(({paste})=>paste)+1).some(input=>pressed(input) && !input.paste && !isModifier(input.keysym));
  // Something that was pressed after a paste that was dropped is dropped as well.
  const dropMore=()=>{if(dropMessage)showNotice(dropMessage+messages.after,'paste');dropMessage=null;droppingUntil=clock()+reactionMilliseconds;};
  // The paste at the front cannot get its text.
  const dropPaste=(paste,message)=>{
    if(paste.asked){
      const {unread,unanswered,interrupted,interruptedSend,offline,replaced,behind,notSent}=messages;paste.state='dropped';queue.shift();
      showNotice(message===unread || message===unanswered?notSent:message===interrupted?interruptedSend:message===offline?messages.offlineSend:message===replaced?messages.replacedSend:message===behind?messages.behindSend:message.replace(again,'').replace('nothing was pasted','it was not sent'),'paste');return;
    }
    const more=isFollowed(dropQueue());dropMessage=message;droppingUntil=clock()+reactionMilliseconds;showNotice(message,'paste');if(more)dropMore();
  };
  const wake=delay=>{if(wakeTimer!==null)window.clearTimeout(wakeTimer);wakeTimer=window.setTimeout(()=>{wakeTimer=null;work();},delay);};
  // Offers the text of a paste to the guest, or says what else happens with the paste: true if its key can go out now, false if it has to wait. It can also be dropped.
  const settle=paste=>{
    if(paste.state==='reading' || paste.state==='offered')return false;
    if(paste.state==='taken')return true;
    if(paste.failed){dropPaste(paste,paste.failed);return false;}
    const newest=order.newest(paste);
    if(newest==='guest'){order.settle(paste);return true;}
    if(newest==='copying'){wake(order.copyEndsAt-clock());return false;}
    const unusable=newest==='unclear'?messages.unclear:paste.text===undefined?messages.unread:paste.text===null?messages.noText:!paste.text.isWellFormed()?messages.unusable:pasteFits(paste.text)?null:messages.long;
    if(unusable){if(!paste.asked)order.settle(paste);dropPaste(paste,unusable);return false;}
    // The key had to wait. If it is still held down when the text is there, that does not paste again.
    if(paste.keysym)waitedKeys.add(paste.keysym);
    const open=pasted!==null && fetched<pasted,rest=Math.max(pastesUntil+(open?openMilliseconds:0),answeredAt+offerMilliseconds)-clock();
    if(rest>0){wake(rest);return false;}
    if(open){pasted=null;dropPaste(paste,messages.behind);return false;}
    paste.state='offered';
    const answered=result=>{
      const waited=paste.state==='offered';window.clearTimeout(paste.timer);answeredAt=clock();
      if(result==='taken'){offline=false;order.sent(paste);textNumber=number;pasted=null;}
      // The paste can have been dropped meanwhile. crossed: something was copied on the guest just before the text came there and took its place.
      if(waited && result==='taken' && !paste.crossed)paste.state='taken';
      // Another program there can have had the clipboard open. So the text is offered again before the paste is dropped.
      // If something was copied there and is still there, it is decided anew what is pasted.
      else if(waited && (result==='refused' && !paste.crossed || result==='replaced' && !paste.asked) && ++paste.refusals<3){paste.crossed=false;paste.state='ready';}
      else if(waited){
        paste.state='ready';paste.failed=paste.crossed || result==='replaced'?messages.replaced:result==='interrupted'?messages.interrupted:result==='waiting' || offline?messages.offline:messages.unanswered;
        // The guest may never take a text. Then the next paste gets what it has.
        if(paste.failed===messages.offline && !paste.asked)order.settle(paste);
        if(result==='waiting' || result==='refused' || result==='unanswered')offline=true;
      }
      work();
    };
    const number=remoteInput.clipboard(paste.text,answered);
    if(number===null)answered('interrupted');else if(paste.state==='offered')paste.timer=window.setTimeout(()=>answered('unanswered'),answerMilliseconds);
    return paste.state==='taken';
  };
  const showWaiting=value=>{if(waitingLine){waitingLine.hidden=!value;waitingLine.textContent=value?'Your input is waiting until the remote desktop can take the copied text.':'';}};
  // Sends what no longer has to wait.
  const work=()=>{
    if(working)return;working=true;
    while(queue.length && !closed){
      const [input]=queue,{paste}=input,rest=restOf(input);
      // The text of a paste keeps the distance as well, or it takes the place of something that a click before it still has to paste there.
      if(rest>1){wake(rest);break;}
      if(paste && !settle(paste)){if(paste.state!=='dropped')break;continue;}
      queue.shift();if(paste?.asked){transferStatus('The copied text is on the remote desktop.');if(dropMessage!==null || clock()>=droppingUntil)endNotice('paste');}else send(input);
    }
    working=false;
    if(queue.length && !closed)lineTimer??=window.setTimeout(()=>showWaiting(true),lineMilliseconds);
    else{if(lineTimer!==null)window.clearTimeout(lineTimer);lineTimer=null;showWaiting(false);}
  };
  // Sends the input or puts it behind what waits, and says whether it was taken at all.
  const take=input=>{
    const before=queue.at(-1),rest=restOf(input);
    if(!queue.length && !input.paste){if(rest>1){queue.push(input);wake(rest);}else send(input);}
    else if(input.move && before?.move)queue[queue.length-1]=input;
    // A person does not reach the limit. Beyond it, only what releases a key or button is kept.
    else if(queue.length<inputLimit || !pressed(input) && (!input.mouse || buttonDown))queue.push(input);
    else{if(pressed(input))showNotice(messages.full,'paste');return false;}
    return true;
  };
  // The browser has handed over what is on the clipboard of this computer: a text, null for something else, or undefined if it refused.
  const handOver=(paste,text)=>{
    if(paste.state!=='reading')return;window.clearTimeout(paste.timer);paste.state='ready';if(reading===paste)reading=null;
    Object.assign(paste,order.read(text,paste.at));work();
  };
  const readClipboard=paste=>{
    const {clipboard}=window.navigator??{};paste.timer=window.setTimeout(()=>handOver(paste,undefined),readMilliseconds);
    Promise.resolve().then(()=>clipboard.readText()).then(text=>handOver(paste,text===''?null:text),()=>handOver(paste,undefined));
  };
  const newPaste=keysym=>{
    const paste={state:'reading',at:clock(),text:undefined,change:null,done:false,keysym,asked:!keysym,refusals:0,crossed:false,failed:null,timer:null};
    // A browser without a paste event for this key is asked for the text.
    if(keysym){reading=paste;paste.timer=window.setTimeout(()=>readClipboard(paste),eventMilliseconds);}else readClipboard(paste);
    return paste;
  };
  // The browser fires this event for the key, unless the page cancels the key. It also comes with each repeat of a key that is held down.
  const onPaste=event=>{
    if(!reading || event.isTrusted!==true)return;event.preventDefault();
    handOver(reading,event.clipboardData?.types.includes('text/plain') && event.clipboardData.getData('text/plain') || null);
  };
  // Returns true if the browser has to go on with the key, because it is a paste.
  const sendKey=(down,keysym)=>{
    // While a key is held down, Guacamole releases it and presses it again at once. A paste that had to
    // wait does not count again that way, or a person who holds the keys until the text appears gets it
    // several times. A new press never follows the release in the same moment.
    const repeated=down===1 && justReleased===keysym,at=clock();if(repeated && queue.some(({paste})=>paste?.keysym===keysym))waitedKeys.add(keysym);
    if(!down){justReleased=keysym;Promise.resolve().then(()=>{justReleased=null;});}
    else if(!repeated){droppedKeys.delete(keysym);waitedKeys.delete(keysym);}
    if(isModifier(keysym)){if(down)modifiersDown.add(keysym);else modifiersDown.delete(keysym);}
    // What is pressed right after a paste that was dropped belongs to it.
    else if(down && at<droppingUntil){dropMore();droppedKeys.add(keysym);}
    // The guest gets no release of a key that was not taken before.
    if(down?paused || droppedKeys.has(keysym) || repeated && waitedKeys.has(keysym):!keysDown.has(keysym))return false;
    if(!down){keysDown.delete(keysym);take({down,keysym});return false;}
    // A modifier key whose press was dropped still counts for the next key if it is held down.
    if(!isModifier(keysym))for(const key of modifiersDown)if(!keysDown.has(key) && take({down,keysym:key}))keysDown.add(key);
    const pastes=isPaste(keysym),paste=pastes && sharing && !repeated?newPaste(keysym):null;
    if(take({down,keysym,at,isPaste:pastes,paste,copy:!pastes && isCopy(keysym),press:!pastes && !isModifier(keysym)}))keysDown.add(keysym);
    return paste!==null;
  };
  const sendMouse=(state,move=false)=>{
    if(paused)return;
    const input={mouse:{...state},move,at:clock()},down=pressed(input);
    if(droppedButton){if(down)return;droppedButton=false;}
    input.press=down && !buttonDown;
    if(input.press && input.at<droppingUntil){dropMore();droppedButton=true;return;}
    if(take(input))buttonDown=down;
  };
  // Input that waited while the session was held back would arrive too late.
  const interrupt=()=>{
    const dropped=dropQueue(),pastes=dropped.filter(({paste})=>paste);
    if(pastes.length)showNotice((pastes.every(({paste})=>paste.asked)?messages.interruptedSend:messages.interrupted)+(isFollowed(dropped)?messages.after:''),'paste');
    else if(dropped.some(({press})=>press))showNotice(messages.interruptedInput,'paste');
    work();
  };
  // Text from the guest goes to this computer's clipboard. The browser refuses that while the window does not have the focus.
  // copiedByKey: a key that copies was the reason for the last copy there, and nothing says yet whether its text is here.
  let copiedByKey=false,textTimer=null;
  const forgetGuestText=()=>{if(textTimer!==null)window.clearTimeout(textTimer);textTimer=null;};
  // The browser puts another character in the place of half an emoji, and hands over an empty text as no text. What it wrote has to be the same as what a paste finds.
  const keepGuestText=text=>{
    forgetGuestText();
    // Right after the return, a copy that was made here meanwhile is not reported yet. The text must not replace it.
    // And while the browser still reads this clipboard for a paste, its answer has to be what was there when the paste was pressed.
    const due=reading?eventMilliseconds:order.reportDueAt-clock();if(due>0 && due<Infinity){textTimer=window.setTimeout(()=>keepGuestText(text),due);return;}
    const found=order.copiedText(text);if(found==='unclear' && clock()>=droppingUntil)showNotice(messages.kept);if(found!=='older')return;
    Promise.resolve().then(()=>window.navigator.clipboard.writeText(text)).then(()=>{copiedByKey=false;order.wrote(text.toWellFormed() || null);if(noticeText?.textContent===messages.notHere)showNotice('');},()=>{if(copiedByKey && !closed)showNotice(messages.notHere);copiedByKey=false;});
  };
  const onCopied=()=>order.reported();
  const enter=()=>order.enter(),leave=()=>{order.leave();releaseInput();};
  // HW-37: files go into the session's HyperWatch Transfer drive one at a
  // time; downloads and print jobs arrive from the gateway as files.
  let uploading=Promise.resolve(),transferReady=false,downloads=new Map();
  const transferStatus=text=>{if(transferText){transferText.textContent=text;transferText.title=text;}};
  // The bar beside Upload file shows how far the current upload has got.
  const showBar=percent=>{if(!transferBar)return;if(percent===null){transferBar.hidden=true;transferBar.value=0;return;}transferBar.hidden=false;transferBar.value=percent;};
  const size=bytes=>bytes>=1048576?`${(bytes/1048576).toFixed(1)} MB`:`${Math.max(1,Math.ceil(bytes/1024))} KB`;
  let queued=0,done=0;
  const revokeDownload=url=>{
    const owned=downloads.get(url);if(!owned)return;downloads.delete(url);
    if(owned.timer!==null)try{window.clearTimeout(owned.timer);}catch{}try{window.URL.revokeObjectURL(url);}catch{}try{owned.release();}catch{}
  };
  const sendFiles=files=>{
    if(closed || !remoteInput || !transferReady)return;
    const list=Array.from(files||[]);queued+=list.length;
    for(const file of list)uploading=uploading.then(async()=>{
      if(closed || !remoteInput)return;
      const count=queued>1?` (${done+1} of ${queued})`:'';
      if(file.size>268435456){transferStatus(`${file.name} is larger than 256 MB.`);return;}
      transferStatus(`Uploading ${file.name}${count}`);showBar(0);
      const ok=await remoteInput.upload(file,(sent,total)=>{
        if(total>0){const percent=Math.min(100,Math.floor(sent*100/total));showBar(percent);transferStatus(`Uploading ${file.name}${count} ${percent}% · ${size(sent)} of ${size(total)}`);}
      });
      transferStatus(ok===true?`Uploaded ${file.name} to HyperWatch Transfer`:
        ok==='drive full'?`${file.name} was not uploaded because HyperWatch Transfer is full. Delete files there to make room.`:
        ok==='gateway full'?`${file.name} was not uploaded because the gateway has no space left for files. Other sessions use it. Try again when one of them has ended.`:
        `Upload of ${file.name} failed`);
    }).catch(()=>{}).finally(()=>{done++;if(done>=queued){queued=0;done=0;showBar(null);}});
  };
  // Releases every key that is down. If keys are waiting, the releases wait behind them.
  // With Alt+Tab or a Windows key, a person leaves before anything else reaches the guest. Released alone, such a key opens a menu there,
  // and that menu swallows the next Ctrl+V. With another key in between, it opens none.
  const menuKeys=[0xffe7,0xffe8,0xffe9,0xffea,0xffeb,0xffec];
  const resetKeyboard=()=>{if(menuKeys.some(key=>keysDown.has(key))){sendKey(1,0xffe3);sendKey(0,0xffe3);}keyboard?.reset();};
  const clearPointer=()=>{
    if(pointerTimer!==null)window.clearTimeout(pointerTimer);
    pointerTimer=null;pendingPointer=null;
  };
  const releaseInput=()=>{clearPointer();resetKeyboard();};
  // HW-25: the remote display is scaled to fit the viewport, which never
  // scrolls, so pointer positions map 1:1 onto the guest (Guacamole divides by
  // this scale). The guest is asked to match the viewport size, so the scale
  // settles at 1 once its display update arrives.
  const fit=()=>{
    if(closed || !guestDisplay)return;
    const width=guestDisplay.getWidth(),height=guestDisplay.getHeight(),areaWidth=viewport.clientWidth,areaHeight=viewport.clientHeight;
    if(!(width>0 && height>0 && areaWidth>0 && areaHeight>0))return;
    const scale=Math.min(areaWidth/width,areaHeight/height);
    if(Number.isFinite(scale) && scale>0 && Math.abs(guestDisplay.getScale()-scale)>0.0005)guestDisplay.scale(scale);
  };
  const viewportSize=()=>[Math.min(8192,Math.floor(viewport.clientWidth/2)*2),Math.min(8192,Math.floor(viewport.clientHeight))];
  const requestSize=input=>{
    if(sizeTimer!==null)window.clearTimeout(sizeTimer);
    sizeTimer=window.setTimeout(()=>{
      sizeTimer=null;if(closed)return;const [width,height]=viewportSize();
      if(width<200 || height<200 || sentSize===width+'x'+height)return;sentSize=width+'x'+height;input.size(width,height);
    },250);
  };
  const onSignOff=event=>{if(event.origin===window.location.origin && event.data && Object.keys(event.data).length===1 && event.data.type==='hyperwatch-managed-signoff')close();};
  const clearCredentials=()=>{for(const input of fields.querySelectorAll('input'))input.value='';fields.replaceChildren();credentials.hidden=true;};
  const view={
    status:value=>{shownStatus=value;if(!paused)status.textContent=value;},clearCredentials,transferStatus,
    paused(value){
      if(closed)return;paused=value===true;if(paused){releaseInput();interrupt();}
      if(pausedNote)pausedNote.hidden=!paused;if(submit)submit.disabled=paused;status.textContent=paused?'Paused':shownStatus;
    },
    transfer(enabled){
      if(closed)return;transferReady=enabled===true;
      if(upload){upload.hidden=!transferReady;upload.disabled=!transferReady;}
      if(transferHelp)transferHelp.hidden=!transferReady;
    },
    download({name,type,blob,release}){
      if(closed || !(blob instanceof window.Blob) || typeof release!=='function'){try{release?.();}catch{}return false;}
      let url=null,link=null;
      try{
        url=window.URL.createObjectURL(blob.type?blob:new window.Blob([blob],{type}));const owned={release,timer:null};downloads.set(url,owned);
        link=document.createElement('a');link.href=url;link.download=name;link.hidden=true;document.body.append(link);link.click();
        owned.timer=window.setTimeout(()=>revokeDownload(url),1000);transferStatus(`In Downloads on the computer running this browser, not in the remote desktop: ${name}`);return true;
      }catch{if(url)revokeDownload(url);else try{release();}catch{}return false;}
      finally{try{link?.remove();}catch{}}
    },
    // Something was copied on the guest. Its text follows if it is one that can be had. A text that still waits here is older.
    clipboardCopied(){if(!closed){forgetGuestText();const {paste}=queue[0]??{};if(paste?.state==='offered')paste.crossed=true;const reason=order.copied();copiedByKey=reason==='key' || reason==='again' && copiedByKey;textNumber=pasted=null;work();}},
    clipboardText(text){if(!closed)keepGuestText(text);},
    // Something on the guest has asked for this text and got it.
    clipboardFetched(number){if(!closed){fetched=Math.max(fetched,number);work();}},
    // A session that ended by itself says why, and offers a new one for the same VM.
    ended(text,detail){
      if(!ended)return;status.textContent='Disconnected';endedReason.textContent=text;endedDetail.textContent=`For support: ${detail}`;
      reconnect.hidden=!target;reconnect.disabled=false;reconnect.textContent='Reconnect';ended.hidden=false;if(target)reconnect.focus();
    },
    display(display,input,metadata){
      target={clusterId:metadata.clusterId,vmId:metadata.vmId};sharing=metadata.clipboardPaste!==false;
      const heading=find('desktop-name');heading.textContent=metadata.clusterName?`${metadata.clusterName} / ${metadata.vmName}`:metadata.vmName;heading.title=heading.textContent;
      document.title=metadata.vmName+' · HyperWatch';displayElement=display.getElement();displayElement.tabIndex=0;
      displayElement.setAttribute('role','application');displayElement.setAttribute('aria-label','Remote desktop keyboard and pointer input');
      // This release chord stays local; no password-form or toolbar keystrokes
      // are captured by the remote keyboard instance.
      displayElement.addEventListener('keydown',event=>{
        if(event.ctrlKey && event.altKey && event.shiftKey){event.preventDefault();event.stopImmediatePropagation();resetKeyboard();disconnect.focus();}
      },true);
      keyboard=new Guacamole.Keyboard(displayElement);keyboard.onkeydown=keysym=>sendKey(1,keysym);keyboard.onkeyup=keysym=>{sendKey(0,keysym);};
      displayElement.addEventListener('blur',resetKeyboard);displayElement.addEventListener('pointerdown',()=>displayElement.focus());
      remoteInput=input;window.addEventListener('focus',enter);window.addEventListener('paste',onPaste,true);
      window.navigator?.clipboard?.addEventListener?.('clipboardchange',onCopied);
      // Puts the text of this computer on the clipboard of the guest without pasting it, also if something newer was copied there.
      if(sendText){sendText.hidden=!sharing || typeof window.navigator?.clipboard?.readText!=='function';sendText.onclick=()=>{if(paused || closed)return;take({paste:newPaste()});displayElement?.focus();};}
      // The tips name only what this session can do: Ctrl+V if the policy allows to paste, and the button if it is there.
      if(clipboardHelp)clipboardHelp.hidden=!sharing;if(mousePasteHelp)mousePasteHelp.hidden=!sendText || sendText.hidden;
      guestDisplay=display;display.onresize=fit;
      const layout=()=>{fit();requestSize(input);};
      if(typeof window.ResizeObserver==='function'){resizeObserver=new window.ResizeObserver(layout);resizeObserver.observe(viewport);}
      else window.addEventListener('resize',layout);
      mouse=new Guacamole.Mouse(displayElement);
      // HW-26: draw the guest's cursor image as the browser's own pointer, as
      // the Guacamole web client does, so it moves at native speed. The
      // software cursor layer (which only moves when input reaches the guest)
      // is shown only if the browser refuses the image.
      let localCursor=false;
      display.oncursor=(canvas,x,y)=>{localCursor=mouse.setCursor(canvas,x,y);display.showCursor(!localCursor);};
      display.showCursor(false);
      mouse.onmousedown=mouse.onmouseup=state=>{clearPointer();display.showCursor(!localCursor);sendMouse(state);};
      // Motion carries absolute coordinates. Keep the latest position while
      // the gateway processes earlier input, without delaying button edges.
      mouse.onmousemove=state=>{
        pendingPointer={...state};display.showCursor(!localCursor);
        if(pointerTimer===null)pointerTimer=window.setTimeout(()=>{
          const latest=pendingPointer;clearPointer();if(!closed && latest)sendMouse(latest,true);
        },50);
      };
      viewport.addEventListener('dragover',event=>{if(transferReady){event.preventDefault();event.dataTransfer.dropEffect='copy';}});
      viewport.addEventListener('drop',event=>{if(transferReady){event.preventDefault();sendFiles(event.dataTransfer?.files);}});
      viewport.replaceChildren(displayElement);fit();requestSize(input);escape.disabled=false;escape.onclick=()=>{sendKey(1,0xff1b);sendKey(0,0xff1b);};
    },
    credentials(names){
      releaseInput();interrupt();clearCredentials();
      for(const name of names){
        const label=document.createElement('label');label.textContent=({username:'Username',password:'Password',domain:'Domain'})[name];
        const input=document.createElement('input');input.id='guest-'+name;input.name=name;input.type=name==='password'?'password':'text';input.autocomplete='off';input.maxLength=2048;
        input.spellcheck=false;label.htmlFor=input.id;
        if(name==='password'){
          const row=document.createElement('div');row.className='password-control';const reveal=document.createElement('button');reveal.type='button';reveal.textContent='Show';reveal.setAttribute('aria-label','Show password');reveal.setAttribute('aria-pressed','false');reveal.setAttribute('aria-controls',input.id);
          reveal.onclick=()=>{const visible=input.type==='password';input.type=visible?'text':'password';reveal.textContent=visible?'Hide':'Show';reveal.setAttribute('aria-label',visible?'Hide password':'Show password');reveal.setAttribute('aria-pressed',String(visible));};
          row.append(input,reveal);label.append(row);
        }else label.append(input);
        fields.append(label);
      }
      credentials.hidden=false;fields.querySelector('input')?.focus();
    },
    closed(){
      closed=true;paused=false;if(pausedNote)pausedNote.hidden=true;if(submit)submit.disabled=false;for(const url of [...downloads.keys()])revokeDownload(url);
      releaseInput();dropQueue();for(const timer of [wakeTimer,lineTimer,textTimer])if(timer!==null)window.clearTimeout(timer);if(waitingLine)waitingLine.hidden=true;resizeObserver?.disconnect();resizeObserver=null;if(sizeTimer!==null)window.clearTimeout(sizeTimer);sizeTimer=null;
      if(guestDisplay){guestDisplay.onresize=null;guestDisplay.oncursor=null;}guestDisplay=null;if(keyboard){keyboard.onkeydown=null;keyboard.onkeyup=null;}if(mouse)mouse.onmousedown=mouse.onmouseup=mouse.onmousemove=null;
      transferReady=false;if(upload){upload.hidden=true;upload.disabled=true;}if(transferHelp)transferHelp.hidden=true;if(clipboardHelp)clipboardHelp.hidden=true;showBar(null);
      showNotice('');clearCredentials();viewport.replaceChildren();escape.disabled=true;escape.onclick=null;disconnect.disabled=true;status.textContent='Disconnecting';remoteInput=null;window.navigator?.clipboard?.removeEventListener?.('clipboardchange',onCopied);if(sendText){sendText.hidden=true;sendText.onclick=null;}window.removeEventListener('focus',enter);window.removeEventListener('paste',onPaste,true);window.removeEventListener('blur',leave);window.removeEventListener('message',onSignOff);
    },
  };
  controller=controllerFactory({sessionId,Guacamole,view,...createManagedRdpTimers()});
  const close=()=>controller.close().catch(()=>{});
  // HW-34: Disconnect ends the session and closes this window (HyperWatch
  // opened it). A session the gateway or guest ends stays open so its reason
  // is readable.
  disconnect.onclick=()=>controller.close().catch(()=>{}).then(()=>{try{window.close();}catch{}});
  find('guest-cancel').onclick=close;
  if(reconnect)reconnect.onclick=async()=>{
    if(!target || reconnect.disabled)return;reconnect.disabled=true;reconnect.textContent='Reconnecting';
    try{reopen((await launch(target)).launchUrl);}
    catch(error){
      endedReason.textContent=error?.name==='ManagedDesktopBusy'?error.message:'HyperWatch could not open the remote desktop again. Try again in a moment, or connect from the HyperWatch page.';
      reconnect.disabled=false;reconnect.textContent='Reconnect';reconnect.focus();
    }
  };
  if(upload && uploadFile){
    upload.onclick=()=>{if(transferReady)uploadFile.click();};
    uploadFile.onchange=()=>{sendFiles(uploadFile.files);uploadFile.value='';};
  }
  form.onsubmit=event=>{
    event.preventDefault();if(closed || paused)return;const values={};for(const input of fields.querySelectorAll('input'))values[input.name]=input.value;
    try{controller.submitCredentials(values);if(!closed)displayElement?.focus();}catch{close();}
  };
  window.addEventListener('blur',leave);window.addEventListener('pagehide',close,{once:true});window.addEventListener('message',onSignOff);
  controller.start().catch(close);return controller;
}

if(globalThis.document && globalThis.window){
  const fragment=window.location.hash;window.history.replaceState(null,'',window.location.pathname);
  const match=/^#session=([0-9a-f-]{36})$/.exec(fragment);
  if(match && window.location.protocol==='https:'){
    try{mountManagedRdpPage({document,window,Guacamole:globalThis.Guacamole,sessionId:match[1]});}
    catch{document.getElementById('desktop-status').textContent='Remote desktop unavailable';}
  }else document.getElementById('desktop-status').textContent='Launch a new remote desktop from HyperWatch';
}
