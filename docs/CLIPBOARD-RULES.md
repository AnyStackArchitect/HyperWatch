<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Clipboard rules of the remote desktop window

Use Ctrl+C and Ctrl+V to copy and paste text between your computer and the remote desktop. Right-click copy and paste remains available within the remote desktop.

These rules say what the window of the Local managed gateway does for every order of copying, pasting and interruptions. To change the behavior, change the rule first, then its tests, then the code. [Copy and paste](ADMINISTRATION.md#copy-and-paste) explains the use, and [clipboard reports](MANAGED-RDP-ARCHITECTURE.md#reports-of-the-gateway) the technical side. "The guest" is the remote desktop.

**A text of your computer goes to the guest only when you press Ctrl+V there. That paste inserts what the first table says. If the window knows that it cannot, the paste inserts nothing, and a message says so.**

| Rule | What happened last before you pressed Ctrl+V | What the paste inserts |
| --- | --- | --- |
| R1 | You copied a text on your computer, with the keyboard, the mouse or a program. | That text, as it was when you pressed the key. What you copy after that belongs to the next paste. |
| R2 | You copied something on the guest, with a key, the mouse or a command. | What you copied there. No text of your computer replaces it. It does not matter whether you left the window meanwhile, unless you copied something on your computer. |
| R3 | You copied on your computer and on the guest, one right after the other. | What you copied last. For a key that copies, the moment when you pressed it counts, also if it had to wait or the program took long. A program can need long for a copy from a menu or a command, and nothing shows when it was started. If the window cannot tell which copy is the last one, the paste inserts nothing, once, and both sides keep what they have. In two cases, a slow copy from a menu or a command counts as the last one although you started it before, see [What the window cannot know](#what-the-window-cannot-know). |
| R4 | You selected **Send copied text**. | The text of your computer. The button puts it on the clipboard of the guest, also if something newer was copied there, so that you can paste it there with the mouse. If that does not work, a message says so, and you select it again. |
| R5 | A program on the guest copied something by itself. | What the program copied, as on a single computer. But if you copied a text on your computer after that, or just before it, the paste inserts your text, or nothing and a message. |
| R6 | You copied something on your computer that cannot be sent: a picture or a file, a text that the browser does not hand over, or a text that is too long. Or the guest does not take the text, although the window offers it again for about 3.4 seconds, or up to about 5 seconds if the guest answers slowly. | Nothing, once. The next Ctrl+V inserts what the guest has. If the guest does not answer at all, the next Ctrl+V tries it once more before that. |
| R7 | Anything, but the policy does not allow you to paste text from your computer. | What the guest has. Nothing waits, and nothing is dropped. |

| Rule | Situation | What the window does |
| --- | --- | --- |
| R8 | You copy and paste within the guest. | It does nothing about it. Every way to copy and paste works as if you sat there, for text, pictures and files: menus, buttons, keys and commands. The window never replaces the clipboard of the guest because you click, type, leave the window or come back, or because time passes. |
| R9 | You copied a text on the guest. | It puts the text on the clipboard of your computer, up to 256 KB, so that you can press Ctrl+V here. It does not replace anything that you copied here later, also if the report or the text from the guest comes late or twice. The exceptions are two cases of a slow copy from a menu or a command, see [What the window cannot know](#what-the-window-cannot-know). Right after you come back to the window, a text from the guest waits up to half a second, until the browser has said whether you copied something here meanwhile. If the window cannot tell which copy is newer, your computer keeps what it has, and a message says so. The browser lets the window do this only while it is in front. If a copy on the guest gets done while you are in another window, your computer keeps what it has, also after you come back. A message says so only if you copied with a key. |
| R10 | A paste was dropped. | It also drops what you type or click after it, until you pause for 0.7 seconds, and says so. None of it arrives later. So the Enter after a dropped paste does not send a form without its text. |
| R11 | A paste has to wait. | Everything that you press after it waits behind it and arrives in the same order. No key or button stays pressed. It also keeps its distance, as you made it, to within a millisecond. Everything stays up to three seconds behind the paste before it. A paste stays up to three seconds behind the key or click before it, and a key that copies up to three seconds behind the click before it. Between other steps, one second is enough: for a click behind the key or click before it, and for a key behind the click before it. So two clicks do not become a double-click, a paste does not come before the command that copies its text has run, and a copy or a new text does not replace the text of a paste that a program has not read yet. The delay of the paste gets shorter with everything that you leave between two steps beyond that second, and it is gone when you pause for as long as the delay is. If you go on with less than a second between your steps, it stays. A key that you hold down until the text appears pastes once. After a second, a line on the picture says that your input waits. |
| R12 | You paste a new text soon after another Ctrl+V. | A program on the guest can still be busy with the last paste, and would insert the new text for it. So the new text waits, usually until three seconds after that paste. [How long a new text waits](#how-long-a-new-text-waits) has the exact times. The same text again does not wait, unless you copied it once more. If the guest has not asked for the text of the last paste by then, that paste is not finished for certain. Then the new text waits for one more second, and is dropped with a message, once, if that does not help. That has no time limit, because a program that hangs can still insert the new text for the last paste much later. |
| R13 | HyperWatch pauses the session. | It drops what was waiting, with a message, also if only keys or clicks were waiting. None of it arrives later. |
| R14 | The session ends, for example with **Disconnect** or because your access changed. | It sends nothing more. A new window takes over no text, key or message from the old one. |
| R15 | Reports from the gateway come late, twice or not at all. | It comes to the same result, or drops the paste with a message if the guest does not answer within three seconds. |
| R16 | It shows a message. | The message stays for at least 0.7 seconds, and a newer one is added to it until then. |
| R17 | It needs the clipboard of your computer. | It gets the text from the browser with your Ctrl+V. It reads the clipboard by itself only for **Send copied text**, or if a browser does not hand the text over with the key. Edge and Chrome do not do that for Ctrl+Alt+V. The browser can then ask for permission. It never looks at the clipboard at intervals. No clipboard content gets into a log or message. |

## How long a new text waits

The times are fixed. The window does not measure programs, and does not look at which program reads the clipboard.

- **When the time starts:** when the window sends a Ctrl+V to the guest. If that Ctrl+V had to wait itself, the time starts after its wait, not when you pressed it. Every Ctrl+V that the window sends starts it, also for the same text again or for something that was copied on the guest. A dropped paste, a paste with the mouse and **Send copied text** do not start it. Shift+Insert counts like Ctrl+V.
- **How long it takes:** three seconds after a single paste.
- **How quick pastes add up:** each further Ctrl+V moves the end by one second, but always to at least three and at most six seconds after that Ctrl+V. So a Ctrl+V only adds something if more than two seconds of the time are left when it goes out. If you hold Ctrl+V down and the text does not have to wait first, the window sends it again and again, and each time counts. After about 0.7 seconds of that, a new text waits for the whole six seconds.
- **When it is over:** at its end, nothing of it stays. The next Ctrl+V starts with three seconds again, no matter how many there were before. Clicks, other keys, copying, leaving the window and a pause by HyperWatch change nothing about it. A new window starts without it.
- **What it holds back:** a Ctrl+V that needs a new text of your computer, **Send copied text**, also with the same text, and what you press after them (R11). There is no wait before the first paste. A Ctrl+V for the same text again, or for something that was copied on the guest, does not wait either. Only right after you come back to the window, it can wait up to half a second, see [What the window cannot know](#what-the-window-cannot-know).

| Ctrl+V with the same text, seconds after the first one | A new text can go out this long after the last one |
| --- | --- |
| Once | 3 seconds |
| 0 and 0.2 | 3.8 seconds |
| 0 and 1 | 3 seconds |
| 0, 0.2 and 0.4 | 4.6 seconds |
| 0, 0.2, 0.4 and 0.6 | 5.4 seconds |
| 0, 0.2, 0.4, 0.6 and 0.8, or more at that speed | 6 seconds |
| 0, 0.2, 0.4, 0.6, 0.8 and 8 | 3 seconds |

Two more conditions can add to that. The window sends a text only when 1.2 seconds have passed since Windows last answered one, because Windows ignores texts for 0.8 seconds after a program has fetched one. And if the guest has not asked for the text of the last paste, R12 adds one second. After the wait, the new text needs its usual 0.1 to 0.2 seconds to get there.

## What the window cannot know

RDP tells the window that a program on the guest asked for a text. It does not say which program that was, or whether a paste is finished. These cases follow from that, or from what a browser allows:

- **Slow programs:** the wait in R12 covers a paste that takes up to three seconds. If you paste the same text several times quickly, the program has less time for each one: up to 2 seconds for two pastes, about 1.6 for three, 1.5 for four, and about one second or less for eight or more. A program that takes longer can insert the next text for the paste before, or what you copy next on the guest.
- **Pastes with the mouse on the guest:** the window cannot see that a click pastes. So a new text does not wait for it. If you paste with the mouse in a slow program, and press Ctrl+V with a new text before it is done, the program can insert the new text for the first paste too.
- **An Enter right behind a paste:** a console on the guest can handle an Enter before the text of the Ctrl+V in front of it, if Windows has not fetched the text yet. Normally Windows needs less than 0.02 seconds for that. If all processors of the guest are busy, it can need about 0.2 seconds. The console then enters an empty line, and the text stays on the next line without its Enter. There is no message. On a busy guest, press Enter after you see the text.
- **Pasting a text of your computer with the mouse:** right-click and Paste inserts what the guest has. Press Ctrl+V, or select **Send copied text** first.
- **Slow copies on the guest:** nothing shows when a copy from a menu or a command was started. If you copied a text on your computer meanwhile and came back, the late copy can look like the newer one. Then it replaces your text without a message, also if the policy does not allow you to paste. The next Ctrl+V on the guest inserts the text of the late copy, and an Enter after it goes out. This can happen in two cases:
  - **The copy takes three seconds or longer,** and you click or type on the guest after you came back.
  - **The copy takes less than three seconds, and you come back twice.** You start the copy, leave the window, copy a text on your computer and come back. More than a second after you started the copy, you click or type something on the guest. Then you leave the window and come back once more, without copying anything, and the copy gets done only after that. In the tests, that happened every time, with copies that took 1.25 to 2.9 seconds.

  In the tests with copies below three seconds, your text stayed if you came back only once, if you did not click or type in between, if the copy was made with Ctrl+C, or if the browser does not report copies. The window can drop the paste with a message then. All of this comes from a simulation. A model of the remote desktop client of Windows replaces your text in both cases as well, and also in the ones where it stays here, because that client takes over each copy when it is done. Nobody has tried exactly these steps with the real client.
- **A paste before a slow copy on the guest is done:** if you pasted a text of your computer, the copy replaces that text on the guest, as on a single computer.
- **Two copies on the guest within a few seconds:** a report of a copy does not say which key or click it belongs to. If a slow program copies from a menu or for a command, and then for Ctrl+C, the window can take the second copy for a later one. Then Ctrl+V inserts it instead of a text that you copied on your computer right after Ctrl+C.
- **A paste before another program on the guest has finished its copy:** the paste inserts what was there before, as on a single computer. If a picture or a text that is too long was copied on your computer meanwhile, the paste can insert the late copy without a message.
- **What you copy on the guest right after a dropped paste:** it is dropped as well (R10), so the guest still has the text before it. The message says that what you typed or clicked was not sent. If you paste with the mouse after that, the older text appears. The remote desktop client of Windows drops nothing, so it does not have this limit.
- **Long texts over a slow line:** a text of 256 KB needs about two megabits per second to reach the guest within three seconds. If the line is slower, the paste is dropped with a message. The text can get there with the second or third Ctrl+V.
- **A copy on the guest that crosses your paste:** you press Ctrl+V while a slow program on the guest finishes a copy, and what you copied last on your computer is older than that. The text of your computer can already be on its way from the gateway to the guest then. If Windows takes that text after the copy, it replaces the copy. That is possible for some hundredths of a second. If Windows refuses the text, the copy stays, and the window does not offer the text again. If the copy is gone, the paste is dropped with a message that something was copied on the remote desktop at the same moment. Copy it there once more. Otherwise the next Ctrl+V inserts the older text. For about a thousandth of a second, Windows replaces the copy without ever reporting it. And a program that starts its copy while Windows takes over the text can find the clipboard in use. If it gives up then, nothing was copied. In both cases, the paste inserts the older text without a message. The remote desktop client of Windows does not have this limit, because it sends each text when you copy it.
- **A program on the guest that rewrites each text at once,** for example to remove its formatting: if it does so within about 0.1 seconds, the first Ctrl+V of each new text can be dropped with a message. The second one works.
- **A program on the guest that keeps the clipboard open** for more than about 0.2 seconds after each new text: Windows refuses every other text during that time, so a paste can be dropped with a message.
- **A Ctrl+V that nothing took:** you press Ctrl+V while a button or the empty desktop has the focus. Nothing asks for the text then, and the window cannot tell that from a program that hangs and inserts the text later. So it drops the first Ctrl+V of your next new text with a message, no matter how much later that is. The second one works. The same text again is not dropped. The remote desktop client of Windows drops nothing here. If a program really hangs, it inserts the new text for the old paste instead.
- **Browsers that do not report copies:** they cannot tell the window that you copied the same text or another picture again, or that you copied something without leaving the window. They also cannot tell how old the first text is that the window gets from your computer. If you copied something on the guest before, and left the window once, that first Ctrl+V is dropped with a message. Edge and Chrome report copies.
- **A browser that reports a copy late:** after you come back to the window, it waits up to half a second until the browser has said whether you copied something meanwhile. If something is copied on the guest before the browser has said it, or by a program on your computer in this half second, the window cannot tell which copy is newer. Then the next paste can be dropped with a message (R3). If a very busy browser needs more than half a second, an older text of your computer can count as newer than a copy on the guest, without a message. The other way round, Ctrl+V can insert what was copied on the guest before, although you copied a text on your computer after it, also without a message. There is one case with a faster report as well. You copied something before you came back, and then copy on the guest and press Ctrl+V before the browser has said so. If a program on your computer copies something else in the same moment, the text of the guest can replace that one without a message. In tests with real Edge and Chrome, the report always came before the first key.
- **The first half second after you come back:** two more things follow from this.
  - You copied something here and did not paste it. Then you copied something on the guest that did not get to your computer, for example a picture. If you look at another window, come back and press Ctrl+V at once, the paste waits until the half second is over. If a program on the guest copies something in that time, the paste inserts that instead.
  - If you stay in the window for less than half a second and copy something on the guest in that time, the next paste of a new text from your computer is dropped with a message (R3).
- **A browser that has to be asked for the text:** some browsers do not hand over the text together with the paste key. If a program on your computer copies something up to about 0.05 seconds after the key, the paste can get that text already.
- **A Windows session that was open before:** a new window does not know what was copied there earlier. If there is a text on your computer, the first Ctrl+V inserts that one. What you copy on the guest from then on counts as in the rules.
- **A new connection to the same Windows session:** it empties the clipboard of the guest. What was copied there before, also a picture or a file, has to be copied again. Guacamole announces an empty text when it connects, and HyperWatch has never changed that.
- **A guest that takes no text** does not report its own copies either. Then the first Ctrl+V after each copy on your computer is dropped with a message, and the next one inserts what the guest has. If you select **Send copied text** there and press Ctrl+V before the message about it appears, that paste also inserts what the guest has.

## Tests

The title of each test names its rules. This runs all tests of one rule:

```
node --test --test-name-pattern="\bR12\b" tests/managed-rdp-clipboard*.test.mjs
```

The tests run the real window, some of them also the real Guacamole client. The browser, the gateway and the guest are a model that behaves as measured on Windows Server 2025. They do not replace a test with a real browser and a real guest.

| Tests | What they check |
| --- | --- |
| `managed-rdp-clipboard.test.mjs` | Each rule, one by one. |
| `managed-rdp-clipboard-findings.test.mjs` | Single cases that went wrong in earlier versions of this window, with their exact times. |
| `managed-rdp-clipboard-native.test.mjs` | Copying and pasting within the guest. |
| `managed-rdp-clipboard-ordinary.test.mjs` | Predetermined work at the speed of a person. It is the same for each version of the window and does not depend on how it reacts. It counts wrong, missing and repeated pastes, wrong Enters, messages, and how long pastes wait. |
| `managed-rdp-clipboard-sequences.test.mjs` | Every sequence of 16 steps, which are all the ways to copy, paste, click, type and pause from the tables, in 54 kinds of surroundings, such as a slow program, a slow browser, a second program that copies meanwhile, or a program that reads every text. |
| `managed-rdp-clipboard-order.test.mjs` | The part of the window that finds out which copy is the last one. |
| `managed-rdp-clipboard-accepted.test.mjs` | The accepted limit with a slow copy and two returns. It plays the script `accepted/HyperWatch-139-Clipboard-Regression.mjs`. The script itself reports 80 failed cases and ends with an error, because it checks for a behavior that 1.3.9 does not have. The test passes only if exactly these 80 fail, and nothing else in the script does. |

- **With every test run:** all sequences of two steps in all surroundings, and of three steps in the usual one, 50 ms apart. Some sequences of two steps in every two of the surroundings at the same time. 1,500 random sequences of four to seven steps, with other pauses and in up to three surroundings at once. All orders in which the reports can arrive.
- **Before a release:** all sequences of three steps in all surroundings, 50 and 700 ms apart, and all sequences of two steps in every two of them at the same time. `tests/managed-rdp-sequences.mjs` plays them, and also longer ones with other pauses. `node tests/managed-rdp-sequences.mjs random 60000 1` plays 60,000 random ones, and the same number always gives the same sequence.

## Where the rules are in the code

| Part | Rules |
| --- | --- |
| `public/managed-rdp-clipboard.js`, which copy is the last one | R2, R3, R5, R6, R9 |
| `public/managed-rdp-page.js`, the queue: `newPaste`, `onPaste`, `settle`, `work`, `take`, `send` | R1, R4, R6, R7, R11, R12, R15, R17 |
| `public/managed-rdp-page.js`, dropping: `dropQueue`, `dropPaste`, `dropMore`, `interrupt`, `showNotice` | R10, R13, R14, R16 |
| `public/managed-rdp-page.js`, `keepGuestText`, with `reportDueAt` in `managed-rdp-clipboard.js` | R9 |
| `public/managed-rdp-viewer.js`, `clipboard` and `reportClipboard` | R1, R3, R6, R12, R15 |
| `verification/gateway-build/clipboard-reports.patch` | R3, R9, R12, R15 |
