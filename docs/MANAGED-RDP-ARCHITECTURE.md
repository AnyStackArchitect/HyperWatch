<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Browser RDP gateway architecture

This page explains how browser RDP works inside. To install and use it, see [gateway setup](GATEWAY-SETUP.md) and [administration](ADMINISTRATION.md#browser-rdp).

HyperWatch keeps remote access apart from monitoring. The gateway gets no monitoring data, the Collector gets no gateway key, and monitoring goes on when the gateway is off or broken.

## The three paths

| | Core only | Local managed gateway | External gateway |
| --- | --- | --- | --- |
| Where it runs | Nowhere | In WSL 2 on the management VM | On a server that you operate |
| Who installs it | | HyperWatch Setup | You |
| How the browser reaches it | | Through IIS and HyperWatch Core, at the same web address | Directly, at its own HTTPS address |
| Who can end a session | | HyperWatch, at any time | Only the gateway |
| Tested for 1.3.9 | Yes | Yes | No |

## The local managed gateway

The gateway is an Ubuntu 24.04 system with only what it needs: `guacd` and the Guacamole web application 1.6.0 on Tomcat 9.0.125, FreeRDP 3.35.1, and a small supervisor. It comes as a finished image in the Windows package. Setup imports it. Nothing is downloaded or built on your server.

- **Its own account.** WSL does not run under the system account. Setup creates one Windows account that owns the Linux system and is used for nothing else. HyperWatch Host Helper starts and stops it.
- **Bound to the package.** The image, its list of components and its checksums belong to exactly one build of HyperWatch. A changed or foreign image is refused.
- **No address of its own.** Browsers never talk to the gateway. All traffic passes through IIS, with its Windows sign-in, and through HyperWatch Core over an authenticated TLS connection on the local computer.
- **A key for each installation.** The key between HyperWatch and Guacamole is made during the installation and stored for this server only.

### Opening a session

1. The user selects **Connect**. HyperWatch checks the role, the policy, that the VM is running, that its data is current, and that an Admin has approved its address and certificate.
2. HyperWatch issues a launch token for this one VM. It is encrypted and valid for a short time, 10 to 120 seconds.
3. The gateway connects to TCP 3389 of the approved address. FreeRDP accepts only the certificate with the approved SHA-256 fingerprint. Network Level Authentication is required.
4. The user signs in to Windows. HyperWatch does not store the password, key presses or the picture.

### When a session pauses or ends

Core confirms each open session about once a second, and the window reports every three seconds. Without either one the session pauses after about 9 seconds and closes after 30. For what users see, and which changes of access close a session, see [a window that does not answer](ADMINISTRATION.md#a-window-that-does-not-answer).

### Session data and storage

The saved policy decides which channels a session gets, and the gateway enforces it. Printing and the file transfer drive go only to Admin sessions.

Files and print jobs pass through one folder for each session, under `/var/lib/hyperwatch-gateway/transfer`. A VM controls what it writes there, so the `guacd` of HyperWatch limits it:

| Limit | Value |
| --- | --- |
| Each session | 1 GiB, 10,000 files and folders |
| Temporary data of one print job | 256 MiB, reserved as 257 MiB |
| All sessions and print jobs together | 4 GiB |

`guacd` reserves space before it writes, so sessions that write at the same time cannot exceed the total. A print job is converted to a PDF in a separate process with a system call filter. The kernel holds each of its writes until `guacd` has allowed it. The process can write only in its own folder and cannot start programs or open network connections. Files that were deleted but are still open count too. The extra 1 MiB is for the space that the file system needs to keep track of the files.

The gateway removes the folder of a session about a minute after the session ends, and all of them when it starts.

## Clipboard

A text of your computer goes to the remote desktop only with its own Ctrl+V, or when you select **Send copied text**. The browser hands the text over with the `paste` event of that key, so the page needs no permission for it and never looks at the clipboard by itself. The window holds the key back, offers the text to the remote desktop, and sends the key when Windows there has taken the text. What is typed or clicked after that waits in the same queue.

The [clipboard rules](CLIPBOARD-RULES.md) say what the window does in each case. This part explains the reports that it works with.

### Reports of the gateway

`guacd` tells the window what becomes of each text. A report is a clipboard stream of the type `application/vnd.hyperwatch.clipboard` with one word and one number, such as `taken 4`. The number counts the texts that the window has sent completely in this session. `copied` and `crossed` have a second number, which counts the copies on the remote desktop. A report never contains copied text.

| Report | Meaning |
| --- | --- |
| `waiting` | Clipboard redirection is not ready there, for example before the sign-in. The text is offered as soon as it is. |
| `taken` | Windows confirmed the text. |
| `refused` | Windows answered that it did not take the text. |
| `fetched` | A program there asked for the text and got it. |
| `copied` | Something was copied there. The first number is the last text that Windows had answered before that, so the window can tell whether the copy came before or after the text that it has just sent. |
| `crossed` | The window sent the text before it knew of the last copy there. The gateway did not offer it, so that it does not replace that copy. The window then decides again which copy is the last one. |

With each text, the window tells the gateway the number of the last copy that it knew. It stands in the type of the stream, such as `text/plain;copies=7`, and is missing if the window knows of no copy yet. Without it, an older text of the computer could replace a copy whose report is still on its way.

### What Windows does

Three findings on Windows Server 2025 shape how the window offers a text:

- **Windows also confirms texts that it ignores.** If a program fetches a text within 0.8 seconds after the offer, Windows ignores every other text until these 0.8 seconds are over. So the window offers no other text until 1.2 seconds after the last answer.
- **Windows ignored the first offer in some new sessions.** So the window offers each text at least twice, 0.1 seconds apart, and sends the key when Windows has confirmed two offers. Windows answered after about 0.05 seconds in tests, and after up to 0.2 seconds with all processors busy.
- **Windows often refuses the first offer after a pause while its clipboard service (`cbdhsvc`) runs,** and also while a program has the clipboard open. So a refusal does not end a paste. The window makes up to four offers, waits for 1.2 seconds, and tries that up to three times. Then it drops the paste with a message.

`guacd` hands over a text only when it is complete.

### When the next text can go out

RDP has no report for "the program has finished the paste". `fetched` does not say which program asked, and Windows fetches each text only once, so a second paste of the same text gives no report at all. So the window does not guess:

- **It waits a fixed time** after each paste before it offers another text. [Rule R12](CLIPBOARD-RULES.md) has the times.
- **It uses `fetched` only the other way round.** If nobody has asked for the text of the last paste by then, that paste cannot be finished, and the next one is dropped with a message.

A program that needs longer than this wait can still insert the next text for the paste before. No fixed time can rule that out.

### In the source

| File | Task |
| --- | --- |
| `public/managed-rdp-clipboard.js` | Decides which copy is the last one. It has no timers and knows no keys, messages or browser objects. |
| `public/managed-rdp-page.js` | The queue of keys and clicks, the waits and the messages. |
| `public/managed-rdp-viewer.js` | Numbers the texts and reads the reports. |
| `verification/gateway-build/` | The changes to Guacamole and `guacd`, and the build of the image. See [building](BUILDING.md#build-the-linux-gateway). |

If the policy does not allow pasting, `guacd` refuses each text, and Core tells the window so before the session opens.

## The external gateway

HyperWatch creates the launch token with the [JSON authentication](https://guacamole.apache.org/doc/gug/json-auth.html) of Guacamole. The browser then goes directly to your gateway.

**Check saved gateway** uses normal certificate and host name checks. It sends a new encrypted token that grants no connection, checks the answer, and revokes the token through Guacamole's [API](https://github.com/apache/guacamole-client/blob/1.6.0/guacamole/src/main/java/org/apache/guacamole/rest/auth/TokenRESTService.java). Redirects are refused. The result is bound to the address and the key and counts for five minutes. It proves the pairing. It does not prove that `guacd` works or that a VM can be reached.

HyperWatch cannot pause or close a session on an external gateway, and its storage limits do not apply there. [Gateway setup](GATEWAY-SETUP.md#existing-external-gateway) lists what the owner of the gateway has to do.

## Why Linux

Apache documents `guacd` for Unix and Linux and offers no supported Windows version. HyperWatch therefore runs it on Linux, in WSL or on your server. IIS or Tomcat alone cannot replace it.
