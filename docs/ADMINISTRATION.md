<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Administration

You do the everyday administration of HyperWatch in the browser. Setup and PowerShell on the server are for installation, repair, backup, restore and recovery only.

- [Roles](#roles)
- [Your own view](#your-own-view)
- [The collection account](#the-collection-account)
- [Hyper-V environment connections](#hyper-v-environment-connections)
- [Alert policy](#alert-policy)
- [Notification policy and SMTP](#notification-policy-and-smtp)
- [Browser RDP](#browser-rdp)
- [Copy and paste](#copy-and-paste)
- [System](#system)

## Roles

| Role | Can do |
| --- | --- |
| Reader | See the dashboard, environments, history and alerts |
| Operator | The same, and refresh, acknowledge alerts, add notes, plan maintenance, and open browser RDP if the policy allows it |
| Admin | The same, and manage access, connections, the collection account, alert policy, email, remote access and backups |

The server checks the role with every request. A hidden button is not the protection.

In **Access**, an Admin adds and removes members of the three local groups **HyperWatch Administrators**, **HyperWatch Operators** and **HyperWatch Readers**. You can add users and domain groups. The page shows only direct members and does not open domain groups. A user who is in more than one group gets the highest role. HyperWatch does not accept a local group of the same name that Setup did not create.

If no Admin is left, use [emergency Admin recovery](DEPLOYMENT-WINDOWS.md#emergency-admin-recovery).

### When a change of access takes effect

A browser keeps its Windows sign-in while its connection stays open, so HyperWatch also checks current membership on every request. An open remote desktop window closes within seconds of the user losing access. If its browser does not answer at that moment, the session is paused and closes [after 30 seconds at the latest](#a-window-that-does-not-answer).

| Change | Takes effect |
| --- | --- |
| A user or group is added to or removed from a HyperWatch group | Within about 5 seconds |
| A local account is disabled or deleted | Within about 5 seconds |
| A domain account is disabled or deleted, or a user is removed from a domain group | About 10 seconds after the domain controller that HyperWatch asks has the change |
| A domain account expires | About 10 seconds after it expires |
| A user is added to a domain group | At the user's next Windows sign-in |

For a domain user, the server asks a domain controller about the account and its groups every 10 seconds, over LDAP (TCP 389) with its own computer account. After a pause of 30 seconds or more, the user's next request waits up to 5 seconds for a new answer. This check can only take access away. A deleted account that HyperWatch has not seen since IIS started its application pool loses access once Windows no longer finds its name, which can take longer because Windows caches names.

**When no domain controller answers**, a domain user works as **Reader**. Admin and Operator need an answer from the domain that is less than 30 seconds old and covers the account, its expiry and its groups. As soon as a check fails or is incomplete, HyperWatch refuses that user's changes. With the local managed gateway it also closes their remote desktop windows; an external gateway keeps its own sessions. Monitoring stays available, so a domain outage does not hide your environments. Someone found removed or disabled stays refused until IIS restarts its application pool. After such a restart, and until the domain answers, the Windows sign-in decides again, for Reader only. The user's own role returns within about a minute after a domain controller answers again, without a new sign-in.

Local Windows accounts do not depend on the domain. **Keep at least one local account in the HyperWatch Administrators group**, so that you can still administer HyperWatch while the domain is away.

For Admin and Operator, a domain user must be a direct member of the HyperWatch group, or be in a member group that the user's own domain reports. A group from another domain that the user's domain does not report gives Reader only. The server's computer account must be able to read the user's `userAccountControl`, `accountExpires` and `tokenGroups` in Active Directory. By default it can. If it cannot, that user stays Reader. This also applies to every domain whose controllers the server cannot reach on TCP 389 or cannot sign in to, for example over a one-way trust. An account that belongs neither to a domain nor to this server, such as a Microsoft Entra account, also gets Reader at most.

HyperWatch is not supported on a domain controller, and Setup refuses to install there. A domain controller has no local accounts, so no Admin could sign in with that role while the domain does not answer.

These changes are noticed only when the browser signs in again:

- Reader access through a group from a different domain than the user's
- a local account that expires, or a changed password
- a group change for a Reader, if the server's computer account may not read `tokenGroups`

To take access away without relying on the domain, remove the user or the domain group from the HyperWatch group.

## Your own view

Select your account at the top right:

- **Appearance** switches between **Light** and **Dark**. The browser remembers it.
- **Sign off** clears the data of this browser tab and stops its requests until you select **Sign in**. It does not sign you out of Windows. Something that the server already accepted can still finish.

## The collection account

The people who use HyperWatch and the account that reads the hosts are separate. After the installation, the Collector runs with a built-in account that has no rights on your hosts.

In **Connections**, under **Primary collection identity**, an Admin chooses **gMSA (preferred)** or **Service account**, selects **Validate identity** and then **Apply identity**. This changes only the Collector. The environments stay as they are. Then run **Test permissions** for each environment.

[Permissions for collection](LEAST-PRIVILEGE-COLLECTION.md) explains the choice and the rights on the hosts. A standalone host can have a [credential of its own](LEAST-PRIVILEGE-COLLECTION.md#a-stored-credential) instead.

## Hyper-V environment connections

To add an environment, open **Connections**:

1. Choose **Failover Cluster** or **Standalone Hyper-V**. You see only what you chose in Setup. **Modify** in Setup adds the other one.
2. Enter a display name and the FQDN or management name.
3. Choose the polling interval and the authentication: **Primary collection identity**, or **Stored Windows credential** for a standalone host over [WinRM with HTTPS](DEPLOYMENT-WINDOWS.md#winrm-over-https-for-hosts-with-a-stored-credential).
4. Select **Test access**, then **Add environment**.

HyperWatch finds nodes, volumes and VMs by itself, and again with each poll. The password stays in the form while you test. It is cleared when you add the environment or leave the form, and the browser never stores it. If the connection breaks while you add an environment, look in **Connections** before you try it again.

For an existing environment you can change the name, the address, the interval and the authentication, turn polling off, select **Test permissions**, or select **Rediscover**.

**A standalone host that joins a cluster** can keep its history. Change its type, enter the new address if it is different, and save. HyperWatch refuses the change if it cannot prove that it is the same environment.

If a poll fails, HyperWatch says so and keeps the last values. It does not turn missing data into zero.

## Alert policy

**Alert Policy** sets the limits for everything, for one environment or for one host, volume or VM. The page shows where each value comes from and can go back to the inherited one. The warning must come before the critical limit.

If you turn a condition off, HyperWatch no longer reports it, but still reads and records the data. Some conditions have no switch. The monitoring guide has the [default limits](MONITORING.md#alerts) and names the conditions without a switch.

## Notification policy and SMTP

The alert policy decides what is an alert. **Email** decides which alerts are sent, and to whom: recipients, lowest severity, categories, and the events: **New alerts**, **Escalations** and **Resolved alerts**. An escalation is an alert that got worse, for example from warning to critical. **Maintenance start and end** sends one email when a [maintenance window](MONITORING.md#maintenance) starts and one when it ends. It is on by default.

To set up the relay:

1. Enter server, port, **TLS mode**, sender and, if needed, the account. Use **STARTTLS** or **Implicit TLS** with an account. Use a connection without TLS only for an internal relay without a password.
2. Select **Test connection**. It sends no email.
3. Select **Send styled test**. It sends one.
4. Turn on **Enable email delivery** and select **Save email settings**.

An internal relay, or a port other than 25, 465, 587 and 2525, must first be [approved on the server](DEPLOYMENT-WINDOWS.md#alerting-and-smtp). An Admin in the browser cannot do that. When a test fails, HyperWatch shows only a general reason, not the answer of the relay.

The saved password is never shown again. If you leave the field empty, the saved one stays.

## Browser RDP

With browser RDP, Admins and Operators open the desktop of a VM in the browser. It is off by default. [Browser RDP gateway setup](GATEWAY-SETUP.md) explains how to turn it on and how to prepare a VM.

- **Readers** can never connect.
- **Operators** can connect only if **Allow Operator role to connect** is on. They never get file transfer or printing.
- **Admins** can connect, and manage the policy and the approved addresses.

**Each VM needs the approval of an Admin.** In **Configure RDP target**, an Admin approves the address and the certificate of the VM. Addresses that the VM reports are only suggestions. HyperWatch connects only to an approved address that shows the approved certificate. A changed address or certificate needs a new approval. **Clear approved target** removes both.

**Recent remote sessions** in **Remote Access** shows who opened which VM and when, and for the local gateway also when the session ended. Entries are kept for 90 days. HyperWatch does not store passwords, key presses or the picture.

The rest of this part describes the local managed gateway. An external gateway shows its own window and decides itself how long a session lasts.

A browser's remote desktop windows close 8 hours after it opened the first one, or [within seconds when the user loses access](#when-a-change-of-access-takes-effect). Connect again to continue; the guest keeps the Windows session according to its own settings.

A remote desktop window can stay in the background or minimized: it asks the browser not to put it to sleep.

While a remote desktop is open, HyperWatch checks about once a second whether the session is still allowed, and renews it in the background. **Launch-token lifetime**, in the advanced settings of **Remote Access**, does not limit an open session. It limits how long a new session can take to sign in to the gateway. All remote desktops run through HyperWatch Core on the server. If Core stops or hangs, they end within about 10 seconds.

When a session ends by itself, the window says why and offers **Reconnect**. It opens a new session to the same VM after HyperWatch has checked the user's access again. The user signs in to the guest again and finds the same Windows session, unless the guest has ended it.

### A window that does not answer

Each open window reports to HyperWatch every three seconds, for its own session only. Other remote desktop windows of the same browser don't keep a silent one open. When its page is too busy to do that, a background thread of the page reports instead. A computer that sleeps or is too busy, a browser that pauses the window, or a network problem can interrupt that. HyperWatch then pauses the session instead of closing it:

- After about 9 seconds without a report, nothing passes in either direction: no picture, sound, key press, click, clipboard text or file. The window dims the desktop and says that the session is paused.
- When the window reports again, the session goes on. Keys and clicks from the pause are dropped, so they never arrive late.
- After 30 seconds without a report, HyperWatch closes the session, and with it the connection to the VM.
- When the computer sleeps or has no network, Windows on the server can give up the network connection sooner, after about 15 seconds. The session then ends at that moment. The window says so within a few seconds of being back and offers **Reconnect**.

HyperWatch also pauses a session when its own checks are late because the server is overloaded.

During a pause, HyperWatch keeps checking the session about once a second. If browser RDP is turned off, the VM's approved target or certificate changes, or the 8 hours are over, the session closes within seconds, paused or not. One part of access can only be confirmed when the window reports: the user's own Windows account and groups, because IIS checks them with each request. If a user is removed from a HyperWatch group, or their account is disabled or deleted, while their window does not answer, the paused connection to the VM can stay open until the 30 seconds are over. Nothing can be seen or done through it, and the first report of the window closes it.

### Session features

Admins set session redirection in **Remote Access** under **Advanced gateway, launch and redirection settings**. The gateway applies the saved policy to each new session. Clipboard copy and paste are on by default. Printing, the file transfer drive, audio output and microphone input are off by default; enable them only where your environment permits. Printing and the drive are issued only to Admins.

| Setting | Default | Behavior |
| --- | --- | --- |
| Clipboard copy | On | Text copied on the guest reaches the local clipboard, up to 256 KB. A longer text, a picture or a file stays on the guest. The local clipboard keeps its content, and the window shows no message. |
| Clipboard paste | On | Text that you copied on your computer goes to the guest when you press Ctrl+V there. A text over 131,072 characters or 256 KB is not sent, and the window says so. Pictures and files are not sent. See [copy and paste](#copy-and-paste). |
| Printing (to a downloaded PDF) | Off | Admins only. The guest sees a printer named **HyperWatch PDF**. Each print job downloads as a PDF to the browser's Downloads folder, up to 32 MB. On the local managed gateway, a job is stopped before its temporary files hold more than 256 MB. |
| File transfer drive (upload and download) | Off | Admins only. The guest sees a drive named **HyperWatch Transfer**. Select **Upload file**, or drag files onto the desktop, to copy them to the drive (up to 256 MB per file). Files saved to the drive's Download folder go to the browser's Downloads folder, up to 32 MB each. |
| Audio output | Off | Guest audio plays in the browser. |
| Microphone input | Off | The browser asks for microphone permission, then passes microphone input to the guest. Browsers allow microphone access only over HTTPS. |

Each session has its own transfer folder on the gateway. On the local managed gateway a session can store up to 1 GB there, in up to 10,000 files and folders, and all sessions and print jobs together up to 4 GB. Each print job counts as 257 MB while it is made. Of these, 1 MB is for what the file system needs to keep track of the files. When a session reaches its limit, the guest and the remote desktop window report that the drive is full. Other sessions are not affected. To make room, delete files from the **HyperWatch Transfer** drive. When all sessions together reach 4 GB, the window says that the gateway has no space left for files until another session deletes files or ends. The gateway removes a session's folder about a minute after the session ends, and all of them when it starts. An external gateway has none of these limits; its owner must limit and clean up that storage. **Disconnect** ends the session and closes the remote desktop window.

## Copy and paste

Use Ctrl+C and Ctrl+V to copy and paste text between your computer and the remote desktop. Right-click copy and paste remains available within the remote desktop.

[![With text sharing enabled on the local managed gateway, use Ctrl+V to paste PC text in the VM or choose Send copied text before using the VM menu. Copy inside the VM to paste on the PC. Right-click menus still work within the VM.](images/hyperwatch-clipboard.png)](images/hyperwatch-clipboard.png)

This is how the window of the local managed gateway works. An external gateway shows its own page. Both directions must be allowed in the [session features](#session-features). The [clipboard rules](CLIPBOARD-RULES.md) say what the window does in each case, and which tests cover it.

| From | To | How |
| --- | --- | --- |
| Your computer | The remote desktop | Copy the text in any way, also with the right mouse button. Then press Ctrl+V in the remote desktop. Shift+Insert and Ctrl+Shift+V work as well if the program there knows them. |
| The remote desktop | Your computer | Copy the text there in any way. Then press Ctrl+V on your computer. Keep the window in front until you have copied. |
| The remote desktop | The remote desktop | As if you sat there: with menus, buttons, keys and commands, for text, pictures and files. The window leaves the clipboard there alone. |

**To paste text from your computer with the mouse,** for example into a program without Ctrl+V, select **Send copied text** first. The browser asks once for permission to read the clipboard. After that, use the menu of the program on the remote desktop. Without the button, a menu there inserts what the remote desktop has: what was copied there last, or an older text of your computer that you pasted there with Ctrl+V. No message appears then, because the window cannot see what a click does.

**Which copy counts.** Ctrl+V pastes what you copied last, on either side. When you switch to another window and back, nothing changes on the remote desktop. If you copied on both sides at almost the same time, the window sometimes cannot tell which copy was the last one. Then it pastes nothing and says so. Press Ctrl+V again to paste what was copied on the remote desktop, or select **Send copied text**.

**When a paste waits.** A new text usually appears after 0.1 to 0.2 seconds. But a program that is still busy with the last paste could insert the new text for it. So a new text goes out at the earliest three seconds after the last Ctrl+V went to the remote desktop, no matter what that one inserted. If you press Ctrl+V again while more than two seconds of that time are left, it gets one second longer, up to six seconds after the last one. Holding Ctrl+V down can count as several pastes. Nothing ends this time early. When it is over, the next paste starts with three seconds again. The clipboard rules have [the exact times](CLIPBOARD-RULES.md#how-long-a-new-text-waits). **Send copied text** waits in the same way, also with the same text. If you go on to paste a new text every one or two seconds, the waits add up, and a text can appear more than ten seconds late. After one second, a line on the picture says that your input is waiting. The same text again does not wait, unless you copied it once more. What you type or click after a waiting paste arrives behind it, in the same order and at about the same distance. This delay gets shorter whenever you leave more than a second between two steps, and it is gone after a pause of a few seconds.

**When nothing is pasted.** If the window cannot get the right text to the remote desktop, it pastes nothing and says why. What you type or click right after that is dropped too, until you pause for 0.7 seconds, so that an Enter does not send a form without its text. None of it arrives later. That also applies to a copy: if you copied something there right after the message, copy it again. A paste is dropped when:

- what you copied last on your computer is a picture or a file, or the text is too long
- the browser does not hand over the text
- Windows takes no text, for example because nobody is signed in there, or does not take this one, although the window tries it for 3 to 5 seconds
- something else was copied on the remote desktop at the same moment
- nothing on the remote desktop has asked for the text of the paste before
- the session is interrupted before the paste goes out

The message says what Ctrl+V does next.

**What the window cannot prevent.** RDP does not say when a program has finished a paste. A program that takes longer than the wait above can insert the next text for the paste before. The remote desktop client of Windows (`mstsc.exe`) has no such wait: it hands over the next text at once. If you paste with the mouse on the remote desktop, the window cannot see that at all, so wait until the text is there before you press Ctrl+V with a new one.

RDP does not say either when a copy on the remote desktop was started. If a copy there from a menu or a command needs more than a second, and you copy something on your computer before it is done, the late copy can replace the newer text of your computer without a message. That needs a click or a key on the remote desktop after you came back, and either a copy that takes three seconds or longer, or a second trip to another window. The clipboard rules have [the exact cases](CLIPBOARD-RULES.md#what-the-window-cannot-know). Wait until a slow copy is done before you copy something else.

## System

**System** is for Admins. It shows the version, the services, the database and its size, the collection queue, the email queue, the last backup and the diagnostics.

| Button | What it does |
| --- | --- |
| **Create validated backup** | Creates and checks a [backup](OPERATIONS.md#back-up) on the server. It does not download it. |
| **Run self-test** | Checks the services and reads the whole database file. Use it if you suspect a damaged disk or database. With a large database this takes minutes. Monitoring goes on meanwhile. |
| **Export safe configuration** | Downloads the settings without passwords, keys, history or database. It is not a backup. |

HyperWatch refuses a poll with more than 20,000 active alerts, or with more than 24 MiB of data, and reports it as failed. That is far more than normal. Check the host if you see it.

## Keep it safe

- Never open port 8787 of HyperWatch Core to the network. Browsers use only the IIS address.
- Keep at least one local account in **HyperWatch Administrators**.
- Use an account of its own for collection, and never a Domain Admin.
- Restrict who can sign in to the management VM. An administrator of that server can change everything in HyperWatch.
- Create a [backup](OPERATIONS.md#back-up) before larger changes and test a restore from time to time.
- Remove passwords and names before you [share logs or screenshots](TROUBLESHOOTING.md#prepare-support-evidence).
