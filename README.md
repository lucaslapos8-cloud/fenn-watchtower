# Watchtower for Fenn

It shows what runs on your PC, where it comes from, and points out what looks suspicious, with the reasons in plain words.

> **It is not an antivirus.** It can miss harmful programs and it can be wrong about harmless ones. Keep Windows Defender (or another antivirus) on.

## The map

Everything that runs, as bubbles in groups:

| Group | What is in it |
|---|---|
| **Windows** | signed by Microsoft and in the folder where it belongs |
| **Known apps** | signed by a company Windows trusts |
| **Helpers of apps** | not signed, but part of an app you know, like the helpers of Fenn plugins |
| **Unsigned** | nobody vouches for it. Many small and free programs are like that |
| **Suspicious** | several things about it stand out |
| **Likely malware** | a lot stands out |

The bigger a bubble, the more memory (or processor) it uses. Click a group to go into it, click a program for everything about it: who signed it, memory, processor, since when it runs, whom it talks to, and *why* it stands out. You can also show only what is online, what uses the microphone, camera or location, what is new today, or what you blocked.

## What it looks for

- names that pretend: `svchost.exe` outside Windows' folder, `scvhost.exe`, `invoice.pdf.exe`
- files that say they are from Microsoft but aren't, signatures that don't fit the file any more
- odd places: temporary files, the Recycle Bin, the public folder, loose in AppData
- odd commands: hidden or scrambled PowerShell, scripts that load and run something, switching Defender off, deleting Windows' backups
- odd families: a document that starts a command line
- odd behaviour of unsigned programs: calling the same address like clockwork, ports miners like, minutes of full processor load, adding itself to what starts with Windows

Each of these adds some points. One alone is rarely enough.

## The timeline

The processor as a line, and on it what happened: programs that ran for the first time, installs and removals, microphone, camera and location, first time online, warnings, starts. What lies close together shares a bubble with a number; point at it to open it.

## What you can do

- **End** a program. What belongs to an administrator needs your yes in Windows' own question.
- **Block starting**: Windows won't start this file until you allow it again.
- **Cut its internet**: a rule in Windows' firewall.
- **Scan with Defender**, **look it up** on VirusTotal, **trust it** (as long as the file stays the same).

It always asks first and never does any of this by itself. It doesn't offer to end or block what Windows needs to run.

## Settings

On the plugin's page: a word from the island for suspicious programs (on), for things that add themselves to Windows' start (on), for microphone, camera and location (off), and for programs that run for the first time (unsigned ones). While a game or film is full screen it waits. The palette in the window changes the colours; by default it follows Fenn.

## Known limits

- It looks every two seconds. A program that lives shorter than that can slip through.
- It runs without administrator rights, so it can't see inside programs of an administrator, and command lines of some are hidden.
- A signature only says who made a file, not that it is harmless.
- Blocking works for one file in one place. A copy somewhere else isn't blocked.
- What happened before it was installed is filled in from what Windows remembers (last use of microphone, camera, location, dates of installs).
- This is the first version. Try *Block starting* and *Cut its internet* on something unimportant first; both can be undone in the same place.
- Blocks and firewall rules stay when you remove the plugin. Allow them again first (*Blocked* shows them).

## Privacy and network

Everything stays on this PC, in `%APPDATA%\Fenn\plugin-data\watchtower`: the diary (half a year), first times, the processor line. The plugin itself never goes online. Only when you press *Look it up* and confirm, your browser opens virustotal.com with the fingerprint (SHA-256) of the file; the file itself isn't sent.

## How it works

`tower.cs` is built on your PC with Windows' own C# compiler, once per version. One small program stays and looks (about 0.1 % of the processor); the window only runs while it is open. Blocking uses Windows' *Image File Execution Options* for exactly that path, cutting uses `netsh advfirewall`, ending as administrator uses `taskkill`; Windows asks you each time.

## Install

```powershell
git clone https://github.com/lucaslapos8-cloud/fenn-watchtower "$env:APPDATA\Fenn\plugins\watchtower"
```

Needs Windows 10 or 11 and Python 3.8 or newer. Nothing else is downloaded.

## Changelog

### 1.0.0
The first version: the map in groups, warnings with reasons, the timeline, ending, blocking and cutting off programs, themes, and a word from the island.

## License

MIT with an additional notice, see [LICENSE](LICENSE). `fenn.py` is Fenn's plugin helper (MIT, © The Nook contributors). Not made or approved by Microsoft, VirusTotal, Fenn or any app it names.
