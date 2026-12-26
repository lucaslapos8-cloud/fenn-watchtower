"""Builds tower.cs on this PC and runs it: the watcher, which stays as long as the
plugin does, the window while it is open, and a word from the island."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NO_WINDOW = 0x08000000
REFS = ["System.dll", "System.Core.dll", "System.Xaml.dll", "System.Web.Extensions.dll", "System.Windows.Forms.dll", "System.Drawing.dll", "System.Security.dll", "Microsoft.CSharp.dll"]
WPF = ["PresentationFramework.dll", "PresentationCore.dll", "WindowsBase.dll"]
_building = threading.Lock()


def e64(s):
    return base64.b64encode((s or "").encode("utf-8")).decode("ascii")


def d64(s):
    try:
        return base64.b64decode(s).decode("utf-8", "replace")
    except ValueError:
        return ""


def build(data_dir):
    """Compiles tower.cs into <data>/bin/watchtower-<hash>.exe, once per version of it."""
    with _building:
        icon, code = os.path.join(HERE, "tower.ico"), b""
        for name in ("tower.cs", "tower.ico"):
            with open(os.path.join(HERE, name), "rb") as f:
                code += f.read()
        tag = hashlib.sha1(code).hexdigest()[:10]
        bindir = os.path.join(data_dir, "bin")
        os.makedirs(bindir, exist_ok=True)
        exe = os.path.join(bindir, "watchtower-%s.exe" % tag)
        if os.path.exists(exe):
            return exe
        windir = os.environ.get("WINDIR", r"C:\Windows")
        base = os.path.join(windir, "Microsoft.NET", "Framework64", "v4.0.30319")
        if not os.path.exists(os.path.join(base, "csc.exe")):
            raise RuntimeError("Windows' C# compiler (.NET Framework 4) is missing")
        tmp = os.path.join(bindir, "watchtower-%s.new.exe" % tag)
        args = [os.path.join(base, "csc.exe"), "-nologo", "-target:winexe", "-optimize+", "-platform:x64", "-warn:0", "-win32icon:" + icon, "-out:" + tmp]
        args += ["-r:" + os.path.join(base, r) for r in REFS] + ["-r:" + os.path.join(base, "WPF", r) for r in WPF]
        r = subprocess.run(args + [os.path.join(HERE, "tower.cs")], capture_output=True, timeout=120, creationflags=NO_WINDOW, cwd=bindir, stdin=subprocess.DEVNULL)
        if r.returncode != 0 or not os.path.exists(tmp):
            sys.stderr.write("watchtower: compile failed\n%s\n" % r.stdout.decode("mbcs", "replace")[-1500:])
            raise RuntimeError("the watching program could not be compiled")
        os.replace(tmp, exe)
        for name in os.listdir(bindir):
            if name.startswith("watchtower-") and name.endswith(".exe") and name != os.path.basename(exe):
                try:
                    os.remove(os.path.join(bindir, name))
                except OSError:
                    pass
        return exe


def run(data_dir, *args, timeout=60):
    r = subprocess.run([build(data_dir)] + [str(a) for a in args], capture_output=True, timeout=timeout, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL)
    return r.returncode, r.stdout.decode("utf-8", "replace").strip()


class Window(object):
    """The window while it is open. `got(line)` runs on another thread."""

    def __init__(self, data_dir, got):
        self.data_dir, self.got, self.proc = data_dir, got, None

    def send(self, line):
        p = self.proc
        if p and p.poll() is None:
            try:
                p.stdin.write((line + "\n").encode("utf-8"))
                p.stdin.flush()
            except (OSError, ValueError):
                pass

    def open(self, dark, look, path=""):
        p = self.proc
        if p and p.poll() is None:
            self.send("front")
            if path:
                self.send("show|" + e64(path))
            return
        threading.Thread(target=self._run, args=(["window", self.data_dir, "1" if dark else "0", look],), kwargs={"path": path}, daemon=True).start()

    def nudge(self, place, words, more, look, tone, glyph, path):
        threading.Thread(target=self._run, args=(["nudge"] + place + [e64(words), e64(more), look, tone, glyph], e64(path) or "-"), daemon=True).start()

    def _run(self, args, aside="", path=""):
        try:
            p = subprocess.Popen([build(self.data_dir)] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=NO_WINDOW)
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            self.got("failed|" + e64(str(e)))
            return
        if not aside:
            self.proc = p
            if path:
                self.send("show|" + e64(path))
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if line:
                self.got(("nudge|%s|" % aside if aside else "") + line)
        p.wait()

    def close(self):
        p = self.proc
        if p and p.poll() is None:
            p.terminate()


class Watcher(object):
    """The program that looks. Started again when it ends by itself, but not for ever."""

    def __init__(self, data_dir, got):
        self.data_dir, self.got, self.proc, self.over = data_dir, got, None, False

    def start(self):
        threading.Thread(target=self._keep, daemon=True).start()

    def _keep(self):
        ends = []
        while not self.over:
            try:
                self.proc = p = subprocess.Popen([build(self.data_dir), "watch", self.data_dir], stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=NO_WINDOW)
            except (OSError, RuntimeError, subprocess.SubprocessError) as e:
                self.got("failed|" + e64(str(e)))
                return
            for raw in p.stdout:
                line = raw.decode("utf-8", "replace").strip()
                if line:
                    self.got(line)
            p.wait()
            ends = [t for t in ends if time.time() - t < 600] + [time.time()]
            if len(ends) > 4:
                self.got("failed|" + e64("the watching program keeps ending"))
                return
            time.sleep(5)

    def close(self):
        self.over = True
        p = self.proc
        if p and p.poll() is None:
            p.terminate()
