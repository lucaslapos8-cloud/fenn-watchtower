"""Watchtower: what runs on this PC, where does it come from, and is it up to something?

A small program (tower.cs) looks at the processes every two seconds, checks who
signed them, and writes a diary: what ran for the first time, what was
installed, what used the microphone, camera, location or internet. The window
shows it as bubbles in groups and as a timeline. It never ends or blocks
anything by itself.
"""

import ctypes
import os
import re
import sys
import time

import fenn
import memtrim
import tower

for _stream in (sys.stdin, sys.stdout):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
FENN_CONFIG = os.path.join(os.environ.get("APPDATA", ""), "Fenn", "config.toml")
app = fenn.Plugin()

DEFAULTS = {"warn": True, "new": "unsigned", "auto": True, "uses": False,
            "look": "fenn;#7C5CFF;auto;70;1"}         # theme; own colour; background; glow; (unused) (Theme in tower.cs)
NEW = [("Never", "never"), ("Unsigned ones", "unsigned"), ("All", "all")]
settings = {**DEFAULTS, **app.load("settings", {})}
state = {"now": None, "trouble": "", "news": "", "news_path": "", "ready": False}
waiting = []            # what to say once the game or film is over
soon = []               # programs that ran for the first time, said a moment later
said = {}               # what was said, and when: nothing twice within an hour
KINDS = {               # icon, colour, words, glyph for the pill
    "new": ("star", "#8E5BEF", "ran for the first time", "E735"), "install": ("download-simple", "#35BE93", "was installed", "E896"),
    "update": ("arrows-clockwise", "#35BE93", "was installed or updated", "E895"), "remove": ("trash", "#7C89A8", "was removed", "E74D"),
    "microphone": ("microphone", "#36B6E8", "used the microphone", "E720"), "camera": ("camera", "#36B6E8", "used the camera", "E722"),
    "location": ("map-pin", "#36B6E8", "used your location", "E707"), "net": ("globe", "#5B7CFA", "went online for the first time", "E774"),
    "auto": ("power", "#F0924C", "now starts with Windows", "E7E8"), "warn": ("warning", "#E5484D", "looks suspicious", "E7BA"),
    "end": ("x", "#F0924C", "was ended by you", "E711"), "block": ("lock", "#F0924C", "was blocked by you", "E72E"), "allow": ("lock-open", "#35BE93", "was allowed again", "E785"),
    "cut": ("wifi-slash", "#F0924C", "was cut from the internet", "E72E"), "join": ("globe", "#35BE93", "may go online again", "E774")}


def save():
    app.save("settings", settings)


def busy_screen():
    """True while a game, a film or a presentation is full screen."""
    n = ctypes.c_int(0)
    try:
        ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(n))
    except (OSError, AttributeError):
        return False
    return n.value in (2, 3, 4)


# ---------------------------------------------------------------------------
# The diary (events-YYYYMM.txt): time, kind, path, name, more

def diary(n=7):
    """The newest events worth a line on the page."""
    out = []
    try:
        names = sorted((f for f in os.listdir(app.data_dir) if re.match(r"events-\d{6}\.txt$", f)), reverse=True)
    except OSError:
        return out
    for name in names[:2]:
        try:
            with open(os.path.join(app.data_dir, name), "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 60000))
                lines = f.read().decode("utf-8", "replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            p = line.split("\t")
            if len(p) == 5 and p[0].isdigit() and p[1] in KINDS:
                out.append((int(p[0]), p[1], p[3], p[4], p[2]))
        if len(out) >= n:
            break
    return sorted(out, reverse=True)[:n]


def tidy():
    """Half a year of the diary is kept."""
    old = time.strftime("%Y%m", time.localtime(time.time() - 190 * 86400))
    for name in os.listdir(app.data_dir):
        m = re.match(r"events-(\d{6})\.txt$", name)
        if m and m[1] < old:
            try:
                os.remove(os.path.join(app.data_dir, name))
            except OSError:
                pass


def place():
    """Where Fenn's island is: side, monitor, margin, notch."""
    cfg = {}
    try:
        with open(FENN_CONFIG, encoding="utf-8") as f:
            for line in f:
                if line.startswith("["):
                    break
                m = re.match(r'\s*(\w+)\s*=\s*"?([^"#\n]*)"?', line)
                if m:
                    cfg[m[1]] = m[2].strip().lower()
    except OSError:
        pass
    side, mon = cfg.get("placement", "center"), cfg.get("monitor", "primary")
    try:
        margin = max(0.0, min(64.0, float(cfg.get("margin", 0))))
    except ValueError:
        margin = 0.0
    return [side if side in ("left", "right") else "center", "cursor" if "cursor" in mon or "follow" in mon else "secondary" if "second" in mon else "primary", "%g" % margin, "1" if cfg.get("shape") == "notch" else "0"]


def fenn_config():
    """The keys at the top of Fenn's config.toml, as text."""
    cfg = {}
    try:
        with open(FENN_CONFIG, encoding="utf-8") as f:
            for line in f:
                if line.startswith("["):
                    break
                m = re.match(r'\s*(\w+)\s*=\s*"?([^"\n]*)"?', line)
                if m:
                    cfg[m[1]] = m[2].strip()
    except OSError:
        pass
    return cfg


def fenn_glass():
    """The colour of Fenn's glass when somebody chose one: in its settings, or with a theme file. "" for Fenn's own."""
    cfg = fenn_config()
    m = re.match(r"#[0-9a-fA-F]{6}", cfg.get("background_hex", ""))
    if m:
        return m[0]
    pack = cfg.get("theme_pack", "")
    if pack and pack != "fenn" and re.match(r"[\w .-]+$", pack):
        themes = os.path.join(os.path.dirname(FENN_CONFIG), "themes")
        for path in (os.path.join(themes, pack + ".toml"), os.path.join(themes, pack, "theme.toml")):
            try:
                with open(path, encoding="utf-8") as f:
                    m = re.search(r'^\s*glass\s*=\s*\[[^\]]*"(#[0-9a-fA-F]{6})[0-9a-fA-F]{0,2}"\s*\]', f.read(), re.M)
                if m:
                    return m[1]
            except OSError:
                pass
    return ""


def accent():
    return app.accent[:7] if re.match(r"#[0-9a-fA-F]{6}", app.accent or "") else "#7C5CFF"


def look_line():
    return ";".join((settings["look"], accent(), fenn_glass()))


def read_news():
    if state["news"]:
        state["news"] = state["news_path"] = ""
        app.clear_badge()
        app.active(False)
        draw()


# ---------------------------------------------------------------------------
# A word from the island

def wanted(kind, more):
    if kind == "warn":
        return settings["warn"]
    if kind == "auto":
        return settings["auto"]
    if kind == "new":
        return settings["new"] == "all" or settings["new"] == "unsigned" and more == "Not signed"
    if kind == "install":
        return settings["new"] == "all"
    return kind in ("microphone", "camera", "location") and settings["uses"]


def tell(kind, name, more, path):
    now, key = time.time(), kind + "|" + (path or name)
    if not wanted(kind, more) or now - said.get(key, 0) < 3600 or kind == "new" and now - said.get("warn|" + path, 0) < 3600:
        return
    said[key] = now
    if busy_screen():
        waiting.append((kind, name, more, path))
        del waiting[:-5]
        return
    if kind == "warn":
        state.update(news=name + " looks suspicious", news_path=path)
        app.badge_glyph("shield-warning")
        app.active(True)
        why = re.sub(r"^\d+ ", "", more)
    else:
        why = {"new": "%s. Click to look at it" % more if more else "Click to look at it", "auto": "It was added just now", "install": more}.get(kind, "Click to look at it")
    window.nudge(place(), name + " " + KINDS[kind][2], why, look_line(), "warn" if kind == "warn" else "", KINDS[kind][3], path)
    draw()


# ---------------------------------------------------------------------------
# The watcher and the window

window = tower.Window(app.data_dir, lambda line: app._inbox.put({"type": "map", "line": line}))
watcher = tower.Watcher(app.data_dir, lambda line: app._inbox.put({"type": "watch", "line": line}))


def open_window(path=""):
    path = path or state["news_path"]
    read_news()
    window.open(app.dark, look_line(), path)


@app.on_message("watch")
def on_watch(msg):
    f = msg["line"].split("|")
    if f[0] == "state" and len(f) > 7:
        state["now"] = [int(x) if x.isdigit() else 0 for x in f[1:8]]       # apps, processes, unsigned, suspicious, online, processor, memory in MB
        if state["now"][3] == 0 and state["news"]:
            read_news()
    elif f[0] == "event" and len(f) > 4 and f[1] in KINDS:
        what = (f[1], tower.d64(f[2]), tower.d64(f[3]), tower.d64(f[4]))
        if f[1] == "new":
            soon.append((time.time() + 4,) + what)      # if it looks suspicious too, only that is said
        else:
            tell(*what)
    elif f[0] == "ready":
        state["ready"], state["trouble"] = True, ""
    elif f[0] == "failed":
        state["trouble"] = tower.d64(f[1])
        app.log(state["trouble"], "error")
    elif f[0] == "error":
        app.log("watcher: " + msg["line"][:300], "warn")
    draw()


@app.on_message("map")
def on_map(msg):
    f = msg["line"].split("|")
    if f[0] == "nudge":
        if f[2] == "clicked":
            open_window(tower.d64(f[1]) if f[1] != "-" else "")
    elif f[0] == "look" and re.match(r"[a-z]+;#[0-9a-fA-F]{6};[a-z]+;\d+;[01]$", f[1]):
        settings["look"] = f[1]
        save()
    elif f[0] == "failed":
        state["trouble"] = tower.d64(f[1])
        app.log(state["trouble"], "error")
    elif f[0] == "error":
        app.log("window: " + msg["line"][:400], "warn")
    draw()


# ---------------------------------------------------------------------------
# Fenn: the tile and the page

def verdict():
    n = state["now"]
    if state["trouble"]:
        return "Not watching", "orange", "shield-slash"
    if not n:
        return "Looking around\u2026", "dim", "shield"
    return ("%d to look at" % n[3], "orange", "shield-warning") if n[3] else ("All good", "green", "shield-check")


def load():
    n = state["now"]
    return "%d %%  \u00b7  %.1f GB" % (n[5], n[6] / 1024) if n else "Watchtower"


def tile_view():
    words, color, icon = verdict()
    return fenn.row([fenn.icon(icon, size=26, color=color, fill=True),
                     fenn.column([fenn.text(words, bold=True, wrap=False), fenn.text(load(), size="small", color="dim", wrap=False)], gap=0)], gap=10, align="center")


def ago(t):
    d = time.localtime(t)
    days = (time.mktime(time.localtime()[:3] + (0,) * 5 + (-1,)) - time.mktime(d[:3] + (0,) * 5 + (-1,))) / 86400
    return time.strftime("%H:%M", d) if days < 0.5 else "yesterday" if days < 1.5 else "%d %s" % (d.tm_mday, "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[d.tm_mon - 1])


def page_view():
    small = lambda t: fenn.text(t, size="small", color="faint", wrap=True)
    words, color, icon = verdict()
    n = state["now"]
    p = [fenn.row([fenn.icon(icon, size=30, color=color, fill=True),
                   fenn.column([fenn.text(words, size="title", bold=True), fenn.text("%d programs, %d online, %d unsigned" % (n[0], n[4], n[2]) if n else "Checking who made each program", size="small", color="dim")], gap=0),
                   fenn.spacer(), fenn.button("open", label="Open", icon="shield-check", primary=True)], gap=10, align="center")]
    if state["trouble"]:
        p.append(fenn.text(state["trouble"], size="small", color="accent", wrap=True))
    if n:
        p.append(fenn.row([fenn.text("Processor", size="small", color="dim", wrap=False), fenn.progress(min(1, n[5] / 100), color="accent", width=110), fenn.text("%d %%" % n[5], size="small", wrap=False), fenn.spacer(), fenn.text("Memory", size="small", color="dim", wrap=False), fenn.text("%.1f GB" % (n[6] / 1024), size="small", bold=True, wrap=False)], gap=8, align="center"))
    p.append(fenn.divider())
    last = diary()
    for t, kind, name, more, path in last:
        k = KINDS[kind]
        p.append(fenn.row([fenn.icon(k[0], size=16, color=k[1], fill=True), fenn.text(name[:30], wrap=False), fenn.text(k[2], size="small", color="dim", wrap=False), fenn.spacer(), fenn.text(ago(t), size="small", color="dim", wrap=False)], gap=8, align="center"))
    if not last:
        p.append(fenn.text("Nothing happened yet.", color="dim"))
    p += [fenn.divider(), fenn.toggle("warn", settings["warn"], label="Tell me when something looks suspicious"),
          fenn.toggle("auto", settings["auto"], label="Tell me when something adds itself to Windows\u2019 start"),
          fenn.toggle("uses", settings["uses"], label="Tell me when the microphone, camera or location is used"),
          fenn.column([fenn.text("Tell me about programs that run for the first time", size="small", color="dim"), fenn.chips("new", [a for a, _ in NEW], [b for _, b in NEW].index(settings["new"]) if settings["new"] in [b for _, b in NEW] else 1)], gap=4),
          small("It points things out, it is not an antivirus: it can miss something, and be wrong. Keep Windows Defender on. Everything it notes stays on this PC.")]
    return fenn.column(p, gap=10, scroll=True)


sent = {}


def draw():
    for what, view in (("tile", tile_view()), ("page", page_view())):
        if sent.get(what) != view:
            sent[what] = view
            app.tile(view) if what == "tile" else app.page(view, actions=[{"id": "open", "icon": "arrows-out", "tooltip": "Open the window"}])


@app.on("open")
def on_open(e):
    open_window()


def toggled(i):
    @app.on(i)
    def _(e):
        settings[i] = bool(e.get("value"))
        save()
        draw()


for _i in ("warn", "auto", "uses"):
    toggled(_i)


@app.on("new")
def on_new(e):
    settings["new"] = NEW[e["value"]["index"]][1]
    save()
    draw()


@app.on_message("page_open")
def on_page_open(msg):
    draw()


@app.on_message("theme")
def on_theme(msg):
    window.send("fenn|%d|%s|%s" % (app.dark, accent(), fenn_glass()))
    draw()


@app.every(1)
def shortly():
    while soon and time.time() >= soon[0][0]:
        tell(*soon.pop(0)[1:])


@app.every(20)
def later():
    if waiting and not busy_screen():
        todo = sorted(waiting, key=lambda w: w[0] != "warn")[0]
        del waiting[:]
        said.pop(todo[0] + "|" + (todo[3] or todo[1]), None)
        tell(*todo)


_stamps = {f: os.path.getmtime(os.path.join(HERE, f)) for f in os.listdir(HERE) if f.endswith((".py", ".cs", ".ico"))}


@app.every(2)
def check_code():
    """Restarts (Fenn starts the plugin again after it exits) when its code changes, at most every 25 seconds."""
    for f, t in _stamps.items():
        try:
            if os.path.getmtime(os.path.join(HERE, f)) != t:
                mark = os.path.join(app.data_dir, "reloaded")
                if os.path.exists(mark) and time.time() - os.path.getmtime(mark) < 25:
                    return
                open(mark, "w").close()
                app.stop()
                return
        except OSError:
            pass


if __name__ == "__main__":
    tidy()
    draw()
    watcher.start()
    memtrim.start()
    try:
        app.run()
    finally:
        watcher.close()
        window.close()
