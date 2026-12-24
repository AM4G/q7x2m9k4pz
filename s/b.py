#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath

P = re.compile(r"^AGE-SECRET-KEY(?:-PQ)?-1[0-9A-Z]+$")
Q = re.compile(r"^[0-9a-f]{64}$")


class E(RuntimeError):
    pass


def h(p: Path) -> str:
    x = hashlib.sha256()
    with p.open("rb") as f:
        for q in iter(lambda: f.read(1024**2), b""):
            x.update(q)
    return x.hexdigest()


def r(cmd: list[str], cwd: Path, env: dict[str, str], t: float) -> int:
    if t <= 0:
        return 124
    try:
        p = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return 127
    try:
        return p.wait(timeout=t)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
        return 124


def e0(w: Path) -> dict[str, str]:
    d = w / "2"
    d.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(d),
        "TMPDIR": str(d),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "GOPATH": str(d / "0"),
        "GOCACHE": str(d / "1"),
        "GOFLAGS": "-mod=readonly",
        "GOTOOLCHAIN": "local",
    }


def k0(v: str, p: Path) -> Path:
    lines = [
        x.strip()
        for x in (v or "").splitlines()
        if x.strip() and not x.strip().startswith("#")
    ]
    if not lines or not any(P.match(x) for x in lines):
        raise E
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, ("\n".join(lines) + "\n").encode())
    finally:
        os.close(fd)
    return p


def k1(p: Path, w: Path) -> str:
    try:
        x = subprocess.run(
            ["age-keygen", "-y", str(p)],
            env=e0(w),
            text=True,
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise E from None
    v = x.stdout.strip()
    if x.returncode != 0 or not v.startswith("age1") or len(v) > 4096:
        raise E
    return v


def d0(root: Path, w: Path, key: Path) -> Path:
    src = root / "d"
    if not src.is_dir() or src.is_symlink():
        raise E
    names = sorted(p.name for p in src.iterdir())
    parts = [n for n in names if re.fullmatch(r"[0-9]{3}", n)]
    if not parts or names != sorted(parts + ["c"]):
        raise E
    if parts != [f"{i:03d}" for i in range(len(parts))]:
        raise E
    files = [src / n for n in parts]
    if any(p.is_symlink() or not p.is_file() for p in files):
        raise E
    sizes = [p.stat().st_size for p in files]
    if (
        not sizes
        or sizes[0] == 0
        or sum(sizes) > 256 * 1024**2
        or len(set(sizes[:-1])) > 1
        or (len(sizes) > 1 and sizes[-1] > sizes[0])
    ):
        raise E
    c = (src / "c").read_text(encoding="utf-8").split()
    if not c or not Q.match(c[0]):
        raise E
    x = hashlib.sha256()
    blob = w / "6"
    with blob.open("wb") as out:
        for p in files:
            with p.open("rb") as f:
                for q in iter(lambda: f.read(1024**2), b""):
                    x.update(q)
                    out.write(q)
    if x.hexdigest() != c[0]:
        raise E
    arc = w / "7"
    if r(["age", "-d", "-i", str(key), "-o", str(arc), str(blob)], w, e0(w), 600) != 0:
        raise E
    blob.unlink(missing_ok=True)
    if arc.stat().st_size > 512 * 1024**2:
        raise E
    dest = w / "1"
    dest.mkdir()
    z = subprocess.Popen(
        ["zstd", "-dc", str(arc)],
        env=e0(w),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    seen: set[str] = set()
    total = 0
    count = 0
    try:
        assert z.stdout is not None
        with tarfile.open(fileobj=z.stdout, mode="r|") as tar:
            for m in tar:
                count += 1
                if count > 20000:
                    raise E
                name = m.name[2:] if m.name.startswith("./") else m.name
                name = name.rstrip("/")
                if not name or name == ".":
                    continue
                pp = PurePosixPath(name)
                if (
                    pp.is_absolute()
                    or ".." in pp.parts
                    or "" in pp.parts
                    or name in seen
                ):
                    raise E
                seen.add(name)
                out = dest.joinpath(*pp.parts)
                if m.isdir():
                    out.mkdir(parents=True, exist_ok=True)
                    if out.is_symlink():
                        raise E
                elif m.isfile():
                    total += m.size
                    if m.size < 0 or total > 2 * 1024**3:
                        raise E
                    out.parent.mkdir(parents=True, exist_ok=True)
                    if out.parent.is_symlink() or out.exists() or out.is_symlink():
                        raise E
                    srcf = tar.extractfile(m)
                    if srcf is None:
                        raise E
                    fd = os.open(
                        out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                    )
                    left = m.size
                    try:
                        while left:
                            q = srcf.read(min(1024**2, left))
                            if not q:
                                raise E
                            os.write(fd, q)
                            left -= len(q)
                    finally:
                        os.close(fd)
                    os.chmod(out, 0o755 if m.mode & 0o111 else 0o644)
                else:
                    raise E
        if z.wait(timeout=60) != 0:
            raise E
    except BaseException:
        try:
            os.killpg(z.pid, signal.SIGKILL)
        except OSError:
            pass
        z.wait()
        raise
    finally:
        arc.unlink(missing_ok=True)
    for p in dest.rglob("*"):
        if p.is_symlink():
            raise E
    return dest


def o0(plain: Path, w: Path, out: Path, rec: str) -> None:
    files: list[Path] = []
    total = 0
    for p in sorted(plain.rglob("*")):
        if p.is_symlink():
            raise E
        if p.is_dir():
            continue
        if not p.is_file():
            raise E
        files.append(p)
        total += p.stat().st_size
        if len(files) > 10000 or total > 4 * 1024**3:
            raise E
    if not files:
        raise E
    arc = w / "5"
    af = arc.open("wb")
    z = subprocess.Popen(
        ["zstd", "-q", "-3", "-c"],
        env=e0(w),
        stdin=subprocess.PIPE,
        stdout=af,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    af.close()
    try:
        assert z.stdin is not None
        with tarfile.open(fileobj=z.stdin, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for p in files:
                info = tar.gettarinfo(str(p), arcname=p.relative_to(plain).as_posix())
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = 0
                info.mode = 0o755 if p.stat().st_mode & 0o111 else 0o644
                with p.open("rb") as f:
                    tar.addfile(info, f)
        z.stdin.close()
        if z.wait(timeout=600) != 0:
            raise E
    except BaseException:
        try:
            os.killpg(z.pid, signal.SIGKILL)
        except OSError:
            pass
        z.wait()
        raise
    tmp = out / "0.tmp"
    if r(["age", "-r", rec, "-o", str(tmp), str(arc)], w, e0(w), 600) != 0:
        tmp.unlink(missing_ok=True)
        raise E
    arc.unlink(missing_ok=True)
    os.replace(tmp, out / "0")
    (out / "0.sha256").write_text(f"{h(out / '0')}  0\n", encoding="utf-8")


def i0(root: Path, w: Path, key: Path, work: Path,
       vals: list[str]) -> list[str]:
    out = list(vals)
    n = 0
    for idx, v in enumerate(vals):
        if not re.fullmatch(r"i/[A-Za-z0-9][A-Za-z0-9._-]*\.0", v or ""):
            continue
        src = root / v
        if src.is_symlink() or not src.is_file() \
                or src.resolve().parent != (root / "i").resolve() \
                or not (0 < src.stat().st_size <= 16 * 1024 ** 2):
            raise E
        dest = work / str(n)
        n += 1
        if dest.exists() or dest.is_symlink():
            raise E
        if r(["age", "-d", "-i", str(key), "-o", str(dest), str(src)],
             w, e0(w), 600) != 0:
            dest.unlink(missing_ok=True)
            raise E
        os.chmod(dest, 0o600)
        if not (0 < dest.stat().st_size <= 16 * 1024 ** 2):
            raise E
        out[idx] = str(dest)
    return out


def c0(p: Path) -> None:
    if p.is_symlink() or p.is_file():
        p.unlink()
    elif p.exists():
        for dirpath, dirnames, filenames in os.walk(p):
            os.chmod(dirpath, 0o700)
            for name in filenames:
                try:
                    os.chmod(os.path.join(dirpath, name), 0o600)
                except OSError:
                    pass
        shutil.rmtree(p)


def s0(code: int) -> None:
    print(code, flush=True)
    v = os.environ.get("GITHUB_STEP_SUMMARY")
    if v:
        try:
            with open(v, "a", encoding="utf-8") as f:
                f.write(f"{code}\n")
        except OSError:
            pass


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("0", "1", "2"):
        s0(2)
        return 2
    mode = sys.argv[1]
    root = Path(__file__).resolve().parent.parent
    base = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir())
    w = base / "w"
    out = base / "o"
    kv = os.environ.pop("K", "")
    tv = os.environ.pop("T", "")
    uv = os.environ.pop("U", "")
    vals = [os.environ.pop(x, "") for x in "ABCDEFG"]
    hv = os.environ.pop("H", "")
    iv = os.environ.pop("I", "")
    for x in list(os.environ):
        if x not in ("PATH", "RUNNER_TEMP", "GITHUB_STEP_SUMMARY"):
            del os.environ[x]
    code = 2
    ok = False
    try:
        c0(w)
        w.mkdir(parents=True)
        os.chmod(w, 0o700)
        if mode in ("1", "2"):
            c0(out)
            out.mkdir(parents=True)
            (out / "0.json").write_text('{"a":2}\n', encoding="utf-8")
            if any(len(x) > 8192 or "\x00" in x for x in vals):
                raise E
        if not kv.strip():
            raise E
        key = k0(kv, w / "0")
        kv = ""
        rec = k1(key, w) if mode in ("1", "2") else ""
        x = d0(root, w, key)
        if not (x / "0.py").is_file() or (x / "0.py").is_symlink():
            raise E
        plain = w / "3"
        work = w / "4"
        plain.mkdir()
        work.mkdir()
        if mode == "1":
            vals = i0(root, w, key, work, vals)
        key.unlink(missing_ok=True)
        env = e0(w)
        if mode == "0":
            if not (x / "1" / "go.mod").is_file():
                raise E
            end = time.monotonic() + 2700
            stages = [
                ["go", "build", "./..."],
                ["go", "vet", "./..."],
                ["go", "test", "./...", "-count=1"],
            ]
            for i, cmd in enumerate(stages):
                rc = r(cmd, x / "1", env, end - time.monotonic())
                print(f"{i} {0 if rc == 0 else 1}", flush=True)
                if rc != 0:
                    raise E
            cmd = [
                sys.executable,
                str(x / "0.py"),
                "0",
                str(root),
                str(work),
                str(plain),
            ]
            rc = r(cmd, x, env, end - time.monotonic())
            print(f"3 {0 if rc == 0 else 1}", flush=True)
            if rc != 0:
                raise E
            code = 0
            ok = True
        elif mode == "2":
            try:
                items = json.loads(hv) if hv else []
                budget = int(iv) if iv else 300
            except Exception:
                raise E
            hv = ""
            if (not isinstance(items, list) or not items or len(items) > 24
                    or not (30 <= budget <= 330)):
                raise E
            for it in items:
                if (not isinstance(it, list) or len(it) != 7
                        or any(not isinstance(v, str) or len(v) > 8192
                               or "\x00" in v for v in it)):
                    raise E
            deadline = time.monotonic() + budget * 60
            done = 0
            failed = 0
            for idx, it in enumerate(items):
                if time.monotonic() > deadline - 900:
                    break
                sub = plain / str(idx)
                sub.mkdir()
                env["T"] = tv
                env["U"] = uv
                cmd = [sys.executable, str(x / "0.py"), "1", str(root),
                       str(work), str(sub), *it]
                rc = r(cmd, x, env, max(60.0, deadline - 600 - time.monotonic()))
                env.pop("T", None)
                env.pop("U", None)
                if rc == 0:
                    done += 1
                else:
                    failed += 1
                print(f"{idx} {0 if rc == 0 else 1}", flush=True)
                if any(plain.iterdir()):
                    o0(plain, w, out, rec)
                (out / "1.json").write_text(
                    json.dumps({"b": done, "c": failed, "d": len(items)},
                               separators=(",", ":")) + "\n",
                    encoding="utf-8")
            tv = ""
            uv = ""
            if done == len(items):
                code = 0
                ok = True
            elif done:
                code = 1
                ok = True
            else:
                code = 2
        else:
            env["T"] = tv
            tv = ""
            env["U"] = uv
            uv = ""
            cmd = [
                sys.executable,
                str(x / "0.py"),
                "1",
                str(root),
                str(work),
                str(plain),
                *vals,
            ]
            vals = []
            rc = r(cmd, x, env, 18600)
            env.pop("T", None)
            env.pop("U", None)
            print(f"0 {0 if rc in (0, 10) else 1}", flush=True)
            if plain.is_dir() and any(plain.iterdir()):
                o0(plain, w, out, rec)
            elif rc in (0, 10):
                raise E
            if rc == 0:
                code = 0
                ok = True
            elif rc == 10:
                code = 1
                ok = True
            else:
                code = 2
    except Exception:
        code = 2
        ok = False
        if mode in ("1", "2"):
            try:
                out.mkdir(parents=True, exist_ok=True)
                for n in ("0.tmp",):
                    (out / n).unlink(missing_ok=True)
                if not (out / "0.sha256").is_file():
                    (out / "0").unlink(missing_ok=True)
            except OSError:
                pass
    finally:
        kv = ""
        tv = ""
        uv = ""
        vals = []
        try:
            c0(w)
            if w.exists() or w.is_symlink():
                code = 2
                ok = False
        except OSError:
            code = 2
            ok = False
        if mode in ("1", "2"):
            try:
                out.mkdir(parents=True, exist_ok=True)
                (out / "0.json").write_text(
                    json.dumps({"a": code}, separators=(",", ":")) + "\n",
                    encoding="utf-8",
                )
            except OSError:
                code = 2
                ok = False
    s0(code)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
