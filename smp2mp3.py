#!/usr/bin/env python3
"""smp2mp3 v3 - decrypt .smp audio files from cheap Chinese Bluetooth speakers /
children's story machines (故事机/学习机/念佛机/睡眠音响, usually Jieli 杰理 SoC).

Format (reverse-engineered):
  * The payload is a CBR MP3 stream XOR-encrypted with a repeating 4-byte
    device key (89 6B A5 22 for this library; other keys for other devices).
  * The firmware writes NON-STANDARD "version" nibbles in frame headers
    (e.g. FF Fx for its MPEG-2 streams). Current decoder stacks (Apple,
    this ffmpeg build, the speaker itself) all understand those lying
    headers and reject the "standard" nibbles - so the ORIGINAL firmware
    headers are kept in the output, untouched.
  * The library uses several firmware encoding modes (CBR):
      FF F3 7x 6x  MPEG-2 L3 56k/24k, 168 B frames (most files)
      FF F3 7x 4x/..56k/22.05k 182/183 B; FF F3/F2 6x 48k 144/155 B
      FF E3/E2 2x   MPEG-2.5 L3 16k/11.025k, 104 B frames
      FF FB/FA/F2 3x/5x/7x  L2 24/40/56k, 144..364 B frames
    The version nibble cannot be trusted, so the real version is detected
    per stream by trial-walking the frame grid under each version table.
  * Some files carry an ID3v2 tag in front of the stream and/or a
    trailer (MP3GAIN/REPLAYGAIN/APETag data) after it. The stream start
    is located by scanning for real frame syncs and walking the
    padding-aware frame grid; the tag and the trailer are dropped.

Per file:
  1. fast path: if the whole file is one clean frame grid (>=99.9% of
     blocks start with a valid sync), the output is the full XOR - no
     scanning needed;
  2. otherwise, for each known key: scan the ciphertext for
     key-encrypted sync patterns (key phase continuous from byte 0, or
     restarting at the stream start), pick the version that survives a
     24-frame trial walk, then walk the full grid with resync tolerance
     and a tail cutoff; output = decrypted stream only.
  3. fallback: try the file as unencrypted MP3.

Known keys (XOR, repeating 4-byte cycle):
  89 6B A5 22 - this library (万章 speaker, all of cont/)
  9E 24 96 49 - e.g. 火火兔 early-education machine
  1A 42 86 07 - another early-ed machine (smpDecrypt sample)
  If your device differs, find the key with a hex editor and pass --key.

Usage:
  python3 smp2mp3.py file.smp                     # decrypt -> file.mp3
  python3 smp2mp3.py dir/ [dir2 ...]              # batch: every *.smp under dirs
  python3 smp2mp3.py dir/ --outdir mp3/           # batch, all outputs into one dir
  python3 smp2mp3.py file.smp --key 896ba522     # force a key
  python3 smp2mp3.py file.smp -o out.mp3 --force # custom output, overwrite
"""
import sys, os, re, argparse

KNOWN_KEYS = [bytes.fromhex(h) for h in ("896ba522", "9e249649", "1a428607")]
ZERO_KEY = bytes(4)

# byte-1 values of a frame header: full 11-bit sync (any version, any layer).
# The firmware emits Layer I/II frames too (e.g. FF FD 8x ..), so the sync
# scan must cover all 32 values; frame_len() filters the rest.
SYNC_ALL = tuple(range(0xE0, 0x100))
SYNC_L3 = (0xE2, 0xE3, 0xEA, 0xEB, 0xF2, 0xF3, 0xFA, 0xFB)

BITR_M1 = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0)
BITR_M2 = (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0)
SAMP_M1 = (44100, 48000, 32000, 0)
SAMP_M2 = (22050, 24000, 16000, 0)
SAMP_M25 = (11025, 12000, 8000, 0)
# version field (bits 5-4 of byte 1): 0=MPEG2.5, 1=MPEG2, 2=reserved, 3=MPEG1.
# The firmware writes 2 (or 3) for what are actually MPEG-2 / MPEG-2.5
# streams, so versions 1 and 2 both use the MPEG-2 tables.
def tables(ver):
    if ver == 3:
        return BITR_M1, SAMP_M1
    if ver == 0:
        return BITR_M2, SAMP_M25
    return BITR_M2, SAMP_M2


def frame_len(b1, b2, ver):
    """Frame length for header bytes 2-3 under a given version; None if invalid."""
    layer = (b1 >> 1) & 3            # 01=III, 10=II, 11=I
    if layer == 0:
        return None
    br = b2 >> 4
    if br == 0 or br == 15:
        return None
    si = (b2 >> 2) & 3
    if si == 3:
        return None
    kb, sr = tables(ver)
    if kb[br] == 0 or sr[si] == 0:
        return None
    mult = 144 if (layer == 1 and ver == 3) else (72 if layer <= 2 else 48)
    return mult * kb[br] * 1000 // sr[si] + ((b2 >> 1) & 1)


def frame_dur(ver, layer):
    """Samples per frame: L3 1152(M1)/576, L2 576, L1 384."""
    if layer == 1:
        return 1152 if ver == 3 else 576
    return 576 if layer == 2 else 384


def _bytecls(vals):
    out = []
    for v in sorted(set(vals)):
        if 0x30 <= v <= 0x39 or 0x41 <= v <= 0x5A or 0x61 <= v <= 0x7A:
            out.append(bytes([v]))
        else:
            out.append(b"\\x%02x" % v)
    return b"[" + b"".join(out) + b"]"


def hdr_ok(d0, d1, d2, ver):
    """(frame_len or None) for already-decrypted header bytes."""
    if d0 != 0xFF or (d1 >> 5) != 7:
        return None
    return frame_len(d1, d2, ver)


def xor_all(data, key):
    """XOR data with the key cycling from phase 0 (fast strided- translate)."""
    n = len(data)
    s = bytearray(data)
    for c in range(4):
        k = key[c]
        if k:
            tab = bytes(b ^ k for b in range(256))
            s[c::4] = s[c::4].translate(tab)
    return s


def valid_frame(data, pos, key, ph_base, ver):
    """Frame at file offset pos (key phase = pos-ph_base mod 4); fl or None."""
    ph = pos - ph_base
    return hdr_ok(data[pos] ^ key[ph & 3], data[pos + 1] ^ key[(ph + 1) & 3],
                  data[pos + 2] ^ key[(ph + 2) & 3], ver)


def walk(data, p, key, fam, r, ver, limit=None, tail_tol=2048):
    """Walk the frame grid from stream start p.

    family 0: key phase runs continuously from file byte 0 (base = 0)
    family 1: key phase restarts at the stream start (base = p - r)

    Tolerances: a bad frame triggers a resync scan (+300 B) - allowed up
    to a small budget; a bad frame within tail_tol of EOF ends the walk
    (trailer). ok=False if the walk dies for real or the budget is spent.
    """
    n = len(data)
    base = r if fam else 0
    pos = p
    frames = 0
    resyncs = 0
    while pos + 4 <= n:
        fl = valid_frame(data, pos, key, base, ver)
        if fl is not None:
            frames += 1
            pos += fl
            if limit is not None and frames >= limit:
                return {"frames": frames, "pos": pos, "ok": True,
                        "partial": True, "resyncs": resyncs}
            continue
        # bad frame: tail or resync?
        leftover = n - pos
        if leftover < tail_tol or leftover < 16:
            return {"frames": frames, "pos": pos, "ok": True,
                    "resyncs": resyncs, "leftover": leftover}
        budget = max(8, 16 + frames // 500)
        if resyncs >= budget:
            return {"frames": frames, "pos": pos, "ok": False}
        np_ = None
        for cand in range(pos + 1, min(n, pos + 300)):
            if valid_frame(data, cand, key, base, ver):
                np_ = cand
                break
        if np_ is None:
            return {"frames": frames, "pos": pos, "ok": False}
        resyncs += 1
        pos = np_
    return {"frames": frames, "pos": pos, "ok": True,
            "resyncs": resyncs, "leftover": 0}


def _strict_frames(data, p, key, fam, r, ver, count):
    """count consecutive valid frames (no resyncs) - cheap first filter."""
    base = r if fam else 0
    pos = p
    for _ in range(count):
        if pos + 4 > len(data):
            return False
        fl = valid_frame(data, pos, key, base, ver)
        if fl is None:
            return False
        pos += fl
    return True


def pick_version(data, p, key, fam, r):
    """Pick the MPEG version of the stream by trial-walking the grid."""
    base = r if fam else 0
    d1 = data[p + 1] ^ key[(p - base + 1) & 3]
    d2 = data[p + 2] ^ key[(p - base + 2) & 3]
    if (d1 >> 5) != 7 or ((d1 >> 1) & 3) == 0:
        return None
    claimed = {3: 3, 0: 0, 1: 1}.get((d1 >> 3) & 3)  # 10 = firmware lie: unknown
    wins = []
    for ver in (3, 1, 0):
        if frame_len(d1, d2, ver) is None:
            continue
        if not _strict_frames(data, p, key, fam, r, ver, 6):
            continue
        w = walk(data, p, key, fam, r, ver, limit=24)
        if w.get("ok"):
            wins.append(ver)
    if claimed in wins:
        return claimed
    if len(wins) == 1:
        return wins[0]
    if wins:
        # tie: prefer MPEG-2, then 2.5, then 1 (firmware main mode first)
        for pref in (1, 0, 3):
            if pref in wins:
                return pref
    return None


def find_stream(data, key, syncs=SYNC_ALL, max_full_walks=16):
    """Locate the MP3 stream inside ciphertext.

    Returns (pos,fam,r,ver,walk) or None. Several candidates can survive
    (a spurious sync mid-stream also walks to EOF); the one covering the
    most frames wins - that is the true stream start.
    """
    n = len(data)
    if n < 64:
        return None
    pat = re.compile(_bytecls(0xFF ^ k for k in key)
                     + _bytecls(v ^ k for v in syncs for k in key))
    best = None
    fulls = 0
    for m in pat.finditer(data):
        p = m.start()
        if best is not None:
            # later candidates only get shorter; stop once one cannot beat best
            if (n - p) // 64 < best[4]["frames"]:
                break
        for fam, r in ((0, 0), (1, 0), (1, 1), (1, 2), (1, 3)):
            ph = r if fam else p & 3
            if data[p] ^ key[ph] != 0xFF:
                continue
            ver = pick_version(data, p, key, fam, r)
            if ver is None:
                continue
            if best is not None and (n - p) // 64 < best[4]["frames"]:
                continue
            if fulls >= max_full_walks:
                continue
            fulls += 1
            full = walk(data, p, key, fam, r, ver)
            if full.get("ok") and full.get("frames", 0) >= 8:
                if best is None or full["frames"] > best[4]["frames"]:
                    best = (p, fam, r, ver, full)
                    if best[4]["pos"] + 2048 >= n:
                        return best  # covers to (near) EOF - good enough
    return best


def extract(data, p, key, family, r, end):
    """Decrypted stream bytes from p to end, honoring the key phase."""
    r0 = r if family else (p & 3)
    s = bytearray(data[p:end])
    for c in range(4):
        k = key[(c + r0) & 3]
        if k:
            tab = bytes(x ^ k for x in range(256))
            s[c::4] = s[c::4].translate(tab)
    return bytes(s)


def fast_full_grid(data, key):
    """Whole file is one clean 168 B grid? Returns the full XOR or None."""
    n = len(data)
    if n < 168 or n % 168:
        return None
    d = xor_all(data, key)
    good = 0
    for i in range(0, n, 168):
        if d[i] == 0xFF and (d[i + 1] >> 5) == 7 and ((d[i + 1] >> 1) & 3) != 0:
            good += 1
    if good / (n // 168) < 0.999:
        return None
    return bytes(d)


def ver_name(ver):
    return ("MPEG-2.5", "MPEG-2", "MPEG-2*", "MPEG-1")[ver]


def convert(src, dst, key_hex=None, quiet=False):
    data = open(src, "rb").read()
    keys = [bytes.fromhex(key_hex)] if key_hex else list(KNOWN_KEYS)
    out = None
    key_used = None
    info_line = ""
    for k in keys:
        d = fast_full_grid(data, k)
        if d is not None:
            out, key_used, info_line = d, k, "full-grid "
            break
    if out is None:
        for k in keys + ([ZERO_KEY] if key_hex is None else []):
            res = find_stream(data, k)
            if res:
                p, fam, r, ver, w = res
                out = extract(data, p, k, fam, r, w["pos"])
                key_used = k
                bt, sr = tables(ver)
                kb, srk = bt[out[2] >> 4], sr[(out[2] >> 2) & 3]
                layer = (out[1] >> 1) & 3
                samples = frame_dur(ver, layer) if srk else 0
                dur = w.get("frames", 0) * samples / srk if srk else 0
                mm, ss = divmod(int(dur), 60)
                tagb = "tag=%dB " % p if p else ""
                note = ""
                if w.get("resyncs"):
                    note += " resyncs=%d" % w["resyncs"]
                if w.get("leftover"):
                    note += " +%dB tail" % w["leftover"]
                info_line = ("%s  %s%s%s  %dkbps/%gkHz  %df  %d:%02d  OK%s"
                             % (ver_name(ver), tagb,
                                p and "stream@%d " % p or "",
                                "L%d" % (3 if layer == 1 else layer),
                                kb, srk / 1000, w.get("frames", 0), mm, ss, note))
                break
    if out is None:
        raise ValueError("no MP3 stream found (tried keys: %s)"
                         % ", ".join(k.hex().upper() for k in keys))
    if quiet:
        print("%s -> %s" % (src, dst))
    else:
        print("%s -> %s  key=%s  %s" % (src, dst, key_used.hex().upper(), info_line))
    with open(dst, "wb") as f:
        f.write(out)
    return dst


def main():
    ap = argparse.ArgumentParser(description="decrypt .smp (XOR-encrypted MP3) to .mp3")
    ap.add_argument("inputs", nargs="+", help=".smp file(s) or directory(ies)")
    ap.add_argument("--key", help="8 hex chars, e.g. 896ba522 (default: auto-detect)")
    ap.add_argument("-o", "--output", help="output file (single input only)")
    ap.add_argument("--outdir", help="output directory for batch mode (basenames preserved)")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("--force", action="store_true", help="overwrite existing outputs")
    a = ap.parse_args()

    files = []
    outmap = {}
    for inp in a.inputs:
        if os.path.isdir(inp):
            for root, _, names in os.walk(inp):
                for n in sorted(names):
                    if n.lower().endswith(".smp"):
                        p = os.path.join(root, n)
                        files.append(p)
                        base = os.path.splitext(n)[0] + ".mp3"
                        outmap[p] = os.path.join(a.outdir, base) if a.outdir \
                            else os.path.join(root, base)
        else:
            files.append(inp)
            if a.output:
                outmap[inp] = a.output
            elif a.outdir:
                outmap[inp] = os.path.join(a.outdir,
                                            os.path.splitext(os.path.basename(inp))[0] + ".mp3")
    if not files:
        ap.error("no .smp files found")

    if a.outdir:
        os.makedirs(a.outdir, exist_ok=True)
        seen = {}
        for p in files:  # guard against basename collisions in a flat outdir
            d = outmap[p]
            if d in seen and seen[d] != p:
                parent = os.path.basename(os.path.dirname(p))
                outmap[p] = os.path.join(os.path.dirname(d),
                    os.path.splitext(os.path.basename(p))[0].rsplit(" ", 1)[0]
                    + "__" + parent + ".mp3")
            seen[d] = p

    ok = skipped = 0
    for p in files:
        dst = outmap.get(p) or os.path.splitext(p)[0] + ".mp3"
        if os.path.exists(dst) and not a.force:
            skipped += 1
            print("SKIP %s  (output exists)" % p)
            continue
        try:
            convert(p, dst, a.key, a.quiet)
            ok += 1
        except Exception as e:
            print("FAILED %s: %s" % (p, e), file=sys.stderr)
    print("\n%d converted, %d skipped, %d failed (of %d)"
          % (ok, skipped, len(files) - ok - skipped, len(files)))
    sys.exit(0 if ok + skipped == len(files) else 1)


if __name__ == "__main__":
    main()
