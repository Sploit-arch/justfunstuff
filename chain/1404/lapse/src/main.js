const logger = {
  verbose: true,

  init() {
    this.console = document.getElementById('console');
    this.liveLog = document.getElementById('liveLog');
    this.logEl = document.getElementById('log');
    this.lines = [];
    if (this.liveLog) this.liveLog.textContent = 'Starting WebKit...';
    if (this.logEl) this.logEl.textContent = 'Starting WebKit...';
  },
  info(msg) {
    this.log('[+]', msg);
  },
  error(msg) {
    this.log('[-]', msg);
  },
  debug(msg) {
    if (this.verbose) this.log('[*]', msg);
  },
  log(prefix, msg) {
    const message = String(msg).replace(/[^\S\n]+/g, ' ').trim();
    const line = `${prefix} ${message}`;
    if (this.liveLog) {
      this.liveLog.textContent = line;
      this.liveLog.title = line;
    }
    if (this.logEl) {
      this.lines.push(line);
      if (this.lines.length > 600) this.lines.splice(0, this.lines.length - 600);
      this.logEl.textContent = this.lines.join('\n');
      this.logEl.scrollTop = this.logEl.scrollHeight;
    }
  },
};

window.onerror = function (message, source, line, column, error) {
  let msg = message;

  if (error && error.stack) {
    msg += `\n${error.stack}`;
  } else {
    msg += `\n@${source}:${line}:${column}`;
  }

  logger.error(msg);
  return true;
};

window.onunhandledrejection = function (event) {
  const err = event.reason;

  let msg = err && err.message ? err.message : String(err);

  if (err && err.stack) {
    msg += `\n${err.stack}`;
  }

  logger.error(msg);
};

function load_script(src) {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = src;
    script.onload = resolve;
    script.onerror = () => {
      reject(new Error(`Failed to load script: ${src}`));
    };
    document.head.appendChild(script);
  });
}

async function load_file(src) {
  const res = await fetch(src);

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${src}`);
  }

  const buf = await res.arrayBuffer();
  return new Uint8Array(buf);
}

async function main() {
  await load_script('src/misc.js?v=shen36');

  version.init();

  if (version.console !== 4) {
    throw new Error(`PS4 only host. Detected PlayStation ${version.console}`);
  }

  await load_script('src/ps4/impl.js?v=shen36');
  await load_script('src/userland.js?v=shen36');
  await userland_main();

  await load_script('src/kernel.js?v=shen36');
  await kernel_main();
}

function show_last_stage() {
  try {
    const hist = localStorage.getItem('lapse_hist');
    const lastStage = localStorage.getItem('lapse_stage');

    let text = 'no previous run';

    if (hist) {
      text = hist.split('>').join(' > ');
    } else if (lastStage !== null) {
      text = lastStage;
    }

    const el = document.createElement('div');
    el.id = 'lastStage';
    el.textContent = `last run: ${text}`;
    el.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2000;background:rgba(0,0,0,.9);color:#67e8f9;font:700 16px monospace;padding:6px 10px;text-align:center;word-break:break-all';
    document.body.appendChild(el);

    logger.info(`last run: ${text}`);
  } catch (error) {}
}

logger.init();
show_last_stage();
main();
