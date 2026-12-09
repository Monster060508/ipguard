/* 可见性感知的轮询器：页面隐藏时暂停，恢复时立即补一次 */
export function createPoller(fn, interval) {
  let timer = null;
  let running = false;
  let paused = false;
  let intervalMs = interval;

  async function tick() {
    if (paused || running || document.hidden) return;
    running = true;
    try {
      await fn();
    } catch (e) {
      /* 由调用方处理 */
    } finally {
      running = false;
    }
  }

  function schedule() {
    if (timer) clearInterval(timer);
    timer = setInterval(tick, intervalMs);
  }

  function onVisibility() {
    paused = document.hidden;
    if (!paused) tick();
  }

  return {
    start() {
      document.addEventListener('visibilitychange', onVisibility);
      schedule();
      return tick();
    },
    stop() {
      document.removeEventListener('visibilitychange', onVisibility);
      if (timer) clearInterval(timer);
      timer = null;
    },
    setInterval(ms) {
      intervalMs = ms;
      schedule();
    },
    trigger() { return tick(); },
    get paused() { return paused; },
  };
}
